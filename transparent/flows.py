"""Active connection quota separate from late-packet port quarantine."""

from dataclasses import dataclass
from collections import deque
import threading
import time

from .packets import RST, TcpPacket


class FlowError(RuntimeError):
    pass


class UnmappedFlow(FlowError):
    pass


@dataclass
class Flow:
    key: tuple[str, int, str, int]
    alias_port: int
    syn_sequence: int
    created: float
    touched: float
    accepted: bool = False
    closed: float | None = None

    @property
    def peer(self) -> tuple[str, int]:
        return self.key[0], self.alias_port


class FlowTable:
    def __init__(self, *, first_port: int = 20000, last_port: int = 60999,
                 max_flows: int = 1024, idle_timeout: float = 600,
                 close_grace: float = 120, excluded_ports: tuple[int, ...] = (),
                 reuse_expired_ports: bool = False):
        self.lock = threading.RLock()
        self.forward: dict[tuple[str, int, str, int], Flow] = {}
        self.reverse: dict[tuple[str, int], Flow] = {}
        self.next_port = first_port
        self.last_port = last_port
        self.excluded_ports = set(excluded_ports)
        self.max_flows = max_flows
        self.idle_timeout = idle_timeout
        self.close_grace = close_grace
        self.reuse_expired_ports = reuse_expired_ports
        self.free_ports = deque()
        self.active = set()
        self.next_sweep = 0.0

    def _expire(self, now: float) -> None:
        if now < self.next_sweep:
            return
        self.next_sweep = now + 0.5
        for peer, flow in list(self.reverse.items()):
            expired = (now - flow.touched > self.idle_timeout or
                       (not flow.accepted and now - flow.created > 240) or
                       (flow.closed is not None and now - flow.closed > self.close_grace))
            if expired:
                self.reverse.pop(peer)
                self.active.discard(peer)
                if self.reuse_expired_ports:
                    self.free_ports.append(flow.alias_port)
                if self.forward.get(flow.key) is flow:
                    self.forward.pop(flow.key)

    def incoming(self, packet: TcpPacket, now: float | None = None) -> Flow:
        now = time.monotonic() if now is None else now
        with self.lock:
            self._expire(now)
            flow = self.forward.get(packet.key)
            if packet.initial_syn and flow and flow.syn_sequence != packet.sequence:
                if flow.closed is None:
                    raise FlowError("new SYN conflicts with an existing active tuple")
                # Keep the old reverse mapping during the late-packet grace period.
                flow = None
            if flow is None:
                if not packet.initial_syn:
                    raise UnmappedFlow("no mapping: connection must begin with SYN")
                if len(self.active) >= self.max_flows:
                    raise FlowError("flow table full")
                while self.next_port in self.excluded_ports:
                    self.next_port += 1
                if self.next_port > self.last_port and not self.free_ports:
                    raise FlowError("translated ports exhausted; restart between experiments")
                if self.free_ports:
                    alias = self.free_ports.popleft()
                else:
                    alias = self.next_port
                    self.next_port += 1
                flow = Flow(packet.key, alias, packet.sequence, now, now)
                self.forward[packet.key] = flow
                self.reverse[flow.peer] = flow
                self.active.add(flow.peer)
            flow.touched = now
            if packet.flags & RST:
                flow.closed = now
                self.active.discard(flow.peer)
            # A FIN only closes one direction. Relay completion marks both closed.
            return flow

    def outgoing(self, client: str, alias_port: int,
                 now: float | None = None) -> Flow:
        now = time.monotonic() if now is None else now
        with self.lock:
            self._expire(now)
            flow = self.reverse.get((client, alias_port))
            if flow is None:
                raise FlowError("unknown translated peer")
            flow.touched = now
            return flow

    def accept(self, peer: tuple[str, int]) -> Flow:
        with self.lock:
            flow = self.outgoing(*peer)
            if flow.accepted or flow.closed is not None:
                raise FlowError("duplicate or closed relay peer")
            flow.accepted = True
            return flow

    def close(self, flow: Flow) -> None:
        with self.lock:
            flow.closed = time.monotonic()
            self.active.discard(flow.peer)

    def size(self) -> int:
        with self.lock:
            self._expire(time.monotonic())
            return len(self.reverse)

    def snapshot(self) -> dict:
        with self.lock:
            self._expire(time.monotonic())
            return {"active": len(self.active), "quarantine": len(self.reverse) - len(self.active),
                    "tracked": len(self.reverse), "active_limit": self.max_flows}
