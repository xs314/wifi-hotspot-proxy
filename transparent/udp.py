"""Bounded per-flow UDP sessions; DNS uses the existing mihomo DNS service."""

import logging
import queue
import select
import socket
import struct
import threading
import time

from .packets import UdpPacket, udp_packet
from .socks import UdpAssociation

LOG = logging.getLogger(__name__)


def dns_query(name: str = "example.com", ident: int = 0x3141) -> bytes:
    labels = name.encode("idna").split(b".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid DNS name")
    return (struct.pack("!HHHHHH", ident, 0x100, 1, 0, 0, 0) +
            b"".join(bytes([len(label)]) + label for label in labels) + b"\0\0\x01\0\x01")


def check_dns_response(query: bytes, response: bytes) -> None:
    if len(query) < 12 or len(response) < 12 or query[:2] != response[:2] or not response[2] & 0x80:
        raise ValueError("invalid or mismatched DNS response")


def truncate_dns(query: bytes, response: bytes) -> bytes:
    """Return a small TC response to ask clients to retry over intercepted TCP."""
    # Clear records, and only echo a simple one-question query; ignore EDNS records.
    offset = 12
    if len(query) < 17 or struct.unpack_from("!H", query, 4)[0] != 1:
        raise ValueError("cannot truncate nonstandard DNS query")
    for _ in range(128):
        if offset >= len(query):
            raise ValueError("truncated DNS question")
        size = query[offset]
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size > len(query):
            raise ValueError("unsupported compressed DNS query")
        offset += size
    else:
        raise ValueError("DNS name too long")
    if offset + 4 > len(query):
        raise ValueError("missing DNS question fields")
    flags = struct.unpack_from("!H", response, 2)[0] | 0x8200
    return struct.pack("!HHHHHH", int.from_bytes(query[:2], "big"), flags, 1, 0, 0, 0) + query[12:offset + 4]


class UdpBridge:
    def __init__(self, proxy: tuple[str, int], dns: tuple[str, int], stop: threading.Event,
                 deliver, *, max_sessions: int = 128, idle_timeout: float = 60):
        self.proxy, self.dns, self.stop, self.deliver = proxy, dns, stop, deliver
        self.max_sessions, self.idle_timeout = max_sessions, idle_timeout
        self.lock = threading.Lock()
        self.sessions = {}
        self.stats = {"sent": 0, "received": 0, "dns_sent": 0, "dns_received": 0, "dropped": 0}
        self.dns_dispatcher = DnsDispatcher(self)

    def submit(self, packet: UdpPacket) -> None:
        if packet.destination_port == 53 and (len(packet.payload) < 12 or packet.payload[2] & 0x80):
            raise ValueError("invalid DNS request")
        if packet.destination_port == 53:
            self.dns_dispatcher.submit(packet)
            return
        with self.lock:
            endpoint = packet.source, packet.source_port
            session = self.sessions.get(endpoint)
            if session is None:
                if len(self.sessions) >= self.max_sessions:
                    self.stats["dropped"] += 1
                    raise ValueError("UDP session limit reached")
                session = Session(self, packet)
                self.sessions[endpoint] = session
                session.thread.start()
            try:
                session.pending.put_nowait(packet)
                session.notify()
            except queue.Full as exc:
                self.stats["dropped"] += 1
                raise ValueError("UDP per-flow queue full") from exc

    def snapshot(self) -> dict:
        with self.lock:
            return dict(self.stats, sessions=len(self.sessions), session_limit=self.max_sessions,
                        dns_pending=self.dns_dispatcher.pending.qsize(),
                        dns_workers=len(self.dns_dispatcher.workers))

    def close(self) -> None:
        self.stop.set()
        with self.lock:
            sessions = list(self.sessions.values())
        deadline = time.monotonic() + 6
        for session in sessions:
            session.notify()
        for session in sessions:
            session.thread.join(max(0, deadline - time.monotonic()))
        self.dns_dispatcher.close(deadline)


class DnsDispatcher:
    """Short-lived DNS transactions must not exhaust long-lived UDP associations."""
    def __init__(self, bridge: UdpBridge, worker_count: int = 8):
        self.bridge = bridge
        self.worker_count = worker_count
        self.pending = queue.Queue(maxsize=512)
        self.workers = []

    def submit(self, packet: UdpPacket) -> None:
        bridge = self.bridge
        with bridge.lock:
            if not self.workers:
                for _ in range(self.worker_count):
                    worker = threading.Thread(target=self.run, name="dns-worker", daemon=True)
                    self.workers.append(worker)
                    worker.start()
            try:
                self.pending.put_nowait(packet)
            except queue.Full as exc:
                bridge.stats["dropped"] += 1
                raise ValueError("DNS work queue full") from exc

    def run(self) -> None:
        bridge = self.bridge
        while not bridge.stop.is_set():
            try:
                packet = self.pending.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                # One socket per transaction prevents delayed DNS replies on a reused
                # socket from matching an unrelated query with the same transaction ID.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.connect(bridge.dns)
                    sock.settimeout(3)
                    sock.send(packet.payload)
                    with bridge.lock:
                        bridge.stats["dns_sent"] += 1
                    response = sock.recv(65535)
                    check_dns_response(packet.payload, response)
                if len(response) > 1232:
                    response = truncate_dns(packet.payload, response)
                raw = udp_packet(packet.destination, packet.destination_port,
                                 packet.source, packet.source_port, response)
                with bridge.lock:
                    bridge.stats["dns_received"] += 1
                if not bridge.stop.is_set():
                    bridge.deliver(raw)
            except (OSError, ValueError) as exc:
                if not bridge.stop.is_set():
                    LOG.warning("DNS transaction failed client=%s:%s reason=%s",
                                packet.source, packet.source_port, exc)
                    with bridge.lock:
                        bridge.stats["dropped"] += 1
            finally:
                self.pending.task_done()

    def close(self, deadline: float) -> None:
        for worker in self.workers:
            worker.join(max(0, deadline - time.monotonic()))


class Session:
    def __init__(self, owner: UdpBridge, packet: UdpPacket):
        self.owner, self.packet = owner, packet
        self.endpoint = packet.source, packet.source_port
        self.pending = queue.Queue(maxsize=32)
        self.wake_read = None
        self.wake_write = None
        self.thread = threading.Thread(target=self.run, name="udp-session", daemon=True)

    def notify(self) -> None:
        if self.wake_write is not None:
            try:
                self.wake_write.send(b"\0")
            except (BlockingIOError, OSError):
                pass

    def run(self) -> None:
        bridge, packet = self.owner, self.packet
        assoc, udp = None, None
        counts = [0, 0]
        try:
            assoc = UdpAssociation(bridge.proxy)
            udp = assoc.udp
            udp.setblocking(False)
            assoc.control.setblocking(False)
            self.wake_read, self.wake_write = socket.socketpair()
            self.wake_read.setblocking(False)
            self.wake_write.setblocking(False)
            last = time.monotonic()
            while not bridge.stop.is_set() and time.monotonic() - last < bridge.idle_timeout:
                # Bound bursts so continuously queued requests cannot starve responses.
                for _ in range(64):
                    try:
                        outgoing = self.pending.get_nowait()
                    except queue.Empty:
                        break
                    assoc.send(outgoing.key[2:4], outgoing.payload)
                    last = time.monotonic()
                    counts[0] += len(outgoing.payload)
                    with bridge.lock:
                        bridge.stats["sent"] += 1
                timeout = 0 if not self.pending.empty() else min(1, bridge.idle_timeout)
                ready, _, _ = select.select([udp, assoc.control, self.wake_read], [], [], timeout)
                if self.wake_read in ready:
                    try:
                        self.wake_read.recv(4096)
                    except BlockingIOError:
                        pass
                if assoc.control in ready:
                    raise ConnectionError("SOCKS UDP control connection closed or sent unexpected data")
                if udp not in ready:
                    continue
                for _ in range(64):
                    try:
                        host, port, response = assoc.receive()
                    except BlockingIOError:
                        break
                    # A UDP socket can talk to STUN, a relay and a peer using the same
                    # source port. Share its association across destinations, and retain
                    # each reply's actual source address/port. mihomo restores fake-IP
                    # sources in its SOCKS envelope, verified against the local core.
                    last = time.monotonic()
                    raw = udp_packet(host, port,
                                     packet.source, packet.source_port, response)
                    bridge.deliver(raw)
                    counts[1] += len(response)
                    with bridge.lock:
                        bridge.stats["received"] += 1
        except (OSError, ValueError) as exc:
            if not bridge.stop.is_set():
                LOG.warning("UDP closed client=%s:%s target=%s:%s up=%d down=%d reason=%s",
                            *packet.key, *counts, exc)
                with bridge.lock:
                    bridge.stats["dropped"] += 1
        finally:
            for wake in (self.wake_read, self.wake_write):
                if wake is not None:
                    wake.close()
            if assoc is not None:
                assoc.close()
            elif udp is not None:
                udp.close()
            with bridge.lock:
                if bridge.sessions.get(self.endpoint) is self:
                    del bridge.sessions[self.endpoint]
            LOG.info("UDP finished client=%s:%s target=%s:%s up=%d down=%d",
                     *packet.key, *counts)
