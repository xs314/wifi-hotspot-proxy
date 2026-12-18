"""HTTP CONNECT and bounded bidirectional TCP relay; no driver dependency."""

import logging
import re
import select
import socket
import threading
import time

from .flows import FlowError, FlowTable

LOG = logging.getLogger(__name__)


class ConnectError(OSError):
    pass


def open_connect(proxy: tuple[str, int], target: tuple[str, int],
                 timeout: float = 8) -> tuple[socket.socket, bytes]:
    """Read a complete 2xx response and preserve bytes following its headers."""
    host, port = target
    if any(c in host for c in "\r\n\x00"):
        raise ValueError("invalid target")
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    sock = socket.create_connection(proxy, timeout=timeout)
    deadline = time.monotonic() + timeout
    try:
        sock.sendall((f"CONNECT {authority} HTTP/1.1\r\n"
                      f"Host: {authority}\r\n\r\n").encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConnectError("CONNECT response timed out")
            sock.settimeout(remaining)
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectError("proxy closed before CONNECT headers completed")
            response.extend(chunk)
            header_end = response.find(b"\r\n\r\n")
            if (header_end < 0 and len(response) > 32768) or header_end > 32768:
                raise ConnectError("CONNECT headers exceed 32 KiB")
        header, extra = bytes(response).split(b"\r\n\r\n", 1)
        status = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?",
                              header.split(b"\r\n", 1)[0])
        if not status or not 200 <= int(status[1]) < 300:
            raise ConnectError(f"CONNECT refused: {header.splitlines()[0][:120]!r}")
        sock.settimeout(None)
        return sock, extra
    except BaseException:
        sock.close()
        raise


def pump(client: socket.socket, upstream: socket.socket, stop: threading.Event,
         *, extra: bytes = b"", idle_timeout: float = 300,
         counts: list[int] | None = None) -> tuple[int, int]:
    """Bounded buffering, backpressure, and delayed SHUT_WR for TCP half-close."""
    sockets = (client, upstream)
    pending = [bytearray(extra), bytearray()]  # Bytes to write to each socket.
    readable = [True, True]
    shutdown = [False, False]
    counts = [0, 0] if counts is None else counts  # Bytes written upstream / client.
    activity = time.monotonic()
    for sock in sockets:
        sock.setblocking(False)
    while not stop.is_set():
        for destination in (0, 1):
            if not readable[1 - destination] and not pending[destination] and not shutdown[destination]:
                sockets[destination].shutdown(socket.SHUT_WR)
                shutdown[destination] = True
        if not any(readable) and not any(pending):
            break
        if time.monotonic() - activity > idle_timeout:
            raise TimeoutError("relay idle timeout")
        reads = [sockets[i] for i in (0, 1) if readable[i] and len(pending[1 - i]) < 65536]
        writes = [sockets[i] for i in (0, 1) if pending[i]]
        ready_read, ready_write, _ = select.select(reads, writes, [], 0.1)
        for sock in ready_write:
            i = sockets.index(sock)
            try:
                written = sock.send(pending[i])
            except BlockingIOError:
                continue
            if not written:
                raise ConnectionError("socket stopped accepting writes")
            del pending[i][:written]
            counts[1 - i] += written
            activity = time.monotonic()
        for sock in ready_read:
            i = sockets.index(sock)
            try:
                data = sock.recv(min(16384, 65536 - len(pending[1 - i])))
            except BlockingIOError:
                continue
            if data:
                pending[1 - i].extend(data)
                activity = time.monotonic()
            else:
                readable[i] = False
    return counts[0], counts[1]


class Relay:
    def __init__(self, listen: tuple[str, int], proxy: tuple[str, int],
                 flows: FlowTable, stop: threading.Event,
                 dns_upstream: tuple[str, int] | None = None, idle_timeout: float = 300,
                 local_targets: dict | None = None):
        self.proxy, self.flows, self.stop = proxy, flows, stop
        self.dns_upstream = dns_upstream
        self.idle_timeout = idle_timeout
        self.local_targets = local_targets or {}
        self.lock = threading.Lock()
        self.clients: set[socket.socket] = set()
        self.workers: set[threading.Thread] = set()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # Windows SO_REUSEADDR permits another process to steal a listener.
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.listener.bind(listen)
            self.listener.listen(128)
            self.listener.settimeout(0.2)
        except BaseException:
            self.listener.close()
            raise
        self.address = self.listener.getsockname()
        self.thread = threading.Thread(target=self._listen, name="relay-listener", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _listen(self) -> None:
        while not self.stop.is_set():
            try:
                client, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self.stop.is_set():
                    LOG.exception("relay listener failed")
                    self.stop.set()
                break
            try:
                flow = self.flows.accept(peer)
            except FlowError as exc:
                LOG.warning("reject unmapped relay peer %s: %s", peer, exc)
                client.close()
                continue
            worker = threading.Thread(target=self._serve, args=(client, flow), daemon=True)
            with self.lock:
                self.clients.add(client)
                self.workers.add(worker)
            worker.start()

    def _serve(self, client, flow) -> None:
        upstream = None
        target = flow.key[2:4]
        counts = [0, 0]
        try:
            if target in self.local_targets:
                upstream = socket.create_connection(self.local_targets[target], timeout=5)
                upstream.settimeout(None)
                extra = b""
                label = "LOCAL BENCH (no mihomo/node)"
            elif target[1] == 53 and self.dns_upstream is not None:
                upstream = socket.create_connection(self.dns_upstream, timeout=5)
                upstream.settimeout(None)
                extra = b""
                label = "DNS TCP"
            else:
                upstream, extra = open_connect(self.proxy, target)
                label = "CONNECT"
            with self.lock:
                self.clients.add(upstream)
            LOG.info("%s accepted client=%s:%s target=%s:%s alias=%s",
                     label, *flow.key, flow.alias_port)
            up, down = pump(client, upstream, self.stop, extra=extra, counts=counts,
                            idle_timeout=self.idle_timeout)
            LOG.info("relay finished client=%s:%s target=%s:%s up=%d down=%d",
                     *flow.key, up, down)
        except (OSError, ValueError) as exc:
            if not self.stop.is_set():
                LOG.warning("relay closed client=%s:%s target=%s:%s up=%d down=%d reason=%s",
                            *flow.key, *counts, exc)
        finally:
            self.flows.close(flow)
            with self.lock:
                self.clients.discard(client)
                self.clients.discard(upstream)
                self.workers.discard(threading.current_thread())
            client.close()
            if upstream is not None:
                upstream.close()

    def close(self) -> None:
        self.stop.set()
        self.listener.close()
        if self.thread.is_alive():
            self.thread.join(1)
        with self.lock:
            clients = list(self.clients)
            workers = list(self.workers)
        for sock in clients:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        # CONNECT itself is bounded by its timeout and may still be completing.
        deadline = time.monotonic() + 9
        for worker in workers:
            worker.join(max(0, deadline - time.monotonic()))
