import contextlib
import hashlib
import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from transparent.flows import FlowTable
from transparent.relay import ConnectError, Relay, open_connect, pump
from transparent.tests.test_packets_flows import packet
from transparent.packets import parse_tcp
from transparent.socks import read_exact
from transparent.udp import dns_query
import struct


def read_headers(sock):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1024)
        if not chunk:
            raise EOFError("incomplete request")
        data.extend(chunk)
    return bytes(data)


@contextlib.contextmanager
def server(handler, count=1):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    address = listener.getsockname()
    errors, workers = [], []

    def serve_one(sock):
        with sock:
            sock.settimeout(5)
            try:
                handler(sock)
            except BaseException as exc:
                errors.append(exc)

    def serve():
        try:
            for _ in range(count):
                sock, _ = listener.accept()
                worker = threading.Thread(target=serve_one, args=(sock,))
                workers.append(worker)
                worker.start()
        except BaseException as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        yield address
    finally:
        thread.join(6)
        for worker in workers:
            worker.join(6)
        if thread.is_alive() or any(w.is_alive() for w in workers):
            raise AssertionError("test server did not finish")
        if errors:
            raise AssertionError(f"test server errors: {errors!r}")


class ConnectTests(unittest.TestCase):
    def test_split_headers_and_coalesced_tunnel_data(self):
        request = []
        def handler(sock):
            request.append(read_headers(sock))
            sock.sendall(b"HTTP/1.1 200 Connection estab")
            time.sleep(0.02)
            sock.sendall(b"lished\r\nHeader: value\r\n\r\nbanner")
        with server(handler) as address:
            sock, extra = open_connect(address, ("2001:db8::1", 443))
            with sock:
                data = extra
                while len(data) < 6:
                    data += sock.recv(6 - len(data))
                self.assertEqual(data, b"banner")
        self.assertIn(b"CONNECT [2001:db8::1]:443 HTTP/1.1", request[0])

    def test_refusal_and_malformed_status_never_pass(self):
        for response in (b"HTTP/1.1 403 Forbidden\r\nX: 200\r\n\r\n",
                         b"not-http 200\r\n\r\n", b"HTTP/1.1 502 Bad Gateway\r\n\r\n"):
            def handler(sock):
                read_headers(sock)
                sock.sendall(response)
            with self.subTest(response=response), server(handler) as address:
                with self.assertRaises(ConnectError):
                    open_connect(address, ("1.1.1.1", 443))

    def test_truncated_header_and_oversized_header(self):
        for response in (b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nX: " + b"a" * 34000):
            def handler(sock):
                read_headers(sock)
                try:
                    sock.sendall(response)
                except ConnectionResetError:
                    pass
            with self.subTest(size=len(response)), server(handler) as address:
                with self.assertRaises(ConnectError):
                    open_connect(address, ("example.com", 443))

    def test_header_injection_is_rejected(self):
        with self.assertRaises(ValueError):
            open_connect(("127.0.0.1", 9), ("example.com\r\nX: injected", 443))


class RelayTests(unittest.TestCase):
    def test_large_request_half_close_and_response_integrity(self):
        payload = bytes(range(256)) * 4096
        digest = hashlib.sha256(payload).digest()
        received = []
        def handler(sock):
            received.append(read_headers(sock))
            sock.sendall(b"HTTP/1.1 200 OK\r\n\r\nBANNER")
            data = bytearray()
            while chunk := sock.recv(16384):
                data.extend(chunk)
            self.assertEqual(bytes(data), payload)
            sock.sendall(hashlib.sha256(data).digest())
            sock.shutdown(socket.SHUT_WR)
        with server(handler) as proxy:
            stop = threading.Event()
            client = socket.socket()
            client.bind(("127.0.0.1", 0))
            source_port = client.getsockname()[1]
            table = FlowTable(first_port=source_port, last_port=source_port)
            table.incoming(parse_tcp(packet("127.0.0.1", source_port)))
            relay = Relay(("127.0.0.1", 0), proxy, table, stop)
            relay.start()
            try:
                with client:
                    client.settimeout(5)
                    client.connect(relay.address)
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                    data = bytearray()
                    while chunk := client.recv(16384):
                        data.extend(chunk)
                self.assertEqual(bytes(data), b"BANNER" + digest)
            finally:
                relay.close()
        self.assertIn(b"CONNECT 1.1.1.1:443 HTTP/1.1", received[0])
        self.assertFalse(relay.thread.is_alive())
        self.assertFalse(relay.workers)

    def test_multiple_targets_have_independent_relay_connections(self):
        requests = []
        def handler(sock):
            request = read_headers(sock)
            requests.append(request)
            sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            while chunk := sock.recv(4096):
                sock.sendall(chunk)
            sock.shutdown(socket.SHUT_WR)
        count = 6
        with server(handler, count=count) as proxy:
            stop = threading.Event()
            table = FlowTable(last_port=65535)
            relay = Relay(("127.0.0.1", 0), proxy, table, stop)
            # Each test connection has a pre-seeded peer mapping; packet tests cover alias allocation.
            clients = []
            for i in range(count):
                client = socket.socket()
                client.bind(("127.0.0.1", 0))
                table.next_port = client.getsockname()[1]
                flow = table.incoming(parse_tcp(packet("127.0.0.1", client.getsockname()[1],
                                                      f"1.1.1.{i + 1}")))
                clients.append((client, flow))
            relay.start()
            def exchange(item):
                client, flow = item
                message = repr(flow.key).encode() * 100
                with client:
                    client.settimeout(5)
                    client.connect(relay.address)
                    client.sendall(message)
                    client.shutdown(socket.SHUT_WR)
                    response = bytearray()
                    while chunk := client.recv(4096):
                        response.extend(chunk)
                    return response == message
            try:
                with ThreadPoolExecutor(max_workers=count) as executor:
                    self.assertTrue(all(executor.map(exchange, clients)))
            finally:
                relay.close()
        self.assertEqual(len(requests), count)
        self.assertEqual(len({r.split(b"\r\n")[0] for r in requests}), count)

    def test_unmapped_peer_is_rejected_before_proxy_connection(self):
        stop = threading.Event()
        relay = Relay(("127.0.0.1", 0), ("127.0.0.1", 9), FlowTable(), stop)
        relay.start()
        try:
            with socket.create_connection(relay.address, timeout=2) as client:
                try:
                    self.assertEqual(client.recv(1), b"")
                except ConnectionResetError:
                    pass
        finally:
            relay.close()

    def test_idle_timeout_is_bounded(self):
        client, left = socket.socketpair()
        right, upstream = socket.socketpair()
        try:
            with self.assertRaises(TimeoutError):
                pump(left, right, threading.Event(), idle_timeout=0.03)
        finally:
            for sock in (client, left, right, upstream):
                sock.close()

    def test_stop_interrupts_idle_pump_and_retains_byte_counts(self):
        client, left = socket.socketpair()
        right, upstream = socket.socketpair()
        stop, counts = threading.Event(), [0, 0]
        errors = []
        def run():
            try:
                pump(left, right, stop, counts=counts)
            except BaseException as exc:
                errors.append(exc)
        worker = threading.Thread(target=run)
        worker.start()
        try:
            upstream.settimeout(2)
            client.sendall(b"cancel-me")
            self.assertEqual(upstream.recv(9), b"cancel-me")
            stop.set()
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertFalse(errors)
            self.assertEqual(counts[0], 9)
        finally:
            stop.set()
            for sock in (client, left, right, upstream):
                sock.close()
            worker.join(2)

    def test_dns_tcp_stream_uses_mihomo_dns_without_connect_handshake(self):
        query=dns_query()
        response=query[:2]+b"\x81\x80"+query[4:]
        def handler(sock):
            size=struct.unpack("!H",read_exact(sock,2))[0]
            self.assertEqual(read_exact(sock,size),query)
            sock.sendall(struct.pack("!H",len(response))+response)
            sock.shutdown(socket.SHUT_WR)
        with server(handler) as dns:
            client=socket.socket(); client.bind(("127.0.0.1",0)); source_port=client.getsockname()[1]
            table=FlowTable(first_port=source_port,last_port=source_port)
            table.incoming(parse_tcp(packet("127.0.0.1",source_port,"192.168.137.1",53)))
            relay=Relay(("127.0.0.1",0),("127.0.0.1",9),table,threading.Event(),dns_upstream=dns)
            relay.start()
            try:
                with client:
                    client.settimeout(3); client.connect(relay.address)
                    client.sendall(struct.pack("!H",len(query))+query)
                    client.shutdown(socket.SHUT_WR)
                    size=struct.unpack("!H",read_exact(client,2))[0]
                    self.assertEqual(read_exact(client,size),response)
            finally: relay.close()

    def test_explicit_local_benchmark_route_skips_remote_proxy(self):
        def handler(sock):
            self.assertEqual(read_exact(sock,4),b"ping")
            sock.sendall(b"pong"); sock.shutdown(socket.SHUT_WR)
        with server(handler) as target:
            client=socket.socket(); client.bind(("127.0.0.1",0)); source_port=client.getsockname()[1]
            table=FlowTable(first_port=source_port,last_port=source_port)
            table.incoming(parse_tcp(packet("127.0.0.1",source_port,"198.19.255.254",18080)))
            relay=Relay(("127.0.0.1",0),("127.0.0.1",9),table,threading.Event(),
                        local_targets={("198.19.255.254",18080):target})
            relay.start()
            try:
                with client:
                    client.settimeout(3); client.connect(relay.address); client.sendall(b"ping")
                    client.shutdown(socket.SHUT_WR); self.assertEqual(read_exact(client,4),b"pong")
            finally: relay.close()


if __name__ == "__main__":
    unittest.main()
