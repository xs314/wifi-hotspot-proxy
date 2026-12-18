"""SOCKS5 UDP ASSOCIATE (RFC 1928), without silent direct fallback."""

import ipaddress
import socket
import struct


def read_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("SOCKS5 control connection closed")
        data.extend(chunk)
    return bytes(data)


def encode_address(host: str, port: int) -> bytes:
    value = ipaddress.ip_address(host)
    return bytes([1 if value.version == 4 else 4]) + value.packed + struct.pack("!H", port)


def decode_address(data: bytes, offset: int = 0) -> tuple[str, int, int]:
    if offset >= len(data):
        raise ValueError("missing SOCKS address type")
    kind, offset = data[offset], offset + 1
    if kind in (1, 4):
        size = 4 if kind == 1 else 16
        if len(data) < offset + size + 2:
            raise ValueError("truncated SOCKS IP address")
        host = str(ipaddress.ip_address(data[offset:offset + size]))
        offset += size
    elif kind == 3:
        if offset >= len(data):
            raise ValueError("missing SOCKS domain length")
        size, offset = data[offset], offset + 1
        if size == 0 or len(data) < offset + size + 2:
            raise ValueError("truncated SOCKS domain")
        host = data[offset:offset + size].decode("ascii")
        offset += size
    else:
        raise ValueError("unsupported SOCKS address type")
    return host, struct.unpack_from("!H", data, offset)[0], offset + 2


def read_address(sock: socket.socket) -> tuple[str, int]:
    kind = read_exact(sock, 1)
    if kind in (b"\x01", b"\x04"):
        data = kind + read_exact(sock, (4 if kind == b"\x01" else 16) + 2)
    elif kind == b"\x03":
        size = read_exact(sock, 1)
        data = kind + size + read_exact(sock, size[0] + 2)
    else:
        raise ValueError("unsupported SOCKS bind address")
    return decode_address(data)[:2]


def encode_udp(host: str, port: int, payload: bytes) -> bytes:
    if len(payload) > 65497:
        raise ValueError("SOCKS UDP payload too large")
    return b"\0\0\0" + encode_address(host, port) + payload


def decode_udp(data: bytes) -> tuple[str, int, bytes]:
    if len(data) < 4 or data[:3] != b"\0\0\0":
        raise ValueError("invalid or fragmented SOCKS UDP datagram")
    host, port, offset = decode_address(data, 3)
    return host, port, data[offset:]


class UdpAssociation:
    def __init__(self, proxy: tuple[str, int], timeout: float = 5):
        self.control = socket.create_connection(proxy, timeout=timeout)
        self.udp = None
        try:
            self.control.sendall(b"\x05\x01\x00")
            if read_exact(self.control, 2) != b"\x05\x00":
                raise ConnectionError("SOCKS5 server requires unsupported authentication")
            self.control.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)
            if read_exact(self.control, 3) != b"\x05\x00\x00":
                raise ConnectionError("SOCKS5 UDP ASSOCIATE refused")
            host, port = read_address(self.control)
            try:
                if ipaddress.ip_address(host).is_unspecified:
                    host = proxy[0]
            except ValueError:
                pass
            if port == 0:
                raise ConnectionError("SOCKS5 returned UDP port zero")
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("0.0.0.0", 0))
            self.udp.connect((host, port))
            self.udp.settimeout(timeout)
            self.control.settimeout(None)
        except BaseException:
            self.close()
            raise

    def send(self, target: tuple[str, int], payload: bytes) -> None:
        self.udp.send(encode_udp(*target, payload))

    def receive(self) -> tuple[str, int, bytes]:
        return decode_udp(self.udp.recv(65535))

    def close(self) -> None:
        if self.udp is not None:
            self.udp.close()
        self.control.close()
