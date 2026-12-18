"""IPv4/TCP parsing and address translation, independent of WinDivert."""

from dataclasses import dataclass
import ipaddress
import struct

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


class PacketError(ValueError):
    pass


def checksum(data: bytes | bytearray) -> int:
    if len(data) & 1:
        data = data + b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


@dataclass(frozen=True)
class TcpPacket:
    raw: bytes
    ip_header: int
    tcp_header: int
    source: str
    destination: str
    source_port: int
    destination_port: int
    sequence: int
    flags: int

    @property
    def initial_syn(self) -> bool:
        return bool(self.flags & SYN) and not bool(self.flags & (ACK | RST | FIN))

    @property
    def key(self) -> tuple[str, int, str, int]:
        return self.source, self.source_port, self.destination, self.destination_port


def parse_tcp(raw: bytes) -> TcpPacket:
    if len(raw) < 20 or raw[0] >> 4 != 4:
        raise PacketError("not a complete IPv4 header")
    ihl = (raw[0] & 15) * 4
    total = struct.unpack_from("!H", raw, 2)[0]
    if ihl < 20 or total < ihl + 20 or total > len(raw):
        raise PacketError("invalid IPv4 length")
    # Do not mistake bytes in a later fragment for a TCP header.
    if struct.unpack_from("!H", raw, 6)[0] & 0x3FFF:
        raise PacketError("fragmented IPv4 TCP is unsupported")
    if raw[9] != 6:
        raise PacketError("not TCP")
    thl = (raw[ihl + 12] >> 4) * 4
    if thl < 20 or ihl + thl > total:
        raise PacketError("invalid TCP header length")
    sport, dport, seq = struct.unpack_from("!HHI", raw, ihl)
    return TcpPacket(
        raw[:total], ihl, thl,
        str(ipaddress.IPv4Address(raw[12:16])),
        str(ipaddress.IPv4Address(raw[16:20])),
        sport, dport, seq, raw[ihl + 13],
    )


def rewrite(packet: TcpPacket, *, source: str | None = None,
            destination: str | None = None, source_port: int | None = None,
            destination_port: int | None = None) -> bytes:
    data = bytearray(packet.raw)
    if source is not None:
        data[12:16] = ipaddress.IPv4Address(source).packed
    if destination is not None:
        data[16:20] = ipaddress.IPv4Address(destination).packed
    if source_port is not None:
        struct.pack_into("!H", data, packet.ip_header, source_port)
    if destination_port is not None:
        struct.pack_into("!H", data, packet.ip_header + 2, destination_port)
    data[10:12] = b"\0\0"
    struct.pack_into("!H", data, 10, checksum(data[:packet.ip_header]))
    tcp_offset = packet.ip_header
    data[tcp_offset + 16:tcp_offset + 18] = b"\0\0"
    tcp_length = len(data) - tcp_offset
    pseudo = bytes(data[12:20]) + struct.pack("!BBH", 0, 6, tcp_length)
    struct.pack_into("!H", data, tcp_offset + 16,
                     checksum(pseudo + data[tcp_offset:]))
    return bytes(data)


@dataclass(frozen=True)
class UdpPacket:
    source: str
    destination: str
    source_port: int
    destination_port: int
    payload: bytes

    @property
    def key(self) -> tuple[str, int, str, int]:
        return self.source, self.source_port, self.destination, self.destination_port


def parse_udp(raw: bytes) -> UdpPacket:
    if len(raw) < 28 or raw[0] >> 4 != 4:
        raise PacketError("not a complete IPv4/UDP header")
    ihl = (raw[0] & 15) * 4
    total, fragment = struct.unpack_from("!H2xH", raw, 2)
    if ihl < 20 or ihl + 8 > total or total > len(raw):
        raise PacketError("invalid IPv4 UDP length")
    if fragment & 0x3FFF:
        raise PacketError("fragmented UDP is unsupported")
    if raw[9] != 17:
        raise PacketError("not UDP")
    sport, dport, size = struct.unpack_from("!HHH", raw, ihl)
    if size < 8 or ihl + size != total:
        raise PacketError("invalid UDP length")
    return UdpPacket(str(ipaddress.IPv4Address(raw[12:16])),
                     str(ipaddress.IPv4Address(raw[16:20])), sport, dport,
                     raw[ihl + 8:total])


def udp_packet(source: str, source_port: int, destination: str,
               destination_port: int, payload: bytes, *, ident: int = 0) -> bytes:
    if len(payload) > 65507:
        raise PacketError("UDP payload too large for IPv4")
    src, dst = ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed
    udp_len = len(payload) + 8
    udp = bytearray(struct.pack("!HHHH", source_port, destination_port, udp_len, 0) + payload)
    pseudo = src + dst + struct.pack("!BBH", 0, 17, udp_len)
    struct.pack_into("!H", udp, 6, checksum(pseudo + udp) or 0xFFFF)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len,
                              ident & 0xFFFF, 0, 64, 17, 0, src, dst))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return bytes(ip + udp)


def tcp_reset(packet: TcpPacket) -> bytes | None:
    """Reject pre-existing untracked streams so apps can promptly reconnect."""
    if packet.flags & RST:
        return None
    if packet.flags & ACK:
        sequence = struct.unpack_from("!I", packet.raw, packet.ip_header + 8)[0]
        acknowledgement, flags = 0, RST
    else:
        segment_length = (len(packet.raw) - packet.ip_header - packet.tcp_header +
                          int(bool(packet.flags & SYN)) + int(bool(packet.flags & FIN)))
        sequence, acknowledgement, flags = 0, (packet.sequence + segment_length) & 0xFFFFFFFF, RST | ACK
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0,
                     ipaddress.IPv4Address(packet.destination).packed,
                     ipaddress.IPv4Address(packet.source).packed)
    tcp = struct.pack("!HHIIBBHHH", packet.destination_port, packet.source_port,
                      sequence, acknowledgement, 0x50, flags, 0, 0, 0)
    return rewrite(parse_tcp(ip + tcp))
