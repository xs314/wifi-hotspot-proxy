"""Packet decisions independent of driver handles, plus filter construction."""

from .flows import FlowTable
from .packets import parse_tcp, rewrite
import ipaddress

# LAN, non-unicast and special-use ranges stay on the original path.
SPECIAL = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
           "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
           "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
           "224.0.0.0/4", "240.0.0.0/4")


def address_range(network: str, field: str = "ip.DstAddr") -> str:
    value = ipaddress.IPv4Network(network)
    return f"({field} >= {value.network_address} and {field} <= {value.broadcast_address})"


def address_match(field: str, value: str) -> str:
    return address_range(value, field) if "/" in value else f"{field} == {ipaddress.IPv4Address(value)}"


def full_filter(client: str, protocol: int, fake_range: str = "198.18.0.0/15", gateway: str | None = None) -> str:
    ranges = [ipaddress.IPv4Network(n) for n in SPECIAL]
    public = " and ".join(f"(ip.DstAddr < {n.network_address} or ip.DstAddr > {n.broadcast_address})" for n in ranges)
    exclude_host = f"and ip.SrcAddr != {gateway} " if gateway else ""
    return (f"ip and ip.Protocol == {protocol} and {address_match('ip.SrcAddr', client)} {exclude_host}"
            f"and (({public}) or {address_range(fake_range)})")


def gateway_dns_filter(client: str, gateway: str) -> str:
    return (f"inbound and ip and {address_match('ip.SrcAddr', client)} and ip.SrcAddr != {gateway} and ip.DstAddr == {gateway} "
            "and ((tcp and tcp.DstPort == 53) or (udp and udp.DstPort == 53))")


def forward_filter(client: str, targets: list[str], ports: list[int]) -> str:
    expression = f"ip and tcp and ip.SrcAddr == {client}"
    if targets:
        expression += " and (" + " or ".join(f"ip.DstAddr == {ip}" for ip in targets) + ")"
    if ports:
        expression += " and (" + " or ".join(f"tcp.DstPort == {p}" for p in ports) + ")"
    return expression


def return_filter(client: str, gateway: str, relay_port: int) -> str:
    return (f"outbound and ip and tcp and ip.SrcAddr == {gateway} "
            f"and tcp.SrcPort == {relay_port} and {address_match('ip.DstAddr', client)}")


def quic_filter(client: str, targets: list[str]) -> str:
    if not targets:
        raise ValueError("QUIC suppression requires explicit target IPs")
    return (f"ip and udp and ip.SrcAddr == {client} and udp.DstPort == 443 and (" +
            " or ".join(f"ip.DstAddr == {ip}" for ip in targets) + ")")


class Translator:
    def __init__(self, gateway: str, relay_port: int, table: FlowTable):
        self.gateway, self.relay_port, self.table = gateway, relay_port, table

    def incoming(self, raw: bytes) -> bytes:
        packet = parse_tcp(raw)
        flow = self.table.incoming(packet)
        return rewrite(packet, destination=self.gateway,
                       source_port=flow.alias_port, destination_port=self.relay_port)

    def outgoing(self, raw: bytes) -> bytes:
        packet = parse_tcp(raw)
        if packet.source != self.gateway or packet.source_port != self.relay_port:
            raise ValueError("packet did not originate from relay")
        flow = self.table.outgoing(packet.destination, packet.destination_port)
        return rewrite(packet, source=flow.key[2], source_port=flow.key[3],
                       destination_port=flow.key[1])
