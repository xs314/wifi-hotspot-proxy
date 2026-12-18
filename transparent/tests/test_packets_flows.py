import ipaddress
import struct
import time
import unittest

from transparent.engine import Translator
from transparent.flows import FlowError, FlowTable
from transparent.packets import ACK, FIN, RST, SYN, PacketError, checksum, parse_tcp, rewrite, tcp_reset


def packet(source="192.168.137.47", sport=45000, destination="1.1.1.1",
           dport=443, flags=SYN, seq=123, payload=b"", options=b""):
    ihl = 20 + len(options)
    ip = struct.pack("!BBHHHBBH4s4s", 0x40 | (ihl // 4), 0, ihl + 20 + len(payload),
                     71, 0x4000, 64, 6, 0, ipaddress.IPv4Address(source).packed,
                     ipaddress.IPv4Address(destination).packed) + options
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 65535, 0, 0)
    raw = ip + tcp + payload
    return rewrite(parse_tcp(raw))


class PacketTests(unittest.TestCase):
    def assert_checksums(self, raw):
        p = parse_tcp(raw)
        self.assertEqual(checksum(raw[:p.ip_header]), 0)
        pseudo = raw[12:20] + struct.pack("!BBH", 0, 6, len(raw) - p.ip_header)
        self.assertEqual(checksum(pseudo + raw[p.ip_header:]), 0)

    def test_round_trip_with_odd_payload_and_ip_options(self):
        original = packet(payload=b"odd\0payload", options=b"\x01\x01\x01\x00")
        table = FlowTable()
        engine = Translator("192.168.137.1", 17890, table)
        local = engine.incoming(original)
        p = parse_tcp(local)
        self.assertEqual((p.source, p.source_port, p.destination, p.destination_port),
                         ("192.168.137.47", 20000, "192.168.137.1", 17890))
        self.assertEqual(p.raw[p.ip_header + p.tcp_header:], b"odd\0payload")
        self.assert_checksums(local)
        response = packet("192.168.137.1", 17890, "192.168.137.47", 20000,
                          flags=SYN | ACK, payload=b"reply")
        restored = engine.outgoing(response)
        p = parse_tcp(restored)
        self.assertEqual(p.key, ("1.1.1.1", 443, "192.168.137.47", 45000))
        self.assert_checksums(restored)

    def test_short_and_invalid_headers(self):
        raw = packet()
        for length in range(40):
            with self.subTest(length=length), self.assertRaises(PacketError):
                parse_tcp(raw[:length])
        for offset, value in ((0, 0x44), (9, 17), (32, 0x40), (32, 0xF0)):
            data = bytearray(raw)
            data[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(PacketError):
                parse_tcp(bytes(data))

    def test_fragments_are_not_parsed_as_tcp(self):
        for flags in (0x2000, 0x0001):
            raw = bytearray(packet())
            struct.pack_into("!H", raw, 6, flags)
            with self.assertRaisesRegex(PacketError, "fragment"):
                parse_tcp(bytes(raw))

    def test_captured_trailing_bytes_are_ignored(self):
        raw = packet(payload=b"real")
        self.assertEqual(parse_tcp(raw + b"padding").raw, raw)

    def test_untracked_stream_reset_sequence_and_no_rst_loop(self):
        raw=bytearray(packet(flags=ACK,seq=500))
        struct.pack_into("!I",raw,28,900)
        reset=parse_tcp(tcp_reset(parse_tcp(bytes(raw))))
        self.assertEqual(reset.key,("1.1.1.1",443,"192.168.137.47",45000))
        self.assertEqual((reset.sequence,reset.flags),(900,RST))
        self.assert_checksums(reset.raw)
        reset=parse_tcp(tcp_reset(parse_tcp(packet(flags=SYN,seq=0xFFFFFFFF))))
        self.assertEqual((reset.sequence,reset.flags),(0,RST|ACK))
        self.assertEqual(struct.unpack_from("!I",reset.raw,28)[0],0)
        self.assertIsNone(tcp_reset(parse_tcp(packet(flags=RST))))


class FlowTests(unittest.TestCase):
    def test_all_packets_and_syn_retransmissions_reuse_mapping(self):
        table = FlowTable()
        first = table.incoming(parse_tcp(packet()))
        self.assertIs(table.incoming(parse_tcp(packet())), first)
        self.assertIs(table.incoming(parse_tcp(packet(flags=ACK, payload=b"hello"))), first)
        self.assertEqual(table.size(), 1)

    def test_source_port_reuse_across_targets_and_devices(self):
        table = FlowTable()
        flows = [table.incoming(parse_tcp(raw)) for raw in
                 (packet(), packet(destination="8.8.8.8"), packet(source="192.168.137.48"))]
        self.assertEqual(len({f.alias_port for f in flows}), 3)
        for flow in flows:
            self.assertIs(table.outgoing(*flow.peer), flow)

    def test_missing_syn_and_unknown_reply_are_rejected(self):
        table = FlowTable()
        with self.assertRaises(FlowError):
            table.incoming(parse_tcp(packet(flags=ACK)))
        with self.assertRaises(FlowError):
            table.outgoing("192.168.137.47", 45000)

    def test_duplicate_accept_is_rejected(self):
        table = FlowTable()
        flow = table.incoming(parse_tcp(packet()))
        self.assertIs(table.accept(flow.peer), flow)
        with self.assertRaises(FlowError):
            table.accept(flow.peer)

    def test_new_syn_does_not_replace_active_tuple(self):
        table = FlowTable()
        table.incoming(parse_tcp(packet(seq=100)))
        with self.assertRaises(FlowError):
            table.incoming(parse_tcp(packet(seq=101)))

    def test_closed_tuple_gets_new_alias_and_late_reply_isolated(self):
        table = FlowTable()
        old = table.incoming(parse_tcp(packet(seq=100)))
        table.close(old)
        new = table.incoming(parse_tcp(packet(seq=101)))
        self.assertNotEqual(old.alias_port, new.alias_port)
        self.assertIs(table.outgoing(*old.peer), old)
        self.assertIs(table.outgoing(*new.peer), new)

    def test_fin_keeps_reverse_mapping_for_half_close(self):
        table = FlowTable()
        flow = table.incoming(parse_tcp(packet()))
        table.incoming(parse_tcp(packet(flags=ACK | FIN)))
        self.assertIsNone(flow.closed)
        self.assertIs(table.outgoing(*flow.peer), flow)

    def test_closed_and_idle_entries_expire_without_reusing_alias(self):
        table = FlowTable(close_grace=5, idle_timeout=30)
        now = time.monotonic()
        flow = table.incoming(parse_tcp(packet()), now)
        table.incoming(parse_tcp(packet(flags=RST)), now + 1)
        with self.assertRaises(FlowError):
            table.outgoing(*flow.peer, now + 7)
        next_flow = table.incoming(parse_tcp(packet()), now + 8)
        self.assertNotEqual(flow.alias_port, next_flow.alias_port)
        with self.assertRaises(FlowError):
            table.outgoing(*next_flow.peer, now + 40)

    def test_active_capacity(self):
        table = FlowTable(max_flows=1)
        table.incoming(parse_tcp(packet()))
        with self.assertRaisesRegex(FlowError, "full"):
            table.incoming(parse_tcp(packet(destination="8.8.8.8")))

    def test_closed_quarantine_does_not_consume_active_capacity(self):
        table = FlowTable(max_flows=1, close_grace=240)
        for index in range(2200):
            flow=table.incoming(parse_tcp(packet(sport=10000+index)))
            table.close(flow)
        stats=table.snapshot()
        self.assertEqual(stats["active"],0)
        self.assertEqual(stats["quarantine"],2200)
        active=table.incoming(parse_tcp(packet(sport=40000)))
        self.assertEqual(table.snapshot()["active"],1)
        with self.assertRaisesRegex(FlowError,"full"):
            table.incoming(parse_tcp(packet(sport=40001)))
        table.close(active)
        table.incoming(parse_tcp(packet(sport=40001)))

    def test_alias_port_exhaustion(self):
        table = FlowTable(first_port=20000, last_port=20001, excluded_ports=(20000,))
        self.assertEqual(table.incoming(parse_tcp(packet())).alias_port, 20001)
        with self.assertRaisesRegex(FlowError, "exhausted"):
            table.incoming(parse_tcp(packet(destination="8.8.8.8")))


if __name__ == "__main__":
    unittest.main()
