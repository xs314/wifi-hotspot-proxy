import contextlib
import ctypes
import socket
import struct
import sys
import threading
import time
import unittest

from transparent.engine import full_filter, gateway_dns_filter, return_filter
from transparent.flows import FlowError, FlowTable
from transparent.packets import PacketError, checksum, parse_tcp, parse_udp, udp_packet
from transparent.socks import UdpAssociation, decode_address, decode_udp, encode_address, encode_udp, read_exact
from transparent.udp import UdpBridge, check_dns_response, dns_query, truncate_dns
from transparent.windivert import Address, WinDivert, default_dll
from transparent.tests.test_packets_flows import packet
from transparent.tests.test_relay import server


class UdpPacketTests(unittest.TestCase):
    def test_packet_build_parse_and_checksums(self):
        for payload in (b"", b"odd", bytes(range(256))):
            raw=udp_packet("1.1.1.1",443,"192.168.137.47",55111,payload)
            p=parse_udp(raw)
            self.assertEqual(p.key,("1.1.1.1",443,"192.168.137.47",55111))
            self.assertEqual(p.payload,payload)
            self.assertEqual(checksum(raw[:20]),0)
            pseudo=raw[12:20]+struct.pack("!BBH",0,17,len(raw)-20)
            self.assertEqual(checksum(pseudo+raw[20:]),0)

    def test_invalid_lengths_fragments_and_protocol(self):
        raw=udp_packet("1.1.1.1",53,"192.168.137.47",55000,b"data")
        for n in range(len(raw)):
            with self.assertRaises(PacketError): parse_udp(raw[:n])
        for offset,value in ((6,0x20),(9,6),(25,7)):
            data=bytearray(raw); data[offset]=value
            with self.assertRaises(PacketError): parse_udp(bytes(data))


class SocksTests(unittest.TestCase):
    def test_address_formats_and_malformed_datagrams(self):
        for host in ("1.1.1.1","2001:db8::1"):
            wire=encode_address(host,443)
            self.assertEqual(decode_address(wire),(host,443,len(wire)))
            self.assertEqual(decode_udp(encode_udp(host,443,b"hello")),(host,443,b"hello"))
        self.assertEqual(decode_address(b"\x03\x03abc\x00\x35"),("abc",53,7))
        for wire in (b"",b"\0\0\x01\x01"+b"a"*6,b"\0\0\0\x07",b"\0\0\0\x01"):
            with self.assertRaises(ValueError): decode_udp(wire)

    def test_association_real_local_datagram_and_control_lifetime(self):
        udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); udp.bind(("127.0.0.1",0)); udp.settimeout(3)
        received=[]
        def handler(control):
            self.assertEqual(read_exact(control,3),b"\x05\x01\x00")
            control.sendall(b"\x05"); time.sleep(.01); control.sendall(b"\x00")
            self.assertEqual(read_exact(control,10),b"\x05\x03\x00\x01"+b"\0"*6)
            control.sendall(b"\x05\x00\x00"+encode_address("0.0.0.0",udp.getsockname()[1]))
            data,peer=udp.recvfrom(65535); received.append(decode_udp(data))
            udp.sendto(encode_udp("1.1.1.1",443,b"reply"),peer)
            self.assertEqual(control.recv(1),b"")
        try:
            with server(handler) as proxy:
                a=UdpAssociation(proxy)
                try:
                    a.send(("1.1.1.1",443),b"request")
                    self.assertEqual(a.receive(),("1.1.1.1",443,b"reply"))
                finally: a.close()
        finally: udp.close()
        self.assertEqual(received,[("1.1.1.1",443,b"request")])

    def test_refused_authentication_is_not_direct_fallback(self):
        def handler(sock):
            read_exact(sock,3); sock.sendall(b"\x05\xff")
        with server(handler) as proxy:
            with self.assertRaises(ConnectionError): UdpAssociation(proxy)


class DnsTests(unittest.TestCase):
    def test_response_validation_and_tcp_retry(self):
        query=dns_query()
        response=query[:2]+b"\x81\x80"+query[4:]
        check_dns_response(query,response)
        truncated=truncate_dns(query,response+b"x"*2000)
        self.assertEqual(truncated[:2],query[:2])
        self.assertTrue(truncated[2]&2)
        self.assertEqual(struct.unpack_from("!HHH",truncated,6),(0,0,0))
        self.assertLess(len(truncated),512)
        with self.assertRaises(ValueError): check_dns_response(query,b"bad")
        with self.assertRaises(ValueError): check_dns_response(query,b"xx"+response[2:])

    def test_dns_bridge_preserves_phone_tuple_and_transaction_id(self):
        resolver=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); resolver.bind(("127.0.0.1",0)); resolver.settimeout(3)
        query=dns_query(); response=query[:2]+b"\x81\x80"+query[4:]
        def respond():
            data,peer=resolver.recvfrom(2048)
            resolver.sendto(data[:2]+b"\x81\x80"+data[4:],peer)
        thread=threading.Thread(target=respond); thread.start()
        got=[]; ready=threading.Event(); stop=threading.Event()
        def deliver(raw): got.append(parse_udp(raw)); ready.set()
        bridge=UdpBridge(("127.0.0.1",9),resolver.getsockname(),stop,deliver)
        try:
            bridge.submit(parse_udp(udp_packet("192.168.137.47",45000,"192.168.137.1",53,query)))
            self.assertTrue(ready.wait(3))
            self.assertEqual(got[0].key,("192.168.137.1",53,"192.168.137.47",45000))
            self.assertEqual(got[0].payload,response)
            self.assertEqual(bridge.snapshot()["dns_received"],1)
        finally:
            bridge.close(); thread.join(3); resolver.close()
        self.assertEqual(bridge.snapshot()["sessions"],0)

    def test_bad_dns_query_is_rejected(self):
        bridge=UdpBridge(("127.0.0.1",9),("127.0.0.1",9),threading.Event(),lambda _:None)
        with self.assertRaises(ValueError):
            bridge.submit(parse_udp(udp_packet("192.168.137.47",45000,"192.168.137.1",53,b"bad")))

    def test_dns_burst_exceeding_udp_limit_uses_bounded_worker_pool(self):
        count=192
        resolver=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        resolver.bind(("127.0.0.1",0)); resolver.settimeout(5)
        errors=[]
        def respond():
            try:
                for _ in range(count):
                    data,peer=resolver.recvfrom(2048)
                    resolver.sendto(data[:2]+b"\x81\x80"+data[4:],peer)
            except BaseException as exc: errors.append(exc)
        worker=threading.Thread(target=respond); worker.start()
        delivered=set(); lock=threading.Lock(); ready=threading.Event()
        def deliver(raw):
            p=parse_udp(raw)
            with lock:
                delivered.add((p.destination_port,int.from_bytes(p.payload[:2],"big")))
                if len(delivered)==count: ready.set()
        bridge=UdpBridge(("127.0.0.1",9),resolver.getsockname(),threading.Event(),deliver,max_sessions=1)
        try:
            for i in range(count):
                bridge.submit(parse_udp(udp_packet("192.168.137.47",40000+i,"192.168.137.1",53,dns_query(ident=i))))
            self.assertTrue(ready.wait(5))
            self.assertEqual(delivered,{(40000+i,i) for i in range(count)})
            self.assertEqual(bridge.snapshot()["sessions"],0)
            self.assertEqual(bridge.snapshot()["dns_workers"],8)
            self.assertEqual(bridge.snapshot()["dropped"],0)
        finally:
            bridge.close(); worker.join(6); resolver.close()
        self.assertFalse(errors)

    def test_socks_udp_bridge_isolates_two_phones_with_identical_ports(self):
        def handler(control):
            self.assertEqual(read_exact(control,3),b"\x05\x01\x00")
            control.sendall(b"\x05\x00")
            read_exact(control,10)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as transport:
                transport.bind(("127.0.0.1",0)); transport.settimeout(3)
                control.sendall(b"\x05\x00\x00"+encode_address("127.0.0.1",transport.getsockname()[1]))
                data,peer=transport.recvfrom(65535)
                host,port,payload=decode_udp(data)
                self.assertEqual(host,"198.18.0.5")
                # The local mihomo core restores the fake-IP in its reply envelope.
                transport.sendto(encode_udp(host,port,payload+b"-reply"),peer)
                self.assertEqual(control.recv(1),b"")
        with server(handler,count=2) as proxy:
            got=[]; lock=threading.Lock(); ready=threading.Event(); stop=threading.Event()
            def deliver(raw):
                with lock:
                    got.append(parse_udp(raw))
                    if len(got)==2: ready.set()
            bridge=UdpBridge(proxy,("127.0.0.1",9),stop,deliver)
            try:
                for suffix in (47,48):
                    bridge.submit(parse_udp(udp_packet(f"192.168.137.{suffix}",45000,"198.18.0.5",443,str(suffix).encode())))
                self.assertTrue(ready.wait(3))
                self.assertEqual({(p.destination,p.destination_port,p.source,p.payload) for p in got},
                                 {("192.168.137.47",45000,"198.18.0.5",b"47-reply"),
                                  ("192.168.137.48",45000,"198.18.0.5",b"48-reply")})
            finally: bridge.close()
            self.assertEqual(bridge.snapshot()["sessions"],0)

    def test_one_phone_udp_port_keeps_same_association_across_destinations(self):
        peers=[]
        def handler(control):
            read_exact(control,3); control.sendall(b"\x05\x00"); read_exact(control,10)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as transport:
                transport.bind(("127.0.0.1",0)); transport.settimeout(3)
                control.sendall(b"\x05\x00\x00"+encode_address("127.0.0.1",transport.getsockname()[1]))
                for _ in range(2):
                    data,peer=transport.recvfrom(65535); peers.append(peer)
                    host,port,payload=decode_udp(data)
                    # A peer/relay may answer from a different UDP source port.
                    transport.sendto(encode_udp(host,port+1,payload+b"-reply"),peer)
                self.assertEqual(control.recv(1),b"")
        with server(handler) as proxy:
            received=[]; ready=threading.Event(); stop=threading.Event()
            def deliver(raw):
                received.append(parse_udp(raw))
                if len(received)==2: ready.set()
            bridge=UdpBridge(proxy,("127.0.0.1",9),stop,deliver)
            try:
                bridge.submit(parse_udp(udp_packet("192.168.137.47",45000,"1.1.1.1",3478,b"stun")))
                bridge.submit(parse_udp(udp_packet("192.168.137.47",45000,"8.8.8.8",22000,b"media")))
                self.assertTrue(ready.wait(3))
                self.assertEqual(len(set(peers)),1)
                self.assertEqual(bridge.snapshot()["sessions"],1)
                self.assertEqual({(p.source,p.source_port,p.destination_port,p.payload) for p in received},
                                 {("1.1.1.1",3479,45000,b"stun-reply"),("8.8.8.8",22001,45000,b"media-reply")})
            finally: bridge.close()

    def test_one_way_media_sender_not_throttled_by_receive_timeout(self):
        count=160
        complete=threading.Event()
        def handler(control):
            read_exact(control,3); control.sendall(b"\x05\x00"); read_exact(control,10)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as transport:
                transport.bind(("127.0.0.1",0)); transport.settimeout(3)
                control.sendall(b"\x05\x00\x00"+encode_address("127.0.0.1",transport.getsockname()[1]))
                received=set()
                for _ in range(count):
                    data,_peer=transport.recvfrom(65535)
                    _host,_port,payload=decode_udp(data); received.add(int.from_bytes(payload,"big"))
                self.assertEqual(received,set(range(count)))
                complete.set(); self.assertEqual(control.recv(1),b"")
        with server(handler) as proxy:
            bridge=UdpBridge(proxy,("127.0.0.1",9),threading.Event(),lambda _:None)
            try:
                for i in range(count):
                    bridge.submit(parse_udp(udp_packet("192.168.137.47",45000,"1.1.1.1",3478,i.to_bytes(4,"big"))))
                    time.sleep(.002)
                self.assertTrue(complete.wait(3))
            finally: bridge.close()
            self.assertEqual(bridge.snapshot()["sent"],count)
            self.assertEqual(bridge.snapshot()["dropped"],0)


@unittest.skipUnless(sys.platform=="win32" and default_dll().is_file(),"Windows DLL required")
class FullFilterTests(unittest.TestCase):
    def setUp(self):
        self.api=WinDivert(default_dll())
        self.evaluate=self.api.dll.WinDivertHelperEvalFilter
        self.evaluate.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_uint,ctypes.POINTER(Address)]
        self.evaluate.restype=ctypes.c_int

    def matches(self,expression,raw,outbound=True):
        address=Address.injection(22,0,outbound=outbound)
        buffer=ctypes.create_string_buffer(raw)
        return bool(self.evaluate(expression.encode(),buffer,len(raw),ctypes.byref(address)))

    def test_public_fake_ip_all_ports_lan_bypass_and_host_exclusion(self):
        for protocol in (6,17):
            expression=full_filter("192.168.137.0/24",protocol,gateway="192.168.137.1")
            self.api.validate_filter(expression,1)
            for destination,expected in (("1.1.1.1",True),("198.18.0.5",True),("198.19.1.5",True),
                                         ("192.168.1.1",False),("10.0.0.1",False),("127.0.0.1",False),
                                         ("224.0.0.251",False),("255.255.255.255",False)):
                raw=packet(destination=destination,dport=23456) if protocol==6 else udp_packet("192.168.137.47",45000,destination,23456,b"data")
                self.assertEqual(self.matches(expression,raw),expected,(protocol,destination))
            raw=packet(source="192.0.2.25") if protocol==6 else udp_packet("192.0.2.25",45000,"1.1.1.1",443,b"data")
            self.assertFalse(self.matches(expression,raw))
            raw=packet(source="192.168.137.1") if protocol==6 else udp_packet("192.168.137.1",45000,"1.1.1.1",443,b"data")
            self.assertFalse(self.matches(expression,raw))

    def test_gateway_dns_only_selected_inbound_queries(self):
        expression=gateway_dns_filter("192.168.137.0/24","192.168.137.1")
        self.api.validate_filter(expression,0)
        for source in ("192.168.137.47","192.168.137.48"):
            raw=udp_packet(source,44000,"192.168.137.1",53,dns_query())
            self.assertTrue(self.matches(expression,raw,outbound=False))
            self.assertFalse(self.matches(expression,raw,outbound=True))
        self.assertFalse(self.matches(expression,udp_packet("192.168.137.1",44000,"192.168.137.1",53,dns_query()),False))


class RecycledPortTests(unittest.TestCase):
    def test_full_mode_does_not_recycle_before_close_grace(self):
        table=FlowTable(first_port=20000,last_port=20000,close_grace=240,reuse_expired_ports=True)
        now=time.monotonic(); flow=table.incoming(parse_tcp(packet()),now); flow.closed=now
        with self.assertRaises(FlowError): table.incoming(parse_tcp(packet(destination="8.8.8.8")),now+239)
        new=table.incoming(parse_tcp(packet(destination="8.8.8.8")),now+241)
        self.assertEqual(new.alias_port,20000)


if __name__=="__main__": unittest.main()
