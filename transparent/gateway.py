"""IPv4 TCP/UDP gateway mode, with local mihomo DNS and cooperative stop."""

import logging
import socket
import struct
import threading
import time

from .engine import Translator, full_filter, gateway_dns_filter, return_filter
from .flows import FlowError, FlowTable, UnmappedFlow
from .packets import PacketError, parse_tcp, parse_udp, tcp_reset
from .relay import Relay
from .socks import UdpAssociation, read_exact
from .udp import UdpBridge, check_dns_response, dns_query
from .windivert import Address, NETWORK, NETWORK_FORWARD, SEND_ONLY

LOG = logging.getLogger(__name__)


def preflight(proxy, dns):
    query = dns_query()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(query, dns)
        response, _ = sock.recvfrom(65535)
        check_dns_response(query, response)
    with socket.create_connection(dns, timeout=5) as sock:
        sock.sendall(struct.pack("!H", len(query)) + query)
        check_dns_response(query, read_exact(sock, struct.unpack("!H", read_exact(sock, 2))[0]))
    association = UdpAssociation(proxy, timeout=5)
    try:
        association.send(("1.1.1.1", 53), query)
        host, port, response = association.receive()
        if (host, port) != ("1.1.1.1", 53):
            raise ValueError("UDP preflight received an unrelated reply")
        check_dns_response(query, response)
    finally:
        association.close()
    LOG.info("FULL preflight passed: mihomo DNS UDP/TCP and actual SOCKS5 UDP reply")


def run_full(args, nic, api, scope: str) -> int:
    proxy = args.proxy_host, args.proxy_port
    dns = args.dns_host, args.dns_port
    expressions = {
        "tcp": (full_filter(scope, 6, args.fake_ip_range, args.gateway), NETWORK_FORWARD),
        "udp": (full_filter(scope, 17, args.fake_ip_range, args.gateway), NETWORK_FORWARD),
        "dns": (gateway_dns_filter(scope, args.gateway), NETWORK),
        "return": (return_filter(scope, args.gateway, args.relay_port), NETWORK),
    }
    for expression, layer in expressions.values():
        api.validate_filter(expression, layer)
    preflight(proxy, dns)
    stop, lock = threading.Event(), threading.Lock()
    handles, threads, failures = [], [], []
    counters = {"tcp": 0, "udp": 0, "dns": 0, "return": 0, "rejected": 0, "old_stream_reset": 0}
    table = FlowTable(max_flows=2048, idle_timeout=1900, close_grace=240,
                      excluded_ports=(args.relay_port,), reuse_expired_ports=True)
    translator = Translator(args.gateway, args.relay_port, table)
    relay, bridge = None, None

    def capture(handle, kind, sender):
        while True:
            try:
                raw, address = handle.recv()
            except OSError as exc:
                if not stop.is_set():
                    LOG.exception("FULL capture failed kind=%s", kind)
                    failures.append(str(exc))
                    stop.set()
                return
            if stop.is_set():
                # Let queued original requests resume their existing route on shutdown.
                if kind != "return":
                    try:
                        handle.send(raw, address)
                    except OSError:
                        pass
                continue
            try:
                if kind == "return":
                    handle.send(translator.outgoing(raw), Address.injection(nic["InterfaceIndex"], 0, outbound=True))
                elif len(raw) >= 20 and raw[9] == 17:
                    bridge.submit(parse_udp(raw))
                else:
                    rewritten = translator.incoming(raw)
                    sender.send(rewritten, Address.injection(nic["InterfaceIndex"], 0, outbound=False))
                with lock:
                    counters[kind] += 1
            except UnmappedFlow:
                try:
                    reset = tcp_reset(parse_tcp(raw))
                    if reset is not None:
                        sender.send(reset, Address.injection(nic["InterfaceIndex"], 0, outbound=True))
                        with lock:
                            counters["old_stream_reset"] += 1
                except OSError as exc:
                    failures.append(str(exc))
                    stop.set()
            except (PacketError, FlowError, ValueError) as exc:
                with lock:
                    counters["rejected"] += 1
                    count = counters["rejected"]
                if count <= 10 or count % 100 == 0:
                    LOG.warning("FULL rejected kind=%s count=%d reason=%s", kind, count, exc)
            except OSError as exc:
                LOG.exception("FULL injection failed; stopping")
                failures.append(str(exc))
                stop.set()

    try:
        relay = Relay((args.gateway, args.relay_port), proxy, table, stop,
                      dns_upstream=dns, idle_timeout=1800,
                      local_targets=({("198.19.255.254", args.benchmark_port): (args.gateway, args.benchmark_port)}
                                     if args.benchmark_port else None))
        sender = api.open("false", NETWORK, priority=-200, flags=SEND_ONLY)
        handles.append(sender)
        def deliver(raw):
            sender.send(raw, Address.injection(nic["InterfaceIndex"], 0, outbound=True, protocol=17))
        bridge = UdpBridge(proxy, dns, stop, deliver)
        relay.start()
        # Return handling is ready before client traffic starts being diverted.
        for kind in ("return", "dns", "udp", "tcp"):
            expression, layer = expressions[kind]
            handle = api.open(expression, layer)
            handles.append(handle)
            thread = threading.Thread(target=capture, args=(handle, kind, sender), daemon=True)
            threads.append(thread)
            thread.start()
        LOG.info("FULL ACTIVE scope=%s gateway=%s DNS=%s:%s fake_range=%s seconds=%s; IPv4 public/fake-IP TCP+UDP, gateway DNS; LAN bypass",
                 scope, args.gateway, *dns, args.fake_ip_range, args.seconds)
        deadline = time.monotonic() + args.seconds if args.seconds else float("inf")
        next_report = time.monotonic() + 5
        while time.monotonic() < deadline and not stop.wait(0.2):
            if args.stop_file and args.stop_file.exists():
                LOG.info("FULL stop file received: %s", args.stop_file)
                break
            if time.monotonic() >= next_report:
                with lock:
                    snapshot = dict(counters)
                LOG.info("FULL packets=%s flows=%s udp=%s", snapshot, table.snapshot(), bridge.snapshot())
                next_report = time.monotonic() + 5
    except KeyboardInterrupt:
        LOG.info("FULL interrupted")
    finally:
        stop.set()
        for handle in handles:
            handle.shutdown_recv()
        if relay is not None:
            relay.close()
        if bridge is not None:
            bridge.close()
        for thread in threads:
            thread.join(2)
        for handle in reversed(handles):
            handle.close()
        LOG.info("FULL STOPPED packets=%s udp=%s; new connections resume ICS; existing flows must reconnect",
                 counters, bridge.snapshot() if bridge else {})
    return 1 if failures else 0
