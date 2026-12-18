"""Run with python -m transparent --help from the repository root."""

import argparse
import ctypes
import ipaddress
import json
import logging
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time

from .engine import Translator, forward_filter, quic_filter, return_filter
from .flows import FlowError, FlowTable
from .packets import PacketError, SYN, parse_tcp, rewrite
from .relay import Relay, open_connect
from .windivert import (Address, WinDivert, NETWORK, NETWORK_FORWARD,
                        DROP, RECV_ONLY, SEND_ONLY, SNIFF, default_dll)

LOG = logging.getLogger("transparent")


def ipv4(text: str) -> str:
    try:
        return str(ipaddress.IPv4Address(text))
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def port(text: str) -> int:
    try:
        value = int(text)
        if not 1 <= value <= 65535:
            raise ValueError()
        return value
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be 1..65535") from exc


def adapter(gateway: str) -> dict:
    # gateway has already been validated as a literal IPv4 address.
    command = (f"Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{gateway}' "
               "-ErrorAction Stop | Select-Object InterfaceIndex,InterfaceAlias,PrefixLength "
               "| ConvertTo-Json -Compress")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                             "-Command", command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=15)
    if result.returncode:
        raise RuntimeError(f"gateway {gateway} is not a local IPv4 address")
    value = json.loads(result.stdout)
    if isinstance(value, list):
        raise RuntimeError("gateway belongs to multiple adapters")
    return value


def probe(proxy: tuple[str, int], host: str, target_port: int) -> None:
    # Exercise the actual Relay implementation, including original-target lookup.
    target_ip = socket.getaddrinfo(host, target_port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.bind(("127.0.0.1", 0))
    source_port = client.getsockname()[1]
    table = FlowTable(first_port=source_port, last_port=source_port)
    # Seed a mapping as the packet translator would, without loading any driver.
    import struct
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x4000, 64, 6, 0,
                            socket.inet_aton("127.0.0.1"), socket.inet_aton(target_ip))
    tcp_header = struct.pack("!HHIIBBHHH", source_port, target_port, 1, 0, 0x50, SYN, 65535, 0, 0)
    table.incoming(parse_tcp(rewrite(parse_tcp(ip_header + tcp_header))))
    stop = threading.Event()
    relay = Relay(("127.0.0.1", 0), proxy, table, stop)
    relay.start()
    try:
        client.settimeout(10)
        client.connect(relay.address)
        with ssl.create_default_context().wrap_socket(client, server_hostname=host) as tls:
            tls.settimeout(10)
            tls.sendall((f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                         "Connection: close\r\n\r\n").encode("ascii"))
            data = bytearray()
            while True:
                chunk = tls.recv(16384)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > 1024 * 1024:
                    raise RuntimeError("probe response exceeds 1 MiB")
            if not data.startswith(b"HTTP/") or b"\r\n\r\n" not in data:
                raise RuntimeError("probe did not receive a complete HTTP response")
            LOG.info("PROBE via actual relay + mihomo; TLS verified; target=%s received=%d response=%s", target_ip, len(data),
                     bytes(data).split(b"\r\n", 1)[0].decode("ascii", "replace"))
    finally:
        client.close()
        relay.close()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Windows hotspot IPv4 TCP/UDP gateway (no TUN)")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="preflight; does not load driver")
    modes.add_argument("--probe", action="store_true", help="real TLS/HTTP probe through mihomo; no capture")
    modes.add_argument("--observe", action="store_true", help="sniff selected forwarded TCP; requires admin")
    modes.add_argument("--redirect", action="store_true", help="redirect only explicit client/targets; requires admin")
    modes.add_argument("--full", action="store_true", help="all public/fake-IP IPv4 TCP+UDP and gateway DNS; requires admin")
    modes.add_argument("--benchmark", action="store_true", help="only intercept local benchmark target; ordinary app traffic untouched")
    parser.add_argument("--client", type=ipv4)
    parser.add_argument("--all-clients", action="store_true", help="FULL: capture all devices on the hotspot subnet")
    parser.add_argument("--target", type=ipv4, action="append", default=[])
    parser.add_argument("--port", type=port, action="append", default=[])
    parser.add_argument("--gateway", type=ipv4, default="192.168.137.1")
    parser.add_argument("--relay-port", type=port, default=17890)
    parser.add_argument("--proxy-host", type=ipv4, default="127.0.0.1")
    parser.add_argument("--proxy-port", type=port, default=7890)
    parser.add_argument("--dll", type=Path, default=default_dll())
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--dns-host", type=ipv4, default="127.0.0.1")
    parser.add_argument("--dns-port", type=port, default=1053)
    parser.add_argument("--fake-ip-range", default="198.18.0.0/15")
    parser.add_argument("--stop-file", type=Path)
    parser.add_argument("--benchmark-port", type=port,
                        help="FULL only: isolated local test route 198.19.255.254:port (no WAN/node)")
    parser.add_argument("--block-quic", action="store_true",
                        help="temporarily drop only selected client's selected targets on UDP 443")
    parser.add_argument("--probe-host", default="example.com")
    parser.add_argument("--probe-port", type=port, default=443)
    args = parser.parse_args(argv)
    if not ((args.full or args.benchmark) and args.seconds == 0) and not 1 <= args.seconds <= 3600:
        parser.error("--seconds must be 1..3600")
    if args.all_clients and (not args.full or args.client):
        parser.error("--all-clients is exclusive with --client and requires --full")
    if args.full and not (args.client or args.all_clients):
        parser.error("--full requires --client or --all-clients")
    if args.benchmark:
        if not args.client or args.target or args.port or args.block_quic or args.all_clients:
            parser.error("--benchmark requires one --client; target/ports are selected automatically")
        args.benchmark_port = args.benchmark_port or 18080
        args.target, args.port, args.redirect = ["198.19.255.254"], [args.benchmark_port], True
    if args.benchmark_port and not (args.full or args.benchmark):
        parser.error("--benchmark-port requires --full or --benchmark")
    if args.full and (args.target or args.port or args.block_quic):
        parser.error("--full covers all TCP/UDP ports; do not specify target, port, or block-quic")
    try:
        fake_range = ipaddress.IPv4Network(args.fake_ip_range)
        if not fake_range.subnet_of(ipaddress.IPv4Network("198.18.0.0/15")):
            raise ValueError()
    except ValueError:
        parser.error("fake-IP range must be within 198.18.0.0/15 for this version")
    if args.benchmark_port and ipaddress.IPv4Address("198.19.255.254") not in fake_range:
        parser.error("benchmark address must be included in the configured fake-IP capture range")
    if args.relay_port == args.proxy_port:
        parser.error("relay and upstream proxy must use different ports")
    if (args.observe or args.redirect) and not args.client:
        parser.error("capture requires --client (one IPv4 address)")
    if args.redirect and not args.target:
        parser.error("redirect requires at least one explicit --target")
    if args.block_quic and (not args.redirect or (args.port and 443 not in args.port)):
        parser.error("--block-quic requires --redirect with TCP port 443 selected")
    if args.redirect:
        for target in args.target:
            if not args.benchmark and not ipaddress.IPv4Address(target).is_global:
                parser.error("this prototype only redirects global unicast IPv4 targets")
    if args.client and args.client == args.gateway:
        parser.error("client must be a remote hotspot device")
    if not args.port and not args.full:
        args.port = [80, 443]
    return args


def run(args) -> int:
    proxy = args.proxy_host, args.proxy_port
    if args.probe:
        probe(proxy, args.probe_host, args.probe_port)
        return 0
    if sys.platform != "win32":
        raise RuntimeError("capture/preflight requires Windows")
    nic = adapter(args.gateway)
    network = ipaddress.ip_network(f"{args.gateway}/{nic['PrefixLength']}", strict=False)
    if args.client:
        client = ipaddress.IPv4Address(args.client)
        if client not in network or client in (network.network_address, network.broadcast_address):
            raise RuntimeError("client must be a usable address on the gateway subnet")
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    LOG.info("gateway=%s ifIndex=%s prefix=%s admin=%s dll=%s",
             args.gateway, nic["InterfaceIndex"], network, admin, args.dll)
    api = WinDivert(args.dll)  # Loading the DLL does not open/install its driver.
    if args.full:
        if not admin:
            raise PermissionError("FULL mode requires administrator")
        from .gateway import run_full
        return run_full(args, nic, api, str(network) if args.all_clients else args.client)
    source_filter = forward_filter(args.client or str(network.network_address + 2),
                                   args.target, args.port)
    reply_filter = return_filter(args.client or str(network.network_address + 2),
                                 args.gateway, args.relay_port)
    api.validate_filter(source_filter, NETWORK_FORWARD)
    api.validate_filter(reply_filter, NETWORK)
    sock, extra = open_connect(proxy, ("example.com", 443))
    sock.close()
    LOG.info("upstream CONNECT accepted; filter syntax valid (not end-to-end proof)")
    if args.check:
        LOG.info("CHECK passed; driver not opened. Live capture requires an elevated shell.")
        return 0
    if not admin:
        raise PermissionError("WinDivert requires administrator: run the same command in an elevated PowerShell")
    stop = threading.Event()
    handles, threads = [], []
    relay = None
    counters = {"forward": 0, "return": 0, "drop": 0}
    failures: list[str] = []
    counter_lock = threading.Lock()
    table = FlowTable(excluded_ports=(args.relay_port,))
    translator = Translator(args.gateway, args.relay_port, table)

    def capture(handle, direction: str, injection=None):
        while True:
            try:
                raw, address = handle.recv()
            except OSError as exc:
                if not stop.is_set():
                    LOG.exception("capture %s failed", direction)
                    failures.append(str(exc))
                    stop.set()
                return
            if stop.is_set():
                # During orderly shutdown, queued original forward packets can resume ICS.
                if direction == "forward" and not args.observe:
                    try:
                        handle.send(raw, address)
                    except OSError:
                        pass
                continue
            try:
                packet = parse_tcp(raw)
                if args.observe:
                    LOG.info("OBSERVE %s:%s -> %s:%s flags=%02x ifIndex=%s subIf=%s",
                             *packet.key, packet.flags, address.if_index, address.sub_if_index)
                elif direction == "forward":
                    rewritten = translator.incoming(raw)
                    injection.send(rewritten, Address.injection(nic["InterfaceIndex"], 0, outbound=False))
                else:
                    rewritten = translator.outgoing(raw)
                    handle.send(rewritten, Address.injection(nic["InterfaceIndex"], 0, outbound=True))
                with counter_lock:
                    counters[direction] += 1
            except (PacketError, FlowError, ValueError) as exc:
                with counter_lock:
                    counters["drop"] += 1
                    dropped = counters["drop"]
                if dropped <= 10 or dropped % 100 == 0:
                    LOG.warning("%s selected packet rejected (%d): %s", direction, dropped, exc)
            except OSError as exc:
                LOG.exception("packet injection failed; stopping capture")
                failures.append(str(exc))
                stop.set()

    try:
        if args.redirect:
            # Prepare downstream injection/return handling before intercepting client SYNs.
            relay = Relay((args.gateway, args.relay_port), proxy, table, stop,
                          local_targets=({("198.19.255.254", args.benchmark_port): (args.gateway, args.benchmark_port)}
                                         if args.benchmark else None))
            sender = api.open("false", NETWORK, priority=-200, flags=SEND_ONLY)
            handles.append(sender)
            replies = api.open(reply_filter, NETWORK, priority=0)
            handles.append(replies)
            thread = threading.Thread(target=capture, args=(replies, "return"), daemon=True)
            threads.append(thread)
            thread.start()
            relay.start()
            if args.block_quic:
                quic = api.open(quic_filter(args.client, args.target), NETWORK_FORWARD, flags=DROP)
                handles.append(quic)
                LOG.info("QUIC suppression active only for client=%s selected targets=%s UDP:443",
                         args.client, args.target)
        else:
            sender = None
        forward = api.open(source_filter, NETWORK_FORWARD,
                           flags=(SNIFF | RECV_ONLY) if args.observe else 0)
        handles.append(forward)
        thread = threading.Thread(target=capture, args=(forward, "forward", sender), daemon=True)
        threads.append(thread)
        thread.start()
        LOG.info("%s active for %ds; forward_filter=%s; reply_filter=%s",
                 "REDIRECT" if args.redirect else "OBSERVE", args.seconds, source_filter, reply_filter)
        deadline = time.monotonic() + args.seconds if args.seconds else float("inf")
        next_report = time.monotonic() + 5
        while time.monotonic() < deadline and not stop.wait(0.2):
            if args.stop_file and args.stop_file.exists():
                LOG.info("stop file received: %s", args.stop_file)
                break
            if time.monotonic() >= next_report:
                with counter_lock:
                    snapshot = dict(counters)
                LOG.info("packets=%s mappings=%s", snapshot, table.size())
                next_report = time.monotonic() + 5
    except KeyboardInterrupt:
        LOG.info("interrupted; closing capture and relay")
    finally:
        stop.set()
        for handle in handles:
            handle.shutdown_recv()
        if relay:
            relay.close()
        for thread in threads:
            thread.join(2)
        for handle in reversed(handles):
            handle.close()
        LOG.info("STOPPED packets=%s; new connections use original ICS path; existing proxied flows must reconnect", counters)
    return 1 if failures else 0


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    args = parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        LOG.exception("startup/operation failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
