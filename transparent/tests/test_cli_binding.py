import contextlib
import ctypes
import io
import sys
import unittest
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

from transparent.__main__ import parse_args, run
from transparent.engine import forward_filter, quic_filter, return_filter
from transparent.windivert import Address, NETWORK, NETWORK_FORWARD, WinDivert, default_dll
from transparent.tests.test_packets_flows import packet


class GuardTests(unittest.TestCase):
    def test_redirect_requires_explicit_scope_and_valid_endpoints(self):
        invalid = [[], ["--redirect"], ["--redirect", "--client", "192.168.137.47"],
                   ["--observe"], ["--check", "--seconds", "0"],
                   ["--check", "--relay-port", "7890"], ["--check", "--port", "65536"],
                   ["--redirect", "--client", "192.168.137.1", "--target", "1.1.1.1"],
                   ["--redirect", "--client", "192.168.137.47", "--target", "127.0.0.1"],
                   ["--redirect", "--client", "192.168.137.47", "--target", "192.168.1.1"],
                   ["--check", "--target", "1.1.1.1 or true"]]
        invalid += [["--check", "--block-quic"], ["--redirect", "--client", "192.168.137.47",
                    "--target", "1.1.1.1", "--port", "80", "--block-quic"]]
        for argv in invalid:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parse_args(argv)

    def test_observe_and_redirect_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(["--observe", "--redirect", "--client", "192.168.137.47", "--target", "1.1.1.1"])

    def test_repeated_targets_and_ports_are_supported(self):
        args = parse_args(["--redirect", "--client", "192.168.137.47", "--target", "1.1.1.1",
                           "--target", "8.8.8.8", "--port", "443", "--port", "853"])
        self.assertEqual(args.target, ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(args.port, [443, 853])

    def test_quic_suppression_is_explicit_and_scoped(self):
        args = parse_args(["--redirect", "--client", "192.168.137.47", "--target", "1.1.1.1", "--block-quic"])
        self.assertTrue(args.block_quic)
        expression = quic_filter(args.client, args.target)
        self.assertIn("udp.DstPort == 443", expression)
        self.assertIn("ip.SrcAddr == 192.168.137.47", expression)
        self.assertIn("ip.DstAddr == 1.1.1.1", expression)
        with self.assertRaises(ValueError):
            quic_filter(args.client, [])

    def test_full_mode_scope_and_continuous_runtime_guards(self):
        self.assertEqual(parse_args(["--full", "--all-clients", "--seconds", "0"]).port, [])
        self.assertEqual(parse_args(["--full", "--client", "192.168.137.47"]).dns_port,1053)
        for argv in (["--full"], ["--check","--all-clients"],
                     ["--full","--all-clients","--client","192.168.137.47"],
                     ["--full","--all-clients","--target","1.1.1.1"],
                     ["--full","--all-clients","--port","443"],
                     ["--full","--all-clients","--fake-ip-range","192.168.0.0/16"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): parse_args(argv)

    def test_benchmark_intercepts_only_its_reserved_address_and_port(self):
        args=parse_args(["--benchmark","--client","192.168.137.47","--seconds","0"])
        self.assertEqual(args.target,["198.19.255.254"])
        self.assertEqual(args.port,[18080])
        self.assertTrue(args.redirect)
        self.assertFalse(args.full)
        for argv in (["--benchmark"], ["--benchmark","--client","192.168.137.47","--target","1.1.1.1"],
                     ["--benchmark","--client","192.168.137.47","--all-clients"]):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):parse_args(argv)


class BindingTests(unittest.TestCase):
    def test_address_layout_and_injection_flags(self):
        value = Address.injection(22, 0, outbound=False)
        self.assertEqual(ctypes.sizeof(value), 80)
        self.assertEqual(Address.data.offset, 16)
        self.assertEqual(value.if_index, 22)
        self.assertEqual(value.sub_if_index, 0)
        self.assertEqual(value.bits & 0xFF, NETWORK)
        self.assertEqual(value.bits & (1 << 17), 0)
        self.assertTrue(value.bits & (1 << 21))
        self.assertTrue(value.bits & (1 << 22))
        self.assertTrue(Address.injection(22, 0, outbound=True).bits & (1 << 17))

    @unittest.skipUnless(sys.platform == "win32" and default_dll().is_file(), "requires downloaded Windows DLL")
    def test_real_dll_compiles_filters_without_loading_driver(self):
        api = WinDivert(default_dll())
        api.validate_filter(forward_filter("192.168.137.47", ["1.1.1.1", "8.8.8.8"], [80, 443]), NETWORK_FORWARD)
        api.validate_filter(return_filter("192.168.137.47", "192.168.137.1", 17890), NETWORK)
        api.validate_filter("false", NETWORK)
        api.validate_filter(quic_filter("192.168.137.47", ["1.1.1.1"]), NETWORK_FORWARD)
        with self.assertRaises(ValueError):
            api.validate_filter("invalid filter!", NETWORK)

    @unittest.skipUnless(sys.platform == "win32" and default_dll().is_file(), "requires downloaded Windows DLL")
    def test_real_filter_does_not_capture_host_or_unselected_target(self):
        api = WinDivert(default_dll())
        evaluate = api.dll.WinDivertHelperEvalFilter
        evaluate.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(Address)]
        evaluate.restype = ctypes.c_int
        expression = forward_filter("192.168.137.47", ["1.1.1.1"], [443]).encode()
        address = Address.injection(12, 0, outbound=True)
        for raw, expected in ((packet(), True), (packet(source="192.0.2.25"), False),
                              (packet(source="192.168.137.48"), False),
                              (packet(destination="8.8.8.8"), False), (packet(dport=80), False)):
            buffer = ctypes.create_string_buffer(raw)
            self.assertEqual(bool(evaluate(expression, buffer, len(raw), ctypes.byref(address))), expected)


@unittest.skipUnless(sys.platform=="win32","Windows startup path")
class StopLifecycleTests(unittest.TestCase):
    def test_benchmark_stop_file_closes_handles_before_duration_expires(self):
        class Handle:
            def __init__(self): self.done=threading.Event(); self.closed=False
            def recv(self):
                self.done.wait(5)
                raise OSError("fake driver receive stopped")
            def shutdown_recv(self): self.done.set()
            def close(self): self.closed=True; self.done.set()
        handles=[]
        api=MagicMock()
        def opened(*_args,**_kwargs):
            handle=Handle(); handles.append(handle); return handle
        api.open.side_effect=opened
        with tempfile.TemporaryDirectory() as directory:
            stop_file=Path(directory)/"stop.flag"; stop_file.touch()
            args=parse_args(["--benchmark","--client","192.168.137.47","--seconds","5","--stop-file",str(stop_file)])
            started=time.monotonic()
            with patch("transparent.__main__.adapter",return_value={"InterfaceIndex":22,"PrefixLength":24}), \
                 patch("transparent.__main__.WinDivert",return_value=api), \
                 patch("transparent.__main__.open_connect",return_value=(MagicMock(),b"")), \
                 patch("transparent.__main__.Relay"), \
                 patch("transparent.__main__.ctypes.windll.shell32.IsUserAnAdmin",return_value=1):
                self.assertEqual(run(args),0)
            self.assertLess(time.monotonic()-started,2)
            self.assertTrue(handles)
            self.assertTrue(all(handle.closed for handle in handles))


if __name__ == "__main__":
    unittest.main()
