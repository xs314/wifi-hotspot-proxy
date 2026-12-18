"""Small, explicit ctypes binding to the pinned WinDivert 2.2 ABI."""

import ctypes as ct
from pathlib import Path
import struct
import sys
import threading

NETWORK, NETWORK_FORWARD = 0, 1
SNIFF, DROP, RECV_ONLY, SEND_ONLY = 1, 2, 4, 8


class Address(ct.Structure):
    _fields_ = [("timestamp", ct.c_int64), ("bits", ct.c_uint32),
                ("reserved", ct.c_uint32), ("data", ct.c_ubyte * 64)]

    @property
    def if_index(self) -> int:
        return struct.unpack_from("=I", self.data)[0]

    @property
    def sub_if_index(self) -> int:
        return struct.unpack_from("=I", self.data, 4)[0]

    @classmethod
    def injection(cls, if_index: int, sub_if_index: int, *, outbound: bool, protocol: int = 6):
        value = cls()
        # Layer=NETWORK, Event=NETWORK_PACKET; valid IPv4/TCP checksums.
        value.bits = (int(outbound) << 17) | (1 << 21) | (1 << (23 if protocol == 17 else 22))
        struct.pack_into("=II", value.data, 0, if_index, sub_if_index)
        return value


assert ct.sizeof(Address) == 80
assert Address.data.offset == 16


def default_dll() -> Path:
    return Path(__file__).resolve().parents[1] / "vendor/WinDivert-2.2.2-A/x64/WinDivert.dll"


class WinDivert:
    def __init__(self, dll: Path):
        if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8:
            raise RuntimeError("this prototype requires 64-bit Python on Windows")
        if not dll.is_file() or not dll.with_name("WinDivert64.sys").is_file():
            raise FileNotFoundError("WinDivert missing; run transparent/Setup-WinDivert.ps1")
        self.dll = ct.WinDLL(str(dll.resolve()), use_last_error=True)
        self.dll.WinDivertOpen.argtypes = [ct.c_char_p, ct.c_int, ct.c_int16, ct.c_uint64]
        self.dll.WinDivertOpen.restype = ct.c_void_p
        self.dll.WinDivertRecv.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_uint,
                                         ct.POINTER(ct.c_uint), ct.POINTER(Address)]
        self.dll.WinDivertRecv.restype = ct.c_int
        self.dll.WinDivertSend.argtypes = self.dll.WinDivertRecv.argtypes
        self.dll.WinDivertSend.restype = ct.c_int
        self.dll.WinDivertShutdown.argtypes = [ct.c_void_p, ct.c_int]
        self.dll.WinDivertShutdown.restype = ct.c_int
        self.dll.WinDivertClose.argtypes = [ct.c_void_p]
        self.dll.WinDivertClose.restype = ct.c_int
        self.dll.WinDivertHelperCompileFilter.argtypes = [ct.c_char_p, ct.c_int,
            ct.c_void_p, ct.c_uint, ct.POINTER(ct.c_char_p), ct.POINTER(ct.c_uint)]
        self.dll.WinDivertHelperCompileFilter.restype = ct.c_int

    def validate_filter(self, expression: str, layer: int) -> None:
        message, position = ct.c_char_p(), ct.c_uint()
        if not self.dll.WinDivertHelperCompileFilter(expression.encode("ascii"), layer,
                None, 0, ct.byref(message), ct.byref(position)):
            raise ValueError(f"bad filter at {position.value}: {message.value!r}")

    def open(self, expression: str, layer: int, *, priority: int = 0, flags: int = 0):
        self.validate_filter(expression, layer)
        value = self.dll.WinDivertOpen(expression.encode("ascii"), layer, priority, flags)
        if value == ct.c_void_p(-1).value or value is None:
            raise ct.WinError(ct.get_last_error())
        return Handle(self, value)


class Handle:
    def __init__(self, api: WinDivert, value):
        self.api, self.value = api, value
        self.send_lock = threading.Lock()
        self.receive_state = threading.local()

    def recv(self) -> tuple[bytes, Address]:
        if not hasattr(self.receive_state, "buffer"):
            self.receive_state.buffer = ct.create_string_buffer(65535)
        buffer, size, address = self.receive_state.buffer, ct.c_uint(), Address()
        if not self.api.dll.WinDivertRecv(self.value, buffer, len(buffer),
                                        ct.byref(size), ct.byref(address)):
            raise ct.WinError(ct.get_last_error())
        return ct.string_at(buffer, size.value), address

    def send(self, packet: bytes, address: Address) -> None:
        size = ct.c_uint()
        buffer = ct.create_string_buffer(packet, len(packet))
        with self.send_lock:
            if not self.api.dll.WinDivertSend(self.value, buffer, len(packet),
                                            ct.byref(size), ct.byref(address)):
                raise ct.WinError(ct.get_last_error())
        if size.value != len(packet):
            raise OSError("incomplete packet injection")

    def shutdown_recv(self) -> None:
        if self.value is not None:
            self.api.dll.WinDivertShutdown(self.value, 1)

    def close(self) -> None:
        if self.value is not None:
            self.api.dll.WinDivertClose(self.value)
            self.value = None
