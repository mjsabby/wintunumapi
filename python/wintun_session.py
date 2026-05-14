# SPDX-License-Identifier: MIT
#
# Clean-room user-mode wintun session client (Python).
# Implements TUN_IOCTL_REGISTER_RINGS (0xCA6CE5C0) plus producer/consumer
# access to the shared-memory rings. No admin operations.
#
# Pure ctypes — no third-party dependencies.
#
# Caveat on memory ordering: Python's ctypes does not give us proper atomic
# loads/stores or a StoreLoad fence. On x86/x64 normal aligned 32-bit
# reads/writes are atomic and have inherent acquire/release semantics, which
# is enough for the rings themselves. However the alertable hand-off (which
# requires a StoreLoad fence between writing Tail and reading Alertable)
# cannot be implemented safely in pure Python. We therefore unconditionally
# signal the Receive.TailMoved event after every commit. The cost is one
# extra syscall per outgoing batch; the benefit is correctness without a
# compiled helper. On ARM64 you should treat this module as unsafe unless
# you provide a fence helper (see _store_load_fence below).

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import enum
import sys
import threading
from typing import Optional

if sys.platform != "win32":
    raise OSError("wintun_session: Windows-only module")

# --------------------------------------------------------------------------- #
# Win32 bindings
# --------------------------------------------------------------------------- #

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_INVALID_HANDLE_VALUE = wt.HANDLE(-1).value

_GENERIC_READ       = 0x80000000
_GENERIC_WRITE      = 0x40000000
_FILE_SHARE_READ    = 0x00000001
_FILE_SHARE_WRITE   = 0x00000002
_FILE_SHARE_DELETE  = 0x00000004
_OPEN_EXISTING      = 3

_MEM_COMMIT         = 0x1000
_MEM_RESERVE        = 0x2000
_MEM_RELEASE        = 0x8000
_PAGE_READWRITE     = 0x04

_INFINITE           = 0xFFFFFFFF

_CreateFileW = _kernel32.CreateFileW
_CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
_CreateFileW.restype  = wt.HANDLE

_CloseHandle = _kernel32.CloseHandle
_CloseHandle.argtypes = [wt.HANDLE]
_CloseHandle.restype  = wt.BOOL

_DeviceIoControl = _kernel32.DeviceIoControl
_DeviceIoControl.argtypes = [
    wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
    ctypes.POINTER(wt.DWORD), wt.LPVOID,
]
_DeviceIoControl.restype = wt.BOOL

_CreateEventW = _kernel32.CreateEventW
_CreateEventW.argtypes = [wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
_CreateEventW.restype  = wt.HANDLE

_SetEvent = _kernel32.SetEvent
_SetEvent.argtypes = [wt.HANDLE]
_SetEvent.restype  = wt.BOOL

_WaitForSingleObject = _kernel32.WaitForSingleObject
_WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
_WaitForSingleObject.restype  = wt.DWORD

_VirtualAlloc = _kernel32.VirtualAlloc
_VirtualAlloc.argtypes = [wt.LPVOID, ctypes.c_size_t, wt.DWORD, wt.DWORD]
_VirtualAlloc.restype  = wt.LPVOID

_VirtualFree = _kernel32.VirtualFree
_VirtualFree.argtypes = [wt.LPVOID, ctypes.c_size_t, wt.DWORD]
_VirtualFree.restype  = wt.BOOL


def _raise_last_error(what: str) -> "OSError":
    code = ctypes.get_last_error()
    raise OSError(code, f"{what}: {ctypes.FormatError(code)}")


def _store_load_fence() -> None:
    """No-op on x86/x64 (strong model); see module docstring for ARM64."""
    pass

# --------------------------------------------------------------------------- #
# Layout constants
# --------------------------------------------------------------------------- #

MIN_RING_CAPACITY  = 0x0002_0000
MAX_RING_CAPACITY  = 0x0400_0000
MAX_IP_PACKET_SIZE = 0x0000_FFFF

_ALIGNMENT      = 4
_RELEASE_FLAG   = 0x8000_0000
_RING_SLACK     = 0x0001_0000
_RING_HEADER_SZ = 12
_PKT_HEADER_SZ  = 4

_IOCTL_REGISTER_RINGS = 0xCA6C_E5C0


def _align_up(x: int) -> int: return (x + _ALIGNMENT - 1) & ~(_ALIGNMENT - 1)
def _ring_wrap(v: int, cap: int) -> int: return v & (cap - 1)
def _ring_buffer_bytes(cap: int) -> int: return _RING_HEADER_SZ + cap + _RING_SLACK


class _RingDescriptor(ctypes.Structure):
    _fields_ = [
        ("RingSize",  ctypes.c_uint32),
        ("_pad",      ctypes.c_uint32),
        ("Ring",      ctypes.c_void_p),
        ("TailMoved", ctypes.c_void_p),
    ]


class _RegisterRings(ctypes.Structure):
    _fields_ = [("Send", _RingDescriptor), ("Receive", _RingDescriptor)]


assert ctypes.sizeof(_RegisterRings) == 48, "ABI size check"

# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class RingError(enum.IntEnum):
    OK           = 0
    EMPTY        = 259
    FULL         = 111
    EOF          = 38
    INVALID_DATA = 13
    INVALID_SIZE = 87


class WintunError(OSError):
    """Raised for any failure inside Session that maps to a RingError."""

# --------------------------------------------------------------------------- #
# Session
# --------------------------------------------------------------------------- #

class Session:
    """User-mode wintun session backed by the shared-memory ring protocol."""

    def __init__(self, device_path: str, capacity: int) -> None:
        if not (MIN_RING_CAPACITY <= capacity <= MAX_RING_CAPACITY) \
           or (capacity & (capacity - 1)) != 0:
            raise ValueError(
                f"capacity must be a power of two in "
                f"[{MIN_RING_CAPACITY:#x}, {MAX_RING_CAPACITY:#x}]")

        self._capacity = capacity
        ring_bytes = _ring_buffer_bytes(capacity)
        total = ring_bytes * 2

        self._region = _VirtualAlloc(None, total,
                                     _MEM_COMMIT | _MEM_RESERVE, _PAGE_READWRITE)
        if not self._region:
            _raise_last_error("VirtualAlloc")
        self._region_len = total
        self._ring_bytes = ring_bytes

        # send_ring = driver writes (we read); recv_ring = we write (driver reads)
        self._send_ring = self._region
        self._recv_ring = self._region + ring_bytes

        self._send_evt: int = 0
        self._recv_evt: int = 0
        self._device:   int = _INVALID_HANDLE_VALUE

        self._send_lock = threading.Lock()  # producer (recv ring)
        self._send_tail = 0
        self._send_release = 0
        self._send_inflight = 0

        self._recv_lock = threading.Lock()  # consumer (send ring)
        self._recv_head = 0
        self._recv_release = 0
        self._recv_inflight = 0

        try:
            self._send_evt = _CreateEventW(None, False, False, None)
            if not self._send_evt:
                _raise_last_error("CreateEvent(send)")
            self._recv_evt = _CreateEventW(None, False, False, None)
            if not self._recv_evt:
                _raise_last_error("CreateEvent(recv)")

            self._device = _CreateFileW(
                device_path,
                _GENERIC_READ | _GENERIC_WRITE,
                _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
                None, _OPEN_EXISTING, 0, None)
            if self._device == _INVALID_HANDLE_VALUE:
                _raise_last_error(f"CreateFile({device_path!r})")

            rrb = _RegisterRings(
                Send=_RingDescriptor(RingSize=ring_bytes, Ring=self._send_ring,
                                     TailMoved=self._send_evt),
                Receive=_RingDescriptor(RingSize=ring_bytes, Ring=self._recv_ring,
                                        TailMoved=self._recv_evt),
            )
            returned = wt.DWORD(0)
            if not _DeviceIoControl(
                self._device, _IOCTL_REGISTER_RINGS,
                ctypes.byref(rrb), ctypes.sizeof(rrb),
                None, 0, ctypes.byref(returned), None):
                _raise_last_error("TUN_IOCTL_REGISTER_RINGS")

        except BaseException:
            self.close()
            raise

    # ---------- lifecycle ----------

    def close(self) -> None:
        if getattr(self, "_device", _INVALID_HANDLE_VALUE) not in (0, _INVALID_HANDLE_VALUE):
            _CloseHandle(self._device); self._device = _INVALID_HANDLE_VALUE
        if getattr(self, "_send_evt", 0):
            _CloseHandle(self._send_evt); self._send_evt = 0
        if getattr(self, "_recv_evt", 0):
            _CloseHandle(self._recv_evt); self._recv_evt = 0
        if getattr(self, "_region", None):
            _VirtualFree(self._region, 0, _MEM_RELEASE); self._region = None

    def __enter__(self) -> "Session": return self
    def __exit__(self, *exc) -> None: self.close()
    def __del__(self) -> None:
        try: self.close()
        except Exception: pass

    # ---------- raw ring poking helpers ----------

    def _u32(self, addr: int) -> int:
        return ctypes.c_uint32.from_address(addr).value

    def _put_u32(self, addr: int, v: int) -> None:
        ctypes.c_uint32.from_address(addr).value = v & 0xFFFFFFFF

    def _slot_addr(self, ring_base: int, offset: int) -> int:
        return ring_base + _RING_HEADER_SZ + offset

    def _ring_field(self, ring_base: int, off: int) -> int:
        return ring_base + off  # off in {0=head, 4=tail, 8=alertable}

    # ---------- public packet API ----------

    @property
    def read_wait_event(self) -> int:
        """Win32 HANDLE that is signaled when new incoming packets arrive."""
        return self._send_evt

    def wait_for_read(self, timeout_ms: int = _INFINITE) -> bool:
        return _WaitForSingleObject(self._send_evt, timeout_ms) == 0

    def send(self, packet: bytes) -> None:
        """Convenience: allocate, copy, commit."""
        if len(packet) == 0 or len(packet) > MAX_IP_PACKET_SIZE:
            raise WintunError(RingError.INVALID_SIZE, "packet size out of range")
        size = len(packet)
        with self._send_lock:
            addr = self._reserve_send_slot(size)
            ctypes.memmove(addr, packet, size)
            self._commit_send_slot_locked(addr)

    def receive(self) -> Optional[bytes]:
        """Dequeue one incoming packet as bytes (copied out of the ring),
        or return None when the ring is empty.

        Returning bytes simplifies lifetime management; for zero-copy use
        try_receive() + release().
        """
        with self._recv_lock:
            addr, size = self._dequeue_recv_slot_locked()
            if addr == 0:
                return None
            data = ctypes.string_at(addr, size)
            self._release_recv_slot_locked(addr)
        return data

    # Lower-level API: lets you read/write directly without an extra copy.

    def try_allocate_send(self, size: int) -> int:
        """Reserve `size` bytes in the receive ring; returns the raw address
        of the packet payload, or raises WintunError on failure."""
        if size <= 0 or size > MAX_IP_PACKET_SIZE:
            raise WintunError(RingError.INVALID_SIZE, "packet size out of range")
        with self._send_lock:
            return self._reserve_send_slot(size)

    def commit_send(self, payload_addr: int) -> None:
        """Commit a payload obtained from try_allocate_send."""
        with self._send_lock:
            self._commit_send_slot_locked(payload_addr)

    def try_receive(self) -> Optional[tuple[int, int]]:
        """Returns (addr, size) for one incoming packet, or None when empty.
        The buffer is valid until release_receive() is called with `addr`."""
        with self._recv_lock:
            addr, size = self._dequeue_recv_slot_locked()
            if addr == 0:
                return None
            return (addr, size)

    def release_receive(self, payload_addr: int) -> None:
        with self._recv_lock:
            self._release_recv_slot_locked(payload_addr)

    # ---------- internal: producer (receive ring) ----------

    def _reserve_send_slot(self, size: int) -> int:
        aligned = _align_up(_PKT_HEADER_SZ + size)
        if self._send_tail >= self._capacity:
            raise WintunError(RingError.EOF, "send tail past EOF")

        head = self._u32(self._ring_field(self._recv_ring, 0))     # recv ring Head
        if head >= self._capacity:
            raise WintunError(RingError.EOF, "driver reports EOF")

        space = _ring_wrap(
            (head - self._send_tail - _ALIGNMENT) & 0xFFFFFFFF, self._capacity)
        if aligned > space:
            raise WintunError(RingError.FULL, "receive ring full")

        slot_hdr = self._slot_addr(self._recv_ring, self._send_tail)
        self._put_u32(slot_hdr, size | _RELEASE_FLAG)
        payload = slot_hdr + _PKT_HEADER_SZ

        self._send_tail = _ring_wrap(self._send_tail + aligned, self._capacity)
        self._send_inflight += 1
        return payload

    def _commit_send_slot_locked(self, payload_addr: int) -> None:
        size_addr = payload_addr - _PKT_HEADER_SZ
        cur = self._u32(size_addr)
        self._put_u32(size_addr, cur & ~_RELEASE_FLAG)

        while self._send_inflight > 0:
            peek = self._slot_addr(self._recv_ring, self._send_release)
            sz = self._u32(peek)
            if sz & _RELEASE_FLAG: break
            self._send_release = _ring_wrap(
                self._send_release + _align_up(_PKT_HEADER_SZ + sz),
                self._capacity)
            self._send_inflight -= 1

        tail_field = self._ring_field(self._recv_ring, 4)
        if self._u32(tail_field) != self._send_release:
            self._put_u32(tail_field, self._send_release)
            _store_load_fence()
            # As noted in the module docstring, we always signal — this is
            # one extra syscall per batch, but avoids needing a fence helper.
            _SetEvent(self._recv_evt)

    # ---------- internal: consumer (send ring) ----------

    def _dequeue_recv_slot_locked(self) -> tuple[int, int]:
        if self._recv_head >= self._capacity:
            raise WintunError(RingError.EOF, "recv head past EOF")
        tail = self._u32(self._ring_field(self._send_ring, 4))    # send ring Tail
        if tail >= self._capacity:
            raise WintunError(RingError.EOF, "driver reports EOF")
        if self._recv_head == tail:
            return (0, 0)

        content = _ring_wrap((tail - self._recv_head) & 0xFFFFFFFF, self._capacity)
        if content < _PKT_HEADER_SZ:
            raise WintunError(RingError.INVALID_DATA, "ring corrupt")

        slot_hdr = self._slot_addr(self._send_ring, self._recv_head)
        sz = self._u32(slot_hdr)
        if sz > MAX_IP_PACKET_SIZE:
            raise WintunError(RingError.INVALID_DATA, "packet size out of range")
        aligned = _align_up(_PKT_HEADER_SZ + sz)
        if aligned > content:
            raise WintunError(RingError.INVALID_DATA, "packet exceeds ring content")

        payload = slot_hdr + _PKT_HEADER_SZ
        self._recv_head = _ring_wrap(self._recv_head + aligned, self._capacity)
        self._recv_inflight += 1
        return (payload, sz)

    def _release_recv_slot_locked(self, payload_addr: int) -> None:
        size_addr = payload_addr - _PKT_HEADER_SZ
        cur = self._u32(size_addr)
        self._put_u32(size_addr, cur | _RELEASE_FLAG)

        while self._recv_inflight > 0:
            peek = self._slot_addr(self._send_ring, self._recv_release)
            sz = self._u32(peek)
            if (sz & _RELEASE_FLAG) == 0: break
            self._recv_release = _ring_wrap(
                self._recv_release + _align_up(_PKT_HEADER_SZ + (sz & ~_RELEASE_FLAG)),
                self._capacity)
            self._recv_inflight -= 1

        head_field = self._ring_field(self._send_ring, 0)
        self._put_u32(head_field, self._recv_release)


__all__ = [
    "Session", "RingError", "WintunError",
    "MIN_RING_CAPACITY", "MAX_RING_CAPACITY", "MAX_IP_PACKET_SIZE",
]
