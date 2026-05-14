# SPDX-License-Identifier: MIT
"""Smoke tests that don't require an actual wintun device."""

import ctypes
import unittest

import wintun_session as ws


class StaticSpec(unittest.TestCase):
    def test_struct_sizes(self):
        self.assertEqual(ctypes.sizeof(ws._RegisterRings), 48)
        self.assertEqual(ctypes.sizeof(ws._RingDescriptor), 24)

    def test_ioctl_value(self):
        # CTL_CODE(0xCA6C, 0x970, METHOD_BUFFERED=0, FILE_READ_DATA|FILE_WRITE_DATA=3)
        self.assertEqual(ws._IOCTL_REGISTER_RINGS, 0xCA6CE5C0)

    def test_align_and_wrap(self):
        self.assertEqual(ws._align_up(0), 0)
        self.assertEqual(ws._align_up(1), 4)
        self.assertEqual(ws._align_up(5), 8)
        self.assertEqual(ws._ring_wrap(0x12345, 0x10000), 0x2345)

    def test_rejects_bad_capacity(self):
        for cap in (0, 1, 100_000, ws.MAX_RING_CAPACITY + 1, ws.MIN_RING_CAPACITY + 1):
            with self.assertRaises(ValueError, msg=f"capacity={cap}"):
                ws.Session(r"\\.\NONEXISTENT", cap)


if __name__ == "__main__":
    unittest.main()
