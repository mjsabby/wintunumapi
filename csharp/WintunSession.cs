// SPDX-License-Identifier: MIT
//
// Clean-room user-mode wintun session client (C#).
// Implements TUN_IOCTL_REGISTER_RINGS (0xCA6CE5C0) plus producer/consumer
// access to the shared-memory rings. No admin operations.

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Wintun;

public enum RingError : uint
{
    Ok           = 0,
    Empty        = 259,   // ERROR_NO_MORE_ITEMS
    Full         = 111,   // ERROR_BUFFER_OVERFLOW
    Eof          = 38,    // ERROR_HANDLE_EOF
    InvalidData  = 13,    // ERROR_INVALID_DATA
    InvalidSize  = 87,    // ERROR_INVALID_PARAMETER
}

public sealed unsafe partial class Session : IDisposable
{
    public const uint MinRingCapacity  = 0x0002_0000;
    public const uint MaxRingCapacity  = 0x0400_0000;
    public const uint MaxIpPacketSize  = 0x0000_FFFF;

    private const uint Alignment       = 4;
    private const uint ReleaseFlag     = 0x8000_0000u;
    private const uint RingSlack       = 0x0001_0000u;
    private const uint IoctlRegister   = 0xCA6C_E5C0u;

    // ---- Win32 P/Invoke ----

    [StructLayout(LayoutKind.Sequential)]
    private struct RingDescriptor
    {
        public uint   RingSize;
        public uint   _pad;
        public byte*  Ring;
        public IntPtr TailMoved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RegisterRings
    {
        public RingDescriptor Send;
        public RingDescriptor Receive;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, EntryPoint = "CreateFileW",
                   StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(
        SafeFileHandle device, uint code,
        void* inBuf, uint inSize, void* outBuf, uint outSize,
        out uint bytesReturned, IntPtr overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true, EntryPoint = "CreateEventW")]
    private static partial IntPtr CreateEventW(
        IntPtr attrs,
        [MarshalAs(UnmanagedType.Bool)] bool manualReset,
        [MarshalAs(UnmanagedType.Bool)] bool initialState,
        IntPtr name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr h);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetEvent(IntPtr h);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial byte* VirtualAlloc(
        byte* addr, UIntPtr size, uint allocationType, uint protect);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool VirtualFree(byte* addr, UIntPtr size, uint freeType);

    private const uint GENERIC_READ       = 0x8000_0000;
    private const uint GENERIC_WRITE      = 0x4000_0000;
    private const uint FILE_SHARE_READ    = 0x0000_0001;
    private const uint FILE_SHARE_WRITE   = 0x0000_0002;
    private const uint FILE_SHARE_DELETE  = 0x0000_0004;
    private const uint OPEN_EXISTING      = 3;
    private const uint MEM_COMMIT         = 0x1000;
    private const uint MEM_RESERVE        = 0x2000;
    private const uint MEM_RELEASE        = 0x8000;
    private const uint PAGE_READWRITE     = 0x04;

    // ---- State ----

    private readonly uint            _capacity;
    private readonly SafeFileHandle  _device;
    private          byte*           _region;
    private readonly nuint           _regionLen;
    private          IntPtr          _sendEvt;
    private          IntPtr          _recvEvt;
    private readonly byte*           _sendRing;   // driver -> client
    private readonly byte*           _recvRing;   // client -> driver

    private readonly object _sendLock = new();
    private uint  _sendTail, _sendRelease, _sendInflight;

    private readonly object _recvLock = new();
    private uint  _recvHead, _recvRelease, _recvInflight;

    private Session(uint capacity, SafeFileHandle device, byte* region, nuint regionLen,
                    IntPtr sendEvt, IntPtr recvEvt, byte* sendRing, byte* recvRing)
    {
        _capacity  = capacity;
        _device    = device;
        _region    = region;
        _regionLen = regionLen;
        _sendEvt   = sendEvt;
        _recvEvt   = recvEvt;
        _sendRing  = sendRing;
        _recvRing  = recvRing;
    }

    public static Session Open(string devicePath, uint capacity)
    {
        if (capacity < MinRingCapacity || capacity > MaxRingCapacity
            || (capacity & (capacity - 1)) != 0)
            throw new ArgumentOutOfRangeException(nameof(capacity),
                $"capacity must be a power of two in [{MinRingCapacity:X}, {MaxRingCapacity:X}]");

        uint ringBytes = RingBufferBytes(capacity);
        nuint regionLen = (nuint)ringBytes * 2;

        byte* region = VirtualAlloc(null, regionLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (region is null) throw new IOException("VirtualAlloc failed",
            Marshal.GetLastWin32Error());

        IntPtr sendEvt = IntPtr.Zero, recvEvt = IntPtr.Zero;
        SafeFileHandle? device = null;
        try
        {
            sendEvt = CreateEventW(IntPtr.Zero, false, false, IntPtr.Zero);
            if (sendEvt == IntPtr.Zero) throw Win32("CreateEvent(send)");
            recvEvt = CreateEventW(IntPtr.Zero, false, false, IntPtr.Zero);
            if (recvEvt == IntPtr.Zero) throw Win32("CreateEvent(recv)");

            device = CreateFileW(devicePath,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (device.IsInvalid) throw Win32($"CreateFile({devicePath})");

            byte* sendRing = region;
            byte* recvRing = region + ringBytes;

            var rrb = new RegisterRings
            {
                Send    = new RingDescriptor { RingSize = ringBytes, Ring = sendRing, TailMoved = sendEvt },
                Receive = new RingDescriptor { RingSize = ringBytes, Ring = recvRing, TailMoved = recvEvt },
            };
            if (!DeviceIoControl(device, IoctlRegister, &rrb,
                                 (uint)sizeof(RegisterRings), null, 0, out _, IntPtr.Zero))
                throw Win32("TUN_IOCTL_REGISTER_RINGS");

            var s = new Session(capacity, device, region, regionLen,
                                sendEvt, recvEvt, sendRing, recvRing);
            device   = null;       // ownership transferred
            sendEvt  = IntPtr.Zero;
            recvEvt  = IntPtr.Zero;
            region   = null;
            return s;
        }
        finally
        {
            device?.Dispose();
            if (sendEvt != IntPtr.Zero) CloseHandle(sendEvt);
            if (recvEvt != IntPtr.Zero) CloseHandle(recvEvt);
            if (region is not null)    VirtualFree(region, UIntPtr.Zero, MEM_RELEASE);
        }
    }

    public void Dispose()
    {
        _device.Dispose();
        if (_sendEvt != IntPtr.Zero) { CloseHandle(_sendEvt); _sendEvt = IntPtr.Zero; }
        if (_recvEvt != IntPtr.Zero) { CloseHandle(_recvEvt); _recvEvt = IntPtr.Zero; }
        if (_region is not null)     { VirtualFree(_region, UIntPtr.Zero, MEM_RELEASE); _region = null; }
        GC.SuppressFinalize(this);
    }

    ~Session() => Dispose();

    /// <summary>Auto-reset event the driver signals when new packets are
    /// ready on the send (driver -&gt; client) ring.</summary>
    public IntPtr ReadWaitEvent => _sendEvt;

    public RingError TryAllocateSendPacket(uint size, out Span<byte> buffer)
    {
        buffer = default;
        if (size == 0 || size > MaxIpPacketSize) return RingError.InvalidSize;
        uint aligned = AlignUp(4u + size);

        lock (_sendLock)
        {
            if (_sendTail >= _capacity) return RingError.Eof;
            uint head = VolatileLoadU32(_recvRing + 0);   // recvRing.head
            if (head >= _capacity) return RingError.Eof;

            uint space = RingWrap(unchecked(head - _sendTail - Alignment), _capacity);
            if (aligned > space) return RingError.Full;

            byte* slot = _recvRing + 12 + _sendTail;
            *((uint*)slot) = size | ReleaseFlag;
            buffer = new Span<byte>(slot + 4, (int)size);

            _sendTail = RingWrap(_sendTail + aligned, _capacity);
            _sendInflight++;
            return RingError.Ok;
        }
    }

    public void SendPacket(Span<byte> packet)
    {
        if (packet.IsEmpty) return;

        lock (_sendLock)
        {
            fixed (byte* p = packet)
            {
                uint* sz = (uint*)(p - 4);
                Interlocked.And(ref *sz, ~ReleaseFlag);
            }

            while (_sendInflight > 0)
            {
                byte* peek = _recvRing + 12 + _sendRelease;
                uint sz = *(uint*)peek;
                if ((sz & ReleaseFlag) != 0) break;
                _sendRelease = RingWrap(_sendRelease + AlignUp(4u + sz), _capacity);
                _sendInflight--;
            }

            uint* tailPtr      = (uint*)(_recvRing + 4);
            uint* alertablePtr = (uint*)(_recvRing + 8);
            if (*tailPtr != _sendRelease)
            {
                VolatileStoreU32(tailPtr, _sendRelease);
                Interlocked.MemoryBarrier();      // StoreLoad fence
                if (VolatileLoadU32(alertablePtr) != 0)
                    SetEvent(_recvEvt);
            }
        }
    }

    public RingError TryReceivePacket(out ReadOnlySpan<byte> buffer)
    {
        buffer = default;
        lock (_recvLock)
        {
            if (_recvHead >= _capacity) return RingError.Eof;
            uint tail = VolatileLoadU32(_sendRing + 4);
            if (tail >= _capacity) return RingError.Eof;
            if (_recvHead == tail) return RingError.Empty;

            uint content = RingWrap(unchecked(tail - _recvHead), _capacity);
            if (content < 4) return RingError.InvalidData;

            byte* slot = _sendRing + 12 + _recvHead;
            uint sz = *(uint*)slot;
            if (sz > MaxIpPacketSize) return RingError.InvalidData;
            uint aligned = AlignUp(4u + sz);
            if (aligned > content) return RingError.InvalidData;

            buffer = new ReadOnlySpan<byte>(slot + 4, (int)sz);
            _recvHead = RingWrap(_recvHead + aligned, _capacity);
            _recvInflight++;
            return RingError.Ok;
        }
    }

    public void ReleaseReceivePacket(ReadOnlySpan<byte> packet)
    {
        if (packet.IsEmpty) return;
        lock (_recvLock)
        {
            fixed (byte* p = packet)
            {
                uint* sz = (uint*)(p - 4);
                Interlocked.Or(ref *sz, ReleaseFlag);
            }

            while (_recvInflight > 0)
            {
                byte* peek = _sendRing + 12 + _recvRelease;
                uint sz = *(uint*)peek;
                if ((sz & ReleaseFlag) == 0) break;
                _recvRelease = RingWrap(
                    _recvRelease + AlignUp(4u + (sz & ~ReleaseFlag)), _capacity);
                _recvInflight--;
            }

            VolatileStoreU32((uint*)_sendRing, _recvRelease);
        }
    }

    // ---- helpers ----

    private static uint RingBufferBytes(uint cap) => 12 + cap + RingSlack;
    private static uint AlignUp(uint x)           => (x + Alignment - 1) & ~(Alignment - 1);
    private static uint RingWrap(uint v, uint c)  => v & (c - 1);

    private static uint VolatileLoadU32(byte* p) => (uint)Volatile.Read(ref *(int*)p);
    private static uint VolatileLoadU32(uint* p) => (uint)Volatile.Read(ref *(int*)p);
    private static void VolatileStoreU32(uint* p, uint v) => Volatile.Write(ref *(int*)p, (int)v);

    private static IOException Win32(string what) =>
        new IOException($"{what} failed", Marshal.GetLastWin32Error());
}
