// SPDX-License-Identifier: MIT
//
// Clean-room user-mode wintun session client (Rust).
//
// Implements the runtime (non-admin) protocol only: TUN_IOCTL_REGISTER_RINGS
// (0xCA6CE5C0) plus producer/consumer access to the two shared-memory rings.
//
// No external crates — raw FFI to kernel32 is declared inline.

#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering, fence};

// ============================================================================
// Public surface
// ============================================================================

pub const MIN_RING_CAPACITY: u32   = 0x0002_0000;
pub const MAX_RING_CAPACITY: u32   = 0x0400_0000;
pub const MAX_IP_PACKET_SIZE: u32  = 0x0000_FFFF;

/// Errors returned from non-IO operations on the rings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    /// The send ring is empty; wait on `Session::read_wait_event()`.
    Empty,
    /// The receive ring is full — drop the packet.
    Full,
    /// The adapter is shutting down.
    Eof,
    /// The ring buffer contents look corrupt.
    InvalidData,
    /// Requested packet size is 0 or exceeds `MAX_IP_PACKET_SIZE`.
    InvalidSize,
}

/// Owned, registered wintun session.
pub struct Session {
    capacity:   u32,
    device:     RawHandle,
    region:     *mut u8,
    region_len: usize,
    send_evt:   RawHandle,
    recv_evt:   RawHandle,
    send_ring:  *mut RingHeader,    // driver writes here, we read
    recv_ring:  *mut RingHeader,    // we write here, driver reads
    recv_state: Mutex<ConsumerState>,
    send_state: Mutex<ProducerState>,
}

// Session is Send + Sync because all mutable state is behind the Mutexes
// and the kernel handles, ring memory and atomic ring header fields are
// safe to access from multiple threads.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

/// RAII guard for a slot reserved in the receive ring (i.e. an outgoing
/// packet). The slot is committed to the driver when the guard is dropped.
pub struct SendPacket<'a> {
    session:   &'a Session,
    data:      *mut u8,
    len:       u32,
}

/// RAII guard for a slot in the send ring (i.e. an incoming packet).
/// Released when the guard is dropped.
pub struct RecvPacket<'a> {
    session: &'a Session,
    data:    *const u8,
    len:     u32,
}

impl Session {
    /// Open the wintun device at `device_path` and register a new pair of
    /// rings of `capacity` bytes each. `capacity` must be a power of two in
    /// `[MIN_RING_CAPACITY, MAX_RING_CAPACITY]`.
    pub fn open<P: AsRef<OsStr>>(device_path: P, capacity: u32) -> io::Result<Self> {
        if capacity < MIN_RING_CAPACITY
            || capacity > MAX_RING_CAPACITY
            || !capacity.is_power_of_two()
        {
            return Err(io::Error::from_raw_os_error(ERROR_INVALID_PARAMETER as i32));
        }

        let ring_bytes = ring_buffer_bytes(capacity);
        let region_len = ring_bytes as usize * 2;

        // SAFETY: VirtualAlloc with NULL base returns a freshly-mapped region.
        let region = unsafe {
            VirtualAlloc(
                ptr::null_mut(), region_len,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        };
        if region.is_null() {
            return Err(io::Error::last_os_error());
        }
        let region = region as *mut u8;

        // Build the descriptor before we open the device so a failure on
        // CreateFile cleans up via Drop.
        let mut sess = Session {
            capacity,
            device:     INVALID_HANDLE_VALUE,
            region,
            region_len,
            send_evt:   ptr::null_mut(),
            recv_evt:   ptr::null_mut(),
            // SAFETY: `region` is a fresh page-aligned mapping of size 2*ring_bytes.
            send_ring:  region as *mut RingHeader,
            recv_ring:  unsafe { region.add(ring_bytes as usize) } as *mut RingHeader,
            recv_state: Mutex::new(ConsumerState::default()),
            send_state: Mutex::new(ProducerState::default()),
        };

        // SAFETY: We must keep these handles in `sess` so Drop cleans them up.
        unsafe {
            sess.send_evt = CreateEventW(ptr::null_mut(), FALSE, FALSE, ptr::null());
            if sess.send_evt.is_null() {
                return Err(io::Error::last_os_error());
            }
            sess.recv_evt = CreateEventW(ptr::null_mut(), FALSE, FALSE, ptr::null());
            if sess.recv_evt.is_null() {
                return Err(io::Error::last_os_error());
            }
        }

        // Open the device.
        let mut path: Vec<u16> = device_path.as_ref().encode_wide().collect();
        path.push(0);
        // SAFETY: path is NUL-terminated; all other args are documented constants.
        let device = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null_mut(), OPEN_EXISTING, 0, ptr::null_mut())
        };
        if device == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        sess.device = device;

        // Hand the rings to the driver.
        let rrb = RegisterRings {
            send: RingDescriptor {
                ring_size:  ring_bytes,
                _pad:       0,
                ring:       sess.send_ring,
                tail_moved: sess.send_evt,
            },
            receive: RingDescriptor {
                ring_size:  ring_bytes,
                _pad:       0,
                ring:       sess.recv_ring,
                tail_moved: sess.recv_evt,
            },
        };
        let mut returned: u32 = 0;
        // SAFETY: rrb is a valid struct, device handle was just opened.
        let ok = unsafe {
            DeviceIoControl(
                sess.device, TUN_IOCTL_REGISTER_RINGS,
                &rrb as *const _ as *const c_void, size_of::<RegisterRings>() as u32,
                ptr::null_mut(), 0, &mut returned, ptr::null_mut())
        };
        if ok == FALSE {
            return Err(io::Error::last_os_error());
        }

        Ok(sess)
    }

    /// Auto-reset event the driver signals when new packets are ready on the
    /// Send ring. Wait on it after `receive_packet()` returns `RingError::Empty`.
    pub fn read_wait_event(&self) -> RawHandle { self.send_evt }

    /// Try to reserve a slot in the Receive ring for an outgoing packet.
    pub fn allocate_send_packet(&self, size: u32) -> Result<SendPacket<'_>, RingError> {
        if size == 0 || size > MAX_IP_PACKET_SIZE { return Err(RingError::InvalidSize); }

        let aligned = align_up(size_of::<u32>() as u32 + size);
        let mut s = self.send_state.lock().unwrap();

        if s.tail >= self.capacity { return Err(RingError::Eof); }

        // SAFETY: recv_ring points at a valid mapping of `ring_buffer_bytes` size.
        let head = unsafe { ring_head(self.recv_ring) }.load(Ordering::Acquire);
        if head >= self.capacity { return Err(RingError::Eof); }

        let space = ring_wrap(head.wrapping_sub(s.tail).wrapping_sub(ALIGNMENT), self.capacity);
        if aligned > space { return Err(RingError::Full); }

        // SAFETY: tail is in range [0, capacity) and aligned; the slot fits in slack.
        let slot = unsafe { packet_at(self.recv_ring, s.tail) };
        // Mark "still being filled by user" (release_flag set).
        unsafe { &*slot }.size.store(size | RELEASE_FLAG, Ordering::Relaxed);
        let data = unsafe { packet_payload(slot) };

        s.tail = ring_wrap(s.tail.wrapping_add(aligned), self.capacity);
        s.in_flight += 1;
        drop(s);

        Ok(SendPacket { session: self, data, len: size })
    }

    /// Convenience: allocate + copy + commit, all in one.
    pub fn send(&self, packet: &[u8]) -> Result<(), RingError> {
        let len: u32 = packet.len().try_into().map_err(|_| RingError::InvalidSize)?;
        let mut buf = self.allocate_send_packet(len)?;
        buf.as_mut_slice().copy_from_slice(packet);
        Ok(())
    }

    /// Try to dequeue one incoming packet.
    pub fn receive_packet(&self) -> Result<Option<RecvPacket<'_>>, RingError> {
        let mut s = self.recv_state.lock().unwrap();

        if s.head >= self.capacity { return Err(RingError::Eof); }

        // SAFETY: send_ring is a valid mapping.
        let tail = unsafe { ring_tail(self.send_ring) }.load(Ordering::Acquire);
        if tail >= self.capacity { return Err(RingError::Eof); }
        if s.head == tail { return Ok(None); }

        let content = ring_wrap(tail.wrapping_sub(s.head), self.capacity);
        if content < size_of::<u32>() as u32 { return Err(RingError::InvalidData); }

        // SAFETY: head is in range and aligned; slot fits in slack.
        let slot = unsafe { packet_at(self.send_ring, s.head) };
        let raw = unsafe { &*slot }.size.load(Ordering::Relaxed);
        if raw > MAX_IP_PACKET_SIZE { return Err(RingError::InvalidData); }

        let aligned = align_up(size_of::<u32>() as u32 + raw);
        if aligned > content { return Err(RingError::InvalidData); }

        let data = unsafe { packet_payload(slot) } as *const u8;
        s.head = ring_wrap(s.head.wrapping_add(aligned), self.capacity);
        s.in_flight += 1;
        drop(s);

        Ok(Some(RecvPacket { session: self, data, len: raw }))
    }

    // ---- internal commit / release ----

    fn commit_send(&self, data: *mut u8) {
        let mut s = self.send_state.lock().unwrap();

        // SAFETY: `data` came from packet_payload of a slot still owned by us.
        let slot = unsafe { packet_from_payload(data) };
        unsafe { &*slot }.size.fetch_and(!RELEASE_FLAG, Ordering::Relaxed);

        while s.in_flight > 0 {
            let peek = unsafe { packet_at(self.recv_ring, s.tail_release) };
            let sz = unsafe { &*peek }.size.load(Ordering::Relaxed);
            if sz & RELEASE_FLAG != 0 { break; }
            s.tail_release = ring_wrap(
                s.tail_release.wrapping_add(align_up(size_of::<u32>() as u32 + sz)),
                self.capacity);
            s.in_flight -= 1;
        }

        // SAFETY: recv_ring still valid.
        let r = unsafe { &*self.recv_ring };
        if r.tail.load(Ordering::Relaxed) != s.tail_release {
            r.tail.store(s.tail_release, Ordering::Release);
            // StoreLoad fence: tail must be visible before reading Alertable.
            fence(Ordering::SeqCst);
            if r.alertable.load(Ordering::Acquire) != 0 {
                // SAFETY: recv_evt is a kernel event handle owned by self.
                unsafe { SetEvent(self.recv_evt); }
            }
        }
    }

    fn release_recv(&self, data: *const u8) {
        let mut s = self.recv_state.lock().unwrap();

        let slot = unsafe { packet_from_payload(data as *mut u8) };
        unsafe { &*slot }.size.fetch_or(RELEASE_FLAG, Ordering::Relaxed);

        while s.in_flight > 0 {
            let peek = unsafe { packet_at(self.send_ring, s.head_release) };
            let sz = unsafe { &*peek }.size.load(Ordering::Relaxed);
            if sz & RELEASE_FLAG == 0 { break; }
            s.head_release = ring_wrap(
                s.head_release.wrapping_add(
                    align_up(size_of::<u32>() as u32 + (sz & !RELEASE_FLAG))),
                self.capacity);
            s.in_flight -= 1;
        }

        let r = unsafe { &*self.send_ring };
        r.head.store(s.head_release, Ordering::Release);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: handles/pointers are private to us and either null or valid.
        unsafe {
            if self.device != INVALID_HANDLE_VALUE { CloseHandle(self.device); }
            if !self.send_evt.is_null() { CloseHandle(self.send_evt); }
            if !self.recv_evt.is_null() { CloseHandle(self.recv_evt); }
            if !self.region.is_null() {
                VirtualFree(self.region as *mut c_void, 0, MEM_RELEASE);
            }
        }
    }
}

impl<'a> SendPacket<'a> {
    /// Mutable view of the bytes you will send. Fill before drop.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: we exclusively own this slot until Drop.
        unsafe { std::slice::from_raw_parts_mut(self.data, self.len as usize) }
    }
}

impl<'a> Drop for SendPacket<'a> {
    fn drop(&mut self) {
        self.session.commit_send(self.data);
    }
}

impl<'a> std::ops::Deref for RecvPacket<'a> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: we exclusively own this slot until Drop.
        unsafe { std::slice::from_raw_parts(self.data, self.len as usize) }
    }
}

impl<'a> Drop for RecvPacket<'a> {
    fn drop(&mut self) {
        self.session.release_recv(self.data);
    }
}

// ============================================================================
// Internal layout helpers
// ============================================================================

const ALIGNMENT: u32     = 4;
const RELEASE_FLAG: u32  = 0x8000_0000;
const RING_SLACK: u32    = 0x0001_0000;       // max_packet_size - ALIGNMENT

#[inline]
const fn align_up(x: u32) -> u32 { (x + ALIGNMENT - 1) & !(ALIGNMENT - 1) }

#[inline]
const fn ring_wrap(v: u32, cap: u32) -> u32 { v & (cap - 1) }

#[inline]
const fn ring_buffer_bytes(capacity: u32) -> u32 {
    // 12-byte header + capacity + 0x10000 slack
    12 + capacity + RING_SLACK
}

#[repr(C)]
struct RingHeader {
    head:      AtomicU32,
    tail:      AtomicU32,
    alertable: AtomicI32,
    // followed by `data: [u8; capacity + RING_SLACK]`
}
const _: () = assert!(size_of::<RingHeader>() == 12);

#[repr(C)]
struct PacketHeader {
    size: AtomicU32,
}

#[repr(C)]
struct RingDescriptor {
    ring_size:  u32,
    _pad:       u32,
    ring:       *mut RingHeader,
    tail_moved: RawHandle,
}

#[repr(C)]
struct RegisterRings {
    send:    RingDescriptor,
    receive: RingDescriptor,
}

#[inline]
unsafe fn ring_head(r: *const RingHeader) -> &'static AtomicU32 {
    unsafe { &(*r).head }
}
#[inline]
unsafe fn ring_tail(r: *const RingHeader) -> &'static AtomicU32 {
    unsafe { &(*r).tail }
}

/// `offset` is a byte index into the ring's `Data[]` (so [0, capacity + slack)).
#[inline]
unsafe fn packet_at(ring: *mut RingHeader, offset: u32) -> *mut PacketHeader {
    unsafe {
        let base = (ring as *mut u8).add(size_of::<RingHeader>());
        base.add(offset as usize) as *mut PacketHeader
    }
}

#[inline]
unsafe fn packet_payload(p: *mut PacketHeader) -> *mut u8 {
    unsafe { (p as *mut u8).add(size_of::<PacketHeader>()) }
}

#[inline]
unsafe fn packet_from_payload(data: *mut u8) -> *mut PacketHeader {
    unsafe { (data.sub(size_of::<PacketHeader>())) as *mut PacketHeader }
}

#[derive(Default)]
struct ProducerState {
    tail:         u32,
    tail_release: u32,
    in_flight:    u32,
}

#[derive(Default)]
struct ConsumerState {
    head:         u32,
    head_release: u32,
    in_flight:    u32,
}

// ============================================================================
// Minimal Win32 FFI (kernel32.dll). No external crates required.
// ============================================================================

pub type RawHandle = *mut c_void;

const FALSE: i32 = 0;
const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;

const GENERIC_READ: u32      = 0x8000_0000;
const GENERIC_WRITE: u32     = 0x4000_0000;
const FILE_SHARE_READ: u32   = 0x0000_0001;
const FILE_SHARE_WRITE: u32  = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32     = 3;

const MEM_COMMIT: u32   = 0x0000_1000;
const MEM_RESERVE: u32  = 0x0000_2000;
const MEM_RELEASE: u32  = 0x0000_8000;
const PAGE_READWRITE: u32 = 0x04;

const ERROR_INVALID_PARAMETER: u32 = 87;

const TUN_IOCTL_REGISTER_RINGS: u32 = 0xCA6C_E5C0;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        name: *const u16, access: u32, share_mode: u32,
        security: *mut c_void, creation_disposition: u32,
        flags_and_attributes: u32, template_file: RawHandle) -> RawHandle;

    fn CloseHandle(h: RawHandle) -> i32;

    fn DeviceIoControl(
        device: RawHandle, code: u32,
        in_buf: *const c_void, in_size: u32,
        out_buf: *mut c_void, out_size: u32,
        bytes_returned: *mut u32, overlapped: *mut c_void) -> i32;

    fn CreateEventW(
        attrs: *mut c_void, manual_reset: i32, initial_state: i32,
        name: *const u16) -> RawHandle;

    fn SetEvent(h: RawHandle) -> i32;

    fn VirtualAlloc(
        addr: *mut c_void, size: usize, allocation_type: u32, protect: u32)
        -> *mut c_void;

    fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
}

// ============================================================================
// Small smoke test (link-time only — does not exercise the driver).
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_have_expected_size() {
        assert_eq!(size_of::<RingHeader>(),    12);
        assert_eq!(size_of::<PacketHeader>(),   4);
        // On 64-bit: 4 + 4(pad) + 8 + 8 = 24 per descriptor, * 2 = 48
        assert_eq!(size_of::<RegisterRings>(), 48);
    }

    #[test]
    fn align_and_wrap() {
        assert_eq!(align_up(0), 0);
        assert_eq!(align_up(1), 4);
        assert_eq!(align_up(4), 4);
        assert_eq!(align_up(5), 8);
        assert_eq!(ring_wrap(0x12345, 0x10000), 0x2345);
    }

    #[test]
    fn ioctl_value_matches_spec() {
        // CTL_CODE(0xCA6C, 0x970, METHOD_BUFFERED=0, FILE_READ_DATA|FILE_WRITE_DATA=3)
        // = (0xCA6C << 16) | (3 << 14) | (0x970 << 2) | 0
        assert_eq!(TUN_IOCTL_REGISTER_RINGS, 0xCA6CE5C0);
    }

    #[test]
    fn rejects_bad_capacity() {
        // We can't actually open a device in a unit test; we just verify the
        // capacity check fires before any FFI happens.
        for cap in [0u32, 1, 100_000, MAX_RING_CAPACITY + 1, MIN_RING_CAPACITY + 1] {
            match Session::open(std::ffi::OsStr::new("\\\\.\\NONEXISTENT"), cap) {
                Err(e) => assert_eq!(e.raw_os_error(), Some(ERROR_INVALID_PARAMETER as i32),
                                     "cap={cap}"),
                Ok(_) => panic!("cap={cap} should have failed"),
            }
        }
    }
}
