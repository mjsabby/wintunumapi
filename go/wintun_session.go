// SPDX-License-Identifier: MIT
//
// Clean-room user-mode wintun session client in Go.
// Implements TUN_IOCTL_REGISTER_RINGS (0xCA6CE5C0) plus producer/consumer
// access to the shared-memory rings. No admin operations.

//go:build windows

package wintunsession

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	MinRingCapacity  uint32 = 0x00020000
	MaxRingCapacity  uint32 = 0x04000000
	MaxIPPacketSize  uint32 = 0x0000FFFF

	ioctlRegisterRings uint32 = 0xCA6CE5C0
	alignment          uint32 = 4
	releaseFlag        uint32 = 0x80000000
	ringSlack          uint32 = 0x10000 // maxPacket - alignment
)

// Sentinel errors returned by the non-IO methods.
var (
	ErrEmpty       = errors.New("wintun: ring empty")
	ErrFull        = errors.New("wintun: ring full")
	ErrEOF         = errors.New("wintun: adapter shutting down")
	ErrInvalidData = errors.New("wintun: corrupt ring data")
	ErrInvalidSize = errors.New("wintun: packet size out of range")
)

// ringHeader is the 12-byte header at the start of each ring.
// All three fields are accessed atomically with explicit ordering.
type ringHeader struct {
	head      uint32
	tail      uint32
	alertable int32
}

// registerRings mirrors the driver's TUN_REGISTER_RINGS struct.
// 64-bit layout: 4+4(pad)+8+8 = 24 bytes per descriptor, *2 = 48 total.
type registerRings struct {
	send    ringDescriptor
	receive ringDescriptor
}

type ringDescriptor struct {
	ringSize  uint32
	_pad      uint32
	ring      *ringHeader
	tailMoved windows.Handle
}

// Session is an open wintun runtime session.
type Session struct {
	capacity uint32
	device   windows.Handle
	region   uintptr // base address from VirtualAlloc
	regLen   uintptr
	sendEvt  windows.Handle
	recvEvt  windows.Handle
	sendRing *ringHeader // driver writes; we read
	recvRing *ringHeader // we write; driver reads

	sendMu       sync.Mutex
	sendTail     uint32
	sendRel      uint32
	sendInflight uint32

	recvMu       sync.Mutex
	recvHead     uint32
	recvRel      uint32
	recvInflight uint32
}

// Open opens the wintun device at devicePath and registers a fresh pair of
// rings of `capacity` bytes each. `capacity` must be a power of two in
// [MinRingCapacity, MaxRingCapacity].
func Open(devicePath string, capacity uint32) (*Session, error) {
	if capacity < MinRingCapacity || capacity > MaxRingCapacity ||
		capacity&(capacity-1) != 0 {
		return nil, fmt.Errorf("wintun: invalid capacity %d", capacity)
	}

	ringBytes := ringBufferBytes(capacity)
	totalBytes := uintptr(ringBytes) * 2

	region, err := windows.VirtualAlloc(0, totalBytes,
		windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, fmt.Errorf("wintun: VirtualAlloc: %w", err)
	}

	s := &Session{
		capacity: capacity,
		region:   region,
		regLen:   totalBytes,
		device:   windows.InvalidHandle,
		sendRing: (*ringHeader)(unsafe.Pointer(region)),
		recvRing: (*ringHeader)(unsafe.Pointer(region + uintptr(ringBytes))),
	}

	// Ensure full cleanup on partial failure.
	cleanup := s
	defer func() { if cleanup != nil { cleanup.Close() } }()

	s.sendEvt, err = windows.CreateEvent(nil, 0, 0, nil)
	if err != nil { return nil, fmt.Errorf("wintun: CreateEvent send: %w", err) }
	s.recvEvt, err = windows.CreateEvent(nil, 0, 0, nil)
	if err != nil { return nil, fmt.Errorf("wintun: CreateEvent recv: %w", err) }

	pathW, err := windows.UTF16PtrFromString(devicePath)
	if err != nil { return nil, fmt.Errorf("wintun: bad device path: %w", err) }

	s.device, err = windows.CreateFile(pathW,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("wintun: CreateFile %q: %w", devicePath, err)
	}

	rrb := registerRings{
		send: ringDescriptor{
			ringSize: ringBytes, ring: s.sendRing, tailMoved: s.sendEvt,
		},
		receive: ringDescriptor{
			ringSize: ringBytes, ring: s.recvRing, tailMoved: s.recvEvt,
		},
	}
	var returned uint32
	err = windows.DeviceIoControl(s.device, ioctlRegisterRings,
		(*byte)(unsafe.Pointer(&rrb)), uint32(unsafe.Sizeof(rrb)),
		nil, 0, &returned, nil)
	if err != nil {
		return nil, fmt.Errorf("wintun: TUN_IOCTL_REGISTER_RINGS: %w", err)
	}

	cleanup = nil
	return s, nil
}

// Close releases the device handle, events, and ring memory.
func (s *Session) Close() {
	if s == nil { return }
	if s.device != 0 && s.device != windows.InvalidHandle {
		windows.CloseHandle(s.device)
		s.device = windows.InvalidHandle
	}
	if s.sendEvt != 0 { windows.CloseHandle(s.sendEvt); s.sendEvt = 0 }
	if s.recvEvt != 0 { windows.CloseHandle(s.recvEvt); s.recvEvt = 0 }
	if s.region != 0 {
		_ = windows.VirtualFree(s.region, 0, windows.MEM_RELEASE)
		s.region = 0
	}
}

// ReadWaitEvent returns the auto-reset event the driver signals when
// new packets are available. Wait on it after ReceivePacket returns ErrEmpty.
func (s *Session) ReadWaitEvent() windows.Handle { return s.sendEvt }

// AllocateSendPacket reserves `size` bytes in the outgoing (Receive) ring
// and returns a writable slice; fill it and call SendPacket(buf).
func (s *Session) AllocateSendPacket(size uint32) ([]byte, error) {
	if size == 0 || size > MaxIPPacketSize { return nil, ErrInvalidSize }
	aligned := alignUp(4 + size)

	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	if s.sendTail >= s.capacity { return nil, ErrEOF }
	head := atomic.LoadUint32(&s.recvRing.head)
	if head >= s.capacity { return nil, ErrEOF }

	space := ringWrap(head-s.sendTail-alignment, s.capacity)
	if aligned > space { return nil, ErrFull }

	slot := packetAt(s.recvRing, s.sendTail)
	atomic.StoreUint32(&slot.size, size|releaseFlag)
	data := packetPayload(slot, size)

	s.sendTail = ringWrap(s.sendTail+aligned, s.capacity)
	s.sendInflight++
	return data, nil
}

// SendPacket commits a buffer obtained from AllocateSendPacket.
func (s *Session) SendPacket(packet []byte) {
	if len(packet) == 0 { return }
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	hdr := packetFromPayload(packet)
	for {
		old := atomic.LoadUint32(&hdr.size)
		if atomic.CompareAndSwapUint32(&hdr.size, old, old&^releaseFlag) { break }
	}

	for s.sendInflight > 0 {
		peek := packetAt(s.recvRing, s.sendRel)
		sz := atomic.LoadUint32(&peek.size)
		if sz&releaseFlag != 0 { break }
		s.sendRel = ringWrap(s.sendRel+alignUp(4+sz), s.capacity)
		s.sendInflight--
	}

	if atomic.LoadUint32(&s.recvRing.tail) != s.sendRel {
		atomic.StoreUint32(&s.recvRing.tail, s.sendRel)
		// Go's sync/atomic guarantees sequential consistency, which already
		// implies a StoreLoad fence between the Store above and the Load below.
		if atomic.LoadInt32(&s.recvRing.alertable) != 0 {
			_ = windows.SetEvent(s.recvEvt)
		}
	}
}

// Send is a convenience that allocates, copies, and commits in one call.
func (s *Session) Send(packet []byte) error {
	if uint64(len(packet)) > uint64(MaxIPPacketSize) { return ErrInvalidSize }
	buf, err := s.AllocateSendPacket(uint32(len(packet)))
	if err != nil { return err }
	copy(buf, packet)
	s.SendPacket(buf)
	return nil
}

// ReceivePacket dequeues one incoming packet, or returns ErrEmpty/ErrEOF.
// The returned slice is valid until ReleaseReceivePacket is called with it.
func (s *Session) ReceivePacket() ([]byte, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	if s.recvHead >= s.capacity { return nil, ErrEOF }
	tail := atomic.LoadUint32(&s.sendRing.tail)
	if tail >= s.capacity { return nil, ErrEOF }
	if s.recvHead == tail { return nil, ErrEmpty }

	content := ringWrap(tail-s.recvHead, s.capacity)
	if content < 4 { return nil, ErrInvalidData }

	slot := packetAt(s.sendRing, s.recvHead)
	sz := atomic.LoadUint32(&slot.size)
	if sz > MaxIPPacketSize { return nil, ErrInvalidData }
	aligned := alignUp(4 + sz)
	if aligned > content { return nil, ErrInvalidData }

	data := packetPayload(slot, sz)
	s.recvHead = ringWrap(s.recvHead+aligned, s.capacity)
	s.recvInflight++
	return data, nil
}

// ReleaseReceivePacket releases a slot obtained from ReceivePacket.
func (s *Session) ReleaseReceivePacket(packet []byte) {
	if len(packet) == 0 { return }
	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	hdr := packetFromPayload(packet)
	for {
		old := atomic.LoadUint32(&hdr.size)
		if atomic.CompareAndSwapUint32(&hdr.size, old, old|releaseFlag) { break }
	}

	for s.recvInflight > 0 {
		peek := packetAt(s.sendRing, s.recvRel)
		sz := atomic.LoadUint32(&peek.size)
		if sz&releaseFlag == 0 { break }
		s.recvRel = ringWrap(s.recvRel+alignUp(4+(sz&^releaseFlag)), s.capacity)
		s.recvInflight--
	}
	atomic.StoreUint32(&s.sendRing.head, s.recvRel)
}

// ---- internal helpers ----

func alignUp(x uint32) uint32 { return (x + alignment - 1) &^ (alignment - 1) }

func ringWrap(v, cap uint32) uint32 { return v & (cap - 1) }

func ringBufferBytes(capacity uint32) uint32 { return 12 + capacity + ringSlack }

type packetHeader struct {
	size uint32
}

func packetAt(r *ringHeader, offset uint32) *packetHeader {
	base := unsafe.Pointer(r)
	return (*packetHeader)(unsafe.Add(base, 12+uintptr(offset)))
}

// packetPayload returns a slice of the packet's data bytes (without the
// 4-byte size header).
func packetPayload(p *packetHeader, size uint32) []byte {
	return unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(p), 4)), int(size))
}

// packetFromPayload finds the packet header given a payload slice.
func packetFromPayload(data []byte) *packetHeader {
	return (*packetHeader)(unsafe.Add(unsafe.Pointer(&data[0]), -4))
}
