//go:build windows

package wintunsession

import (
	"strings"
	"testing"
	"unsafe"
)

func TestStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(ringHeader{}); got != 12 {
		t.Fatalf("ringHeader size = %d, want 12", got)
	}
	if got := unsafe.Sizeof(registerRings{}); got != 48 {
		t.Fatalf("registerRings size = %d, want 48", got)
	}
}

func TestIoctlValue(t *testing.T) {
	// CTL_CODE(0xCA6C, 0x970, METHOD_BUFFERED=0, FILE_READ_DATA|FILE_WRITE_DATA=3)
	const want = uint32(0xCA6CE5C0)
	if ioctlRegisterRings != want {
		t.Fatalf("ioctl = %#x, want %#x", ioctlRegisterRings, want)
	}
}

func TestAlignAndWrap(t *testing.T) {
	cases := []struct{ in, want uint32 }{{0, 0}, {1, 4}, {4, 4}, {5, 8}, {65535, 65536}}
	for _, c := range cases {
		if got := alignUp(c.in); got != c.want {
			t.Errorf("alignUp(%d) = %d, want %d", c.in, got, c.want)
		}
	}
	if got := ringWrap(0x12345, 0x10000); got != 0x2345 {
		t.Errorf("ringWrap = %#x, want 0x2345", got)
	}
}

func TestRejectsBadCapacity(t *testing.T) {
	for _, cap := range []uint32{0, 1, 100000, MaxRingCapacity + 1, MinRingCapacity + 1} {
		_, err := Open("\\\\.\\NONEXISTENT", cap)
		if err == nil {
			t.Fatalf("capacity %d should have failed", cap)
		}
		if !strings.Contains(err.Error(), "invalid capacity") {
			t.Fatalf("capacity %d: unexpected error %v", cap, err)
		}
	}
}
