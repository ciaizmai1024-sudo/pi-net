package linux

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func cmsgWithTimespec(level, typ int32, sec, nsec int64) []byte {
	body := make([]byte, 16)
	binary.NativeEndian.PutUint64(body[0:8], uint64(sec))
	binary.NativeEndian.PutUint64(body[8:16], uint64(nsec))
	raw := make([]byte, unix.CmsgSpace(len(body)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&raw[0]))
	h.Len = uint64(unix.CmsgLen(len(body)))
	h.Level = level
	h.Type = typ
	copy(raw[unix.CmsgLen(0):], body)
	return raw
}

func TestKernelSocketTimestampAcceptsRealControlMessage(t *testing.T) {
	at, ok := kernelSocketTimestamp(cmsgWithTimespec(unix.SOL_SOCKET, unix.SCM_TIMESTAMPNS, 1765000000, 123456789))
	if !ok || !at.Equal(time.Unix(1765000000, 123456789)) {
		t.Fatalf("%v %v", at, ok)
	}
	// The kernel sends the *_NEW control types for SO_TIMESTAMPNS_NEW on 64-bit
	// time_t builds; the legacy variants must keep working as well.
	if _, ok := kernelSocketTimestamp(cmsgWithTimespec(unix.SOL_SOCKET, scmTimestampNSNew, 1765000000, 7)); !ok {
		t.Fatal("SCM_TIMESTAMPNS_NEW rejected")
	}
	at, ok = kernelSocketTimestamp(cmsgWithTimespec(unix.SOL_SOCKET, unix.SCM_TIMESTAMP, 1765000000, 1500))
	if !ok || !at.Equal(time.Unix(1765000000, 1_500_000)) {
		t.Fatalf("legacy timeval not converted: %v %v", at, ok)
	}
}

func TestKernelSocketTimestampRejectsMissingOrForeignControl(t *testing.T) {
	if _, ok := kernelSocketTimestamp(nil); ok {
		t.Fatal("empty control buffer reported a time")
	}
	if _, ok := kernelSocketTimestamp(make([]byte, 8)); ok {
		t.Fatal("short control buffer reported a time")
	}
	if _, ok := kernelSocketTimestamp(make([]byte, 64)); ok {
		t.Fatal("zeroed control buffer reported a time")
	}
	if _, ok := kernelSocketTimestamp(cmsgWithTimespec(unix.SOL_SOCKET, unix.SCM_RIGHTS, 1765000000, 0)); ok {
		t.Fatal("unrelated control message reported a time")
	}
	if _, ok := kernelSocketTimestamp(cmsgWithTimespec(42, unix.SCM_TIMESTAMPNS, 1765000000, 0)); ok {
		t.Fatal("non-socket control message reported a time")
	}
	if _, ok := kernelSocketTimestamp(cmsgWithTimespec(unix.SOL_SOCKET, unix.SCM_TIMESTAMPNS, 0, 0)); ok {
		t.Fatal("zero timestamp accepted as a real receive time")
	}
}

func TestRecvmmsgFramesDrainsSeveralDatagrams(t *testing.T) {
	sa, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Skipf("socketpair unavailable: %v", err)
	}
	defer unix.Close(sa[0])
	defer unix.Close(sa[1])
	// A short receive timeout keeps this test from hanging if the kernel does
	// not deliver all three datagrams.
	if err := unix.SetsockoptTimeval(sa[0], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50_000}); err != nil {
		t.Skipf("SO_RCVTIMEO unavailable: %v", err)
	}
	slots, msgs := newCaptureBatch(4)
	if len(slots) != 4 || len(msgs) != 4 {
		t.Fatalf("slots=%d msgs=%d", len(slots), len(msgs))
	}
	for _, payload := range []string{"alpha", "bravo", "charlie"} {
		if err := unix.Sendto(sa[1], []byte(payload), 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	n, err := recvmmsgFrames(sa[0], msgs)
	if err != nil {
		t.Fatalf("recvmmsg: %v", err)
	}
	if n != 3 {
		t.Fatalf("received %d datagrams", n)
	}
	for i, want := range []string{"alpha", "bravo", "charlie"} {
		if got := string(slots[i].buf[:msgs[i].n]); got != want {
			t.Fatalf("slot %d = %q want %q", i, got, want)
		}
	}
}

func TestRecvmmsgFramesTimesOutWithoutTraffic(t *testing.T) {
	sa, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if e != nil {
		t.Skipf("socketpair unavailable: %v", e)
	}
	defer unix.Close(sa[0])
	defer unix.Close(sa[1])
	tv := unix.Timeval{Usec: 50_000}
	if err := unix.SetsockoptTimeval(sa[0], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Skipf("SO_RCVTIMEO unavailable: %v", err)
	}
	_, msgs := newCaptureBatch(4)
	if _, err := recvmmsgFrames(sa[0], msgs); err != unix.EAGAIN && err != unix.EWOULDBLOCK {
		t.Fatalf("expected a timeout, got %v", err)
	}
}

func TestHTTPCaptureBatchReceiveCarriesKernelTimestamps(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("loopback unavailable: %v", err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Skipf("AF_PACKET unavailable (needs CAP_NET_RAW): %v", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3}); err != nil {
		t.Fatalf("SO_RCVTIMEO: %v", err)
	}
	source, err := enableKernelSocketTimestamps(fd)
	if err != nil {
		t.Fatalf("kernel timestamps unavailable: %v", err)
	}
	if source != "so_timestampns_new" && source != "so_timestampns" {
		t.Fatalf("unexpected timestamp source %q", source)
	}
	slots, msgs := newCaptureBatch(httpCaptureBatchSlots)
	peer, err := net.ListenPacket("udp", "127.0.0.1:41777")
	if err != nil {
		t.Skipf("loopback udp unavailable: %v", err)
	}
	defer peer.Close()
	client, err := net.Dial("udp", peer.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	for range 3 {
		if _, err := client.Write([]byte("probe")); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	n, err := recvmmsgFrames(fd, msgs)
	if err != nil {
		t.Fatalf("recvmmsg: %v", err)
	}
	if n < 1 {
		t.Fatalf("batch receive saw %d frames", n)
	}
	seen, stamped := 0, 0
	for i := 0; i < n; i++ {
		if msgs[i].n == 0 {
			continue
		}
		seen++
		at, ok := kernelSocketTimestamp(slots[i].oob)
		if !ok {
			continue
		}
		if at.After(now.Add(time.Minute)) || at.Before(now.Add(-time.Hour)) {
			t.Fatalf("implausible kernel timestamp %v (now %v)", at.UTC(), now.UTC())
		}
		stamped++
	}
	if stamped != seen {
		t.Fatalf("batched kernel timestamps missing: %d of %d frames", seen-stamped, seen)
	}
}
