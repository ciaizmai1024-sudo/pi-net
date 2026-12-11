package linux

import (
	"encoding/binary"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// httpCaptureBatchSlots is the number of datagrams taken per recvmmsg call.
// Each slot keeps one frame buffer plus a small control buffer, so the receive
// path never allocates per packet. 32 slots x 64 KiB is ~2 MiB of resident
// buffers, which is reported separately from the reassembly budget.
// HTTPCaptureBatchSlots is exported so reports can state how many datagrams
// one recvmmsg call drains.
const HTTPCaptureBatchSlots = httpCaptureBatchSlots

const httpCaptureBatchSlots = 32

const httpCaptureFrameMax = 65535

type captureSlot struct {
	buf []byte
	oob []byte
}

// captureMMsg mirrors struct mmsghdr on 64-bit Linux (kernel msghdr plus
// msg_len and trailing padding).
type captureMMsg struct {
	hdr unix.Msghdr
	n   uint32
	_   uint32
}

func newCaptureBatch(slots int) ([]captureSlot, []captureMMsg) {
	bufs := make([]captureSlot, slots)
	msgs := make([]captureMMsg, slots)
	for i := range bufs {
		bufs[i].buf = make([]byte, httpCaptureFrameMax)
		bufs[i].oob = make([]byte, 64)
		msgs[i].hdr.Name = nil
		msgs[i].hdr.Namelen = 0
		msgs[i].hdr.Iov = &unix.Iovec{Base: &bufs[i].buf[0], Len: httpCaptureFrameMax}
		msgs[i].hdr.SetIovlen(1)
		msgs[i].hdr.Control = &bufs[i].oob[0]
		msgs[i].hdr.SetControllen(len(bufs[i].oob))
	}
	return bufs, msgs
}

// recvmmsgFrames fills up to len(msgs) queued datagrams in one syscall. The
// socket's SO_RCVTIMEO still bounds the wait for the first datagram.
func recvmmsgFrames(fd int, msgs []captureMMsg) (int, error) {
	if len(msgs) == 0 {
		return 0, unix.EINVAL
	}
	r0, _, errno := unix.Syscall6(unix.SYS_RECVMMSG,
		uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r0), nil
}

// enableKernelSocketTimestamps asks the kernel to attach a receive timestamp to
// every datagram. The label it returns says which mechanism is in use; the
// caller must report "application clock" when the socket option is unavailable,
// because an application clock timestamp is not a kernel receive time.
func enableKernelSocketTimestamps(fd int) (string, error) {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1); err == nil {
		return "so_timestampns_new", nil
	} else if err2 := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err2 == nil {
		return "so_timestampns", nil
	} else {
		return "", err
	}
}

// SCM_TIMESTAMP_NEW and SCM_TIMESTAMPNS_NEW are the 64-bit time_t variants the
// kernel sends for SO_TIMESTAMP_NEW / SO_TIMESTAMPNS_NEW. They are not in the
// pinned x/sys constants, so the kernel's own values are named here.
const (
	scmTimestampNew   = 0x3f
	scmTimestampNSNew = 0x40
)

// kernelSocketTimestamp reads the receive timestamp the kernel placed in a
// control buffer. A missing, short or unrecognised control message is reported
// as absent; it is never replaced with a zero time. A legacy timeval control
// message is converted, and a timestamp of exactly zero is rejected because it
// means "unset" rather than 1970.
func kernelSocketTimestamp(oob []byte) (time.Time, bool) {
	if len(oob) < unix.SizeofCmsghdr {
		return time.Time{}, false
	}
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	length := int(h.Len)
	if length < unix.SizeofCmsghdr || length > len(oob) {
		return time.Time{}, false
	}
	if h.Level != unix.SOL_SOCKET {
		return time.Time{}, false
	}
	var timeval bool
	switch h.Type {
	case unix.SCM_TIMESTAMPNS, scmTimestampNSNew:
	case unix.SCM_TIMESTAMP, scmTimestampNew:
		timeval = true
	default:
		return time.Time{}, false
	}
	body := oob[unix.CmsgLen(0):length]
	if len(body) < 16 {
		return time.Time{}, false
	}
	sec := int64(binary.NativeEndian.Uint64(body[0:8]))
	sub := int64(binary.NativeEndian.Uint64(body[8:16]))
	if sec <= 0 {
		return time.Time{}, false
	}
	if timeval {
		return time.Unix(sec, sub*1000), true
	}
	return time.Unix(sec, sub), true
}
