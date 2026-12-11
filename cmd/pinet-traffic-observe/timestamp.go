package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"time"
)

// kernelTimestamp parses Linux SCM_TIMESTAMPNS(_NEW), whose timestamp is
// CLOCK_REALTIME. It deliberately rejects unrecognized 32-bit ABI layouts.
func kernelTimestamp(oob []byte, flags int) (time.Time, bool) {
	if flags&unix.MSG_CTRUNC != 0 {
		return time.Time{}, false
	}
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return time.Time{}, false
	}
	for _, m := range messages {
		if m.Header.Level != unix.SOL_SOCKET || (m.Header.Type != unix.SO_TIMESTAMPNS_NEW && m.Header.Type != unix.SO_TIMESTAMPNS) {
			continue
		}
		if len(m.Data) < 16 {
			return time.Time{}, false
		}
		sec := int64(binary.NativeEndian.Uint64(m.Data[:8]))
		nsec := int64(binary.NativeEndian.Uint64(m.Data[8:16]))
		if sec < 0 || nsec < 0 || nsec >= 1e9 {
			return time.Time{}, false
		}
		return time.Unix(sec, nsec).UTC(), true
	}
	return time.Time{}, false
}
