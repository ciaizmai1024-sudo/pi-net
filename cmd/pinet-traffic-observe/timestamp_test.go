package main

import (
	"golang.org/x/sys/unix"
	"testing"
	"time"
)

func TestRealKernelTimestampAncillary(t *testing.T) {
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd[0])
	defer unix.Close(fd[1])
	if err = unix.SetsockoptInt(fd[1], unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1); err != nil {
		t.Skipf("SO_TIMESTAMPNS_NEW unavailable: %v", err)
	}
	before := time.Now()
	if _, err = unix.Write(fd[0], []byte("x")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(16))
	_, n, flags, _, err := unix.Recvmsg(fd[1], data, oob, 0)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	stamp, ok := kernelTimestamp(oob[:n], flags)
	if !ok || stamp.Before(before.Add(-time.Second)) || stamp.After(after.Add(time.Second)) {
		t.Fatalf("timestamp %v ok=%v", stamp, ok)
	}
	if _, ok = kernelTimestamp(oob[:n], flags|unix.MSG_CTRUNC); ok {
		t.Fatal("truncated ancillary accepted")
	}
}
func TestQueuedKernelTimestampMapsToPreviousPhase(t *testing.T) {
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd[0])
	defer unix.Close(fd[1])
	if err = unix.SetsockoptInt(fd[1], unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1); err != nil {
		t.Skipf("timestamp unavailable: %v", err)
	}
	var p phases
	if err = p.mark("baseline", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = unix.Write(fd[0], []byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if err = p.mark("play_1", time.Now()); err != nil {
		t.Fatal(err)
	}
	data, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(16))
	_, n, flags, _, err := unix.Recvmsg(fd[1], data, oob, 0)
	if err != nil {
		t.Fatal(err)
	}
	stamp, ok := kernelTimestamp(oob[:n], flags)
	if !ok || !p.observeAt(stamp, false, 42) || p.items[0].DownloadBytes != 42 || p.items[1].DownloadBytes != 0 {
		t.Fatalf("stamp=%v ok=%v phases=%+v", stamp, ok, p.items)
	}
}
func TestMissingTimestampIsUnavailable(t *testing.T) {
	if _, ok := kernelTimestamp(nil, 0); ok {
		t.Fatal("missing timestamp accepted")
	}
}
