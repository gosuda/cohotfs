//go:build linux

package store

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func peerUIDFromRawConn(rawConn syscall.RawConn) (uint32, error) {
	var (
		cred   *unix.Ucred
		getErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		cred, getErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, fmt.Errorf("control raw unix conn: %w", err)
	}
	if getErr != nil {
		return 0, fmt.Errorf("getsockopt SO_PEERCRED: %w", getErr)
	}
	return cred.Uid, nil
}
