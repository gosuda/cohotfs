//go:build darwin

package store

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func peerUIDFromRawConn(rawConn syscall.RawConn) (uint32, error) {
	var (
		cred   *unix.Xucred
		getErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		cred, getErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, fmt.Errorf("control raw unix conn: %w", err)
	}
	if getErr != nil {
		return 0, fmt.Errorf("getsockopt LOCAL_PEERCRED: %w", getErr)
	}
	return cred.Uid, nil
}
