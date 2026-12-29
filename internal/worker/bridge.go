package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/store"
)

const bridgeNoHalfCloseDrainTimeout = 200 * time.Millisecond

// RunBridge relays pure binary traffic bidirectionally between stdin/stdout and
// the workspace's local uplink IPC socket (resolved from trusted meta.json).
// No banners or diagnostics are ever written to stdout; diagnostics are written
// exclusively to stderr.
func RunBridge(ctx context.Context, paths *store.Paths, wsID string, stdin io.Reader, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if paths == nil {
		err := errors.New("worker bridge: paths must not be nil")
		writeBridgeDiag(stderr, err)
		return err
	}
	if err := store.ValidateWSID(wsID); err != nil {
		writeBridgeDiag(stderr, err)
		return err
	}
	if stdin == nil || stdout == nil {
		err := errors.New("worker bridge: stdin and stdout must not be nil")
		writeBridgeDiag(stderr, err)
		return err
	}

	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
	if err != nil {
		err = fmt.Errorf("worker bridge: load workspace meta: %w", err)
		writeBridgeDiag(stderr, err)
		return err
	}
	if meta.WSID != "" && meta.WSID != wsID {
		err = fmt.Errorf("worker bridge: meta.json ws_id mismatch (%q != %q)", meta.WSID, wsID)
		writeBridgeDiag(stderr, err)
		return err
	}
	if meta.Detached || meta.NetworkCut {
		err = errors.New("worker bridge: workspace is detached")
		writeBridgeDiag(stderr, err)
		return err
	}

	rtDir := strings.TrimSpace(meta.RuntimeDir)
	if rtDir == "" || !filepath.IsAbs(rtDir) {
		err = fmt.Errorf("worker bridge: invalid runtime_dir %q in meta.json", meta.RuntimeDir)
		writeBridgeDiag(stderr, err)
		return err
	}
	rtDir = filepath.Clean(rtDir)

	uplinkAddr := paths.UplinkIPCAddr(rtDir, wsID)
	conn, err := store.DialLocalIPC(ctx, uplinkAddr)
	if err != nil {
		err = fmt.Errorf("worker bridge: dial uplink %q: %w", uplinkAddr, err)
		writeBridgeDiag(stderr, err)
		return err
	}
	defer func() { _ = conn.Close() }()

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
	}()

	_, hasCloseWrite := conn.(interface{ CloseWrite() error })

	inErrCh := make(chan error, 1)
	go func() {
		_, cerr := io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		inErrCh <- cerr
	}()

	outErrCh := make(chan error, 1)
	go func() {
		_, cerr := io.Copy(stdout, conn)
		outErrCh <- cerr
	}()

	var relayErr error
	select {
	case outErr := <-outErrCh:
		_ = conn.Close()
		relayErr = outErr
	case inErr := <-inErrCh:
		if inErr != nil {
			_ = conn.Close()
			<-outErrCh
			relayErr = inErr
		} else if !hasCloseWrite {
			// Transports without half-close support (such as Windows Named Pipes)
			// cannot deliver write-EOF to the peer. Allow a short drain window for
			// any final response bytes, then close conn so outErrCh exits promptly.
			_ = conn.SetReadDeadline(time.Now().Add(bridgeNoHalfCloseDrainTimeout))
			select {
			case outErr := <-outErrCh:
				_ = conn.Close()
				if outErr != nil && !errors.Is(outErr, os.ErrDeadlineExceeded) {
					relayErr = outErr
				}
			case <-time.After(bridgeNoHalfCloseDrainTimeout + 50*time.Millisecond):
				_ = conn.Close()
				outErr := <-outErrCh
				if outErr != nil && !errors.Is(outErr, os.ErrDeadlineExceeded) && !errors.Is(outErr, net.ErrClosed) {
					relayErr = outErr
				}
			case <-ctx.Done():
				_ = conn.SetDeadline(time.Now())
				_ = conn.Close()
				<-outErrCh
				relayErr = ctx.Err()
			}
		} else {
			relayErr = <-outErrCh
		}
	case <-ctx.Done():
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
		<-outErrCh
		relayErr = ctx.Err()
	}

	if relayErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(relayErr, net.ErrClosed) {
			return nil
		}
		writeBridgeDiag(stderr, fmt.Errorf("worker bridge: relay error: %w", relayErr))
		return relayErr
	}
	return nil
}

func writeBridgeDiag(stderr io.Writer, err error) {
	if stderr == nil || err == nil {
		return
	}
	_, _ = fmt.Fprintln(stderr, err.Error())
}
