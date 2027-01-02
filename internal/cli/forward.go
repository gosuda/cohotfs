package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

type boundForward struct {
	Listen    netip.AddrPort `json:"listen"`
	GuestPort int            `json:"guest_port"`
}

type forwardEndpoint struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	GuestPort int    `json:"guest_port"`
}

// rungvx prints a single array only after every bind succeeds. Keep its
// process (or the SSH worker's stdin) alive for the lifetime of the forwards.
func (a *appContext) forwardBindings(ctx context.Context, specs []PortForwardSpec, asJSON bool, remote *policy.TargetConfig, command func(context.Context) *exec.Cmd) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	proc := command(ctx)
	proc.Stderr = a.stderr
	if remote != nil {
		stdin, err := proc.StdinPipe()
		if err != nil {
			return err
		}
		defer stdin.Close()
	}
	out, err := proc.StdoutPipe()
	if err != nil {
		return err
	}
	if err := proc.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	var bound []boundForward
	timer := time.AfterFunc(remotePFReadyTimeout, cancel)
	err = json.NewDecoder(io.LimitReader(out, int64(len(specs))*512)).Decode(&bound)
	timer.Stop()
	if err != nil || len(bound) != len(specs) {
		cancel()
		_ = proc.Wait()
		if err != nil {
			return fmt.Errorf("read port-forward bindings: %w", err)
		}
		return fmt.Errorf("expected %d port-forward bindings, got %d", len(specs), len(bound))
	}
	defer func() {
		if proc.ProcessState == nil {
			cancel()
			_ = proc.Wait()
		}
	}()
	endpoints := make([]forwardEndpoint, len(specs))
	for i, sp := range specs {
		addr := bound[i].Listen
		if !addr.IsValid() || addr.Port() == 0 || bound[i].GuestPort != sp.GuestPort {
			return fmt.Errorf("invalid port-forward binding for guest port %d", sp.GuestPort)
		}
		if remote != nil {
			if addr.Addr().String() != "127.0.0.1" {
				return fmt.Errorf("unexpected remote listener %s", addr)
			}
			ln, err := net.Listen("tcp", net.JoinHostPort(sp.BindAddr, strconv.Itoa(sp.LocalPort)))
			if err != nil {
				return err
			}
			defer ln.Close()
			wg.Go(func() { a.serveSSHForward(ctx, &wg, ln, remote.SSHHost, bound[i].Listen.String()) })
			addr = ln.Addr().(*net.TCPAddr).AddrPort()
		}
		endpoints[i] = forwardEndpoint{addr.Addr().String(), int(addr.Port()), sp.GuestPort}
	}
	enc := json.NewEncoder(a.stdout)
	for _, endpoint := range endpoints {
		if asJSON {
			err = enc.Encode(endpoint)
		} else {
			_, err = fmt.Fprintf(a.stdout, "Forwarding %s -> guest :%d\n", net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port)), endpoint.GuestPort)
		}
		if err != nil {
			return err
		}
	}
	_, err = io.Copy(io.Discard, out)
	if err != nil {
		return err
	}
	return proc.Wait()
}

func (a *appContext) serveSSHForward(ctx context.Context, wg *sync.WaitGroup, ln net.Listener, host, target string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Go(func() {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			cmd := a.ssh.command(child, []string{"-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-W", target, "--", host})
			cmd.Stdin, cmd.Stderr = conn, a.stderr
			out, err := cmd.StdoutPipe()
			if err != nil || cmd.Start() != nil {
				return
			}
			_, _ = io.Copy(conn, out)
			cancel()
			_ = conn.Close()
			_ = cmd.Wait()
		})
	}
}
