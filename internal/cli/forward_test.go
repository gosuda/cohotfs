//go:build !windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

func TestRemoteForwardBindings(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	worker := func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", `echo '[{"listen":"127.0.0.1:43001","guest_port":80},{"listen":"127.0.0.1:43002","guest_port":81}]'; exec cat`)
	}
	remote := &policy.TargetConfig{SSHHost: "buildbox"}
	specs := []PortForwardSpec{{"127.0.0.1", 0, 80}, {"127.0.0.1", 0, 81}}
	r, w := io.Pipe()
	defer r.Close()
	a := appContext{stdout: w, stderr: io.Discard, ssh: &SSHTransport{ExecCommand: func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "cat")
	}}}
	done := make(chan error, 1)
	go func() {
		err := a.forwardBindings(ctx, specs, true, remote, worker)
		_ = w.CloseWithError(err)
		done <- err
	}()
	dec := json.NewDecoder(r)
	var addresses []string
	for _, sp := range specs {
		var ep forwardEndpoint
		if err := dec.Decode(&ep); err != nil {
			t.Fatal(err)
		}
		if ep.Host != sp.BindAddr || ep.GuestPort != sp.GuestPort || ep.Port == 0 {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
		addr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
		addresses = append(addresses, addr)
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, "hello"); err != nil {
			t.Fatal(err)
		}
		var buf [5]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "hello" {
			t.Fatalf("echo: %q, %v", buf, err)
		}
	}
	if addresses[0] == addresses[1] {
		t.Fatal("duplicate ephemeral binding")
	}
	var output bytes.Buffer
	conflict := appContext{stdout: &output, stderr: io.Discard}
	busy, err := ParsePortForwardSpec(addresses[1] + ":81")
	if err != nil {
		t.Fatal(err)
	}
	if err := conflict.forwardBindings(ctx, []PortForwardSpec{specs[0], busy}, true, remote, worker); err == nil || output.Len() != 0 {
		t.Fatalf("partial setup: err=%v stdout=%q", err, output.String())
	}
	cancel()
	<-done
	for _, addr := range addresses {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			t.Fatalf("listener remained open: %s", addr)
		}
	}
}
