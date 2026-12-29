//go:build windows

package broker

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"

	"github.com/Microsoft/go-winio"
)

const defaultWindowsSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

func dialSSHAgent(ctx context.Context, overrideSock string) (net.Conn, error) {
	sockPath := strings.TrimSpace(overrideSock)
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	}
	if sockPath == "" {
		sockPath = defaultWindowsSSHAgentPipe
	}

	if strings.HasPrefix(strings.ToLower(sockPath), `\\.\pipe\`) {
		conn, err := winio.DialPipeContext(ctx, sockPath)
		if err != nil {
			return nil, errors.New("broker: failed to connect to windows ssh-agent named pipe")
		}
		return conn, nil
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, errors.New("broker: failed to connect to ssh-agent")
	}
	return conn, nil
}
