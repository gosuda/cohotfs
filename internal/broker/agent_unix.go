//go:build unix

package broker

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
)

func dialSSHAgent(ctx context.Context, overrideSock string) (net.Conn, error) {
	sockPath := strings.TrimSpace(overrideSock)
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	}
	if sockPath == "" {
		return nil, errors.New("broker: SSH_AUTH_SOCK is not set")
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, errors.New("broker: failed to connect to ssh-agent")
	}
	return conn, nil
}
