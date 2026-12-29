//go:build !windows

package runtime

import (
	"net/netip"
	"runtime"
)

// ReadHostResolvers reads the host's configured DNS nameservers from
// /etc/resolv.conf. On Linux, when /etc/resolv.conf is absent or lists only
// loopback stub resolvers (such as systemd-resolved 127.0.0.53), upstream
// resolvers from /run/systemd/resolve/resolv.conf are appended while preserving
// the primary entries.
func ReadHostResolvers() []netip.Addr {
	if runtime.GOOS == "linux" {
		return readHostResolversFrom("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")
	}
	return readHostResolversFrom("/etc/resolv.conf")
}
