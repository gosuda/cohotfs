package runtime

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/gosuda/cohotfs/internal/policy"
)

// DefaultPublicDNS holds the public fallback DNS resolvers used when host
// resolvers are absent or fall inside blocked private/CGNAT/loopback ranges.
var DefaultPublicDNS = []string{"1.1.1.1", "8.8.8.8"}

// ParseResolvConf extracts unique nameserver IP addresses from a resolv.conf
// reader, ignoring blank lines and '#' or ';' comments.
func ParseResolvConf(r io.Reader) []netip.Addr {
	if r == nil {
		return nil
	}
	scanner := bufio.NewScanner(r)
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

// SelectHostDNSForNAT determines what --host-dns values (if any) must be passed
// to rungvx in NAT mode when nat-policy.json blocks private/CGNAT/loopback IPs.
//
// If hostResolvers is empty or all host resolvers are SSRF-blocked (for example
// Tailscale MagicDNS 100.100.100.100 or systemd-resolved stub 127.0.0.53), it
// returns safe entries from fallback (or DefaultPublicDNS). If some host
// resolvers are blocked and some are safe, it returns only the safe host
// resolvers. If all host resolvers are safe, it returns nil so rungvx can use
// host DNS discovery directly.
func SelectHostDNSForNAT(hostResolvers []netip.Addr, fallback []string) []string {
	if len(hostResolvers) == 0 {
		return safeFallbackDNS(fallback)
	}

	var safe []string
	seen := make(map[string]struct{}, len(hostResolvers))
	anyBlocked := false
	for _, raw := range hostResolvers {
		if !raw.IsValid() {
			anyBlocked = true
			continue
		}
		ip := raw.Unmap()
		if policy.IsSSRFBlocked(ip, false) {
			anyBlocked = true
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		safe = append(safe, s)
	}

	if len(safe) == 0 {
		return safeFallbackDNS(fallback)
	}
	if !anyBlocked {
		return nil
	}
	return safe
}

// ResolveWorkerUpstreamDNS selects safe upstream DNS servers for the worker L3
// DNS resolver: valid non-SSRF-blocked entries from configured first, then
// non-SSRF-blocked entries from hostResolvers, and finally DefaultPublicDNS.
func ResolveWorkerUpstreamDNS(configured []string, hostResolvers []netip.Addr) []string {
	if safe := filterSafeDNSList(configured); len(safe) > 0 {
		return safe
	}
	var fromHost []string
	seen := make(map[string]struct{}, len(hostResolvers))
	for _, raw := range hostResolvers {
		if !raw.IsValid() {
			continue
		}
		ip := raw.Unmap()
		if policy.IsSSRFBlocked(ip, false) {
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		fromHost = append(fromHost, s)
	}
	if len(fromHost) > 0 {
		return fromHost
	}
	return slices.Clone(DefaultPublicDNS)
}

// readHostResolversFrom reads primary resolv.conf first. When primary is absent
// or contains only loopback stub resolvers (such as systemd-resolved 127.0.0.53),
// it appends deduplicated resolvers from fallbacks while preserving the primary
// stub entries so SelectHostDNSForNAT detects the blocked stub and explicitly
// passes safe upstream resolvers via --host-dns.
func readHostResolversFrom(primary string, fallbacks ...string) []netip.Addr {
	primaryAddrs := readResolvConfFile(primary)
	if len(primaryAddrs) > 0 && hasNonLoopbackAddr(primaryAddrs) {
		return primaryAddrs
	}
	combined := make([]netip.Addr, 0, len(primaryAddrs))
	seen := make(map[netip.Addr]struct{}, len(primaryAddrs))
	for _, a := range primaryAddrs {
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		combined = append(combined, a)
	}
	for _, fb := range fallbacks {
		for _, a := range readResolvConfFile(fb) {
			if _, dup := seen[a]; dup {
				continue
			}
			seen[a] = struct{}{}
			combined = append(combined, a)
		}
	}
	return combined
}

func readResolvConfFile(path string) []netip.Addr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return ParseResolvConf(f)
}

func hasNonLoopbackAddr(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if a.IsValid() && !a.Unmap().IsLoopback() {
			return true
		}
	}
	return false
}

func safeFallbackDNS(fallback []string) []string {
	if safe := filterSafeDNSList(fallback); len(safe) > 0 {
		return safe
	}
	return slices.Clone(DefaultPublicDNS)
}

func filterSafeDNSList(entries []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		ip, normalized, ok := parseDNSServerEntry(raw)
		if !ok {
			continue
		}
		if policy.IsSSRFBlocked(ip, false) {
			continue
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

func parseDNSServerEntry(raw string) (netip.Addr, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		u := addr.Unmap()
		return u, u.String(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		u := ap.Addr().Unmap()
		if ap.Port() == 0 {
			return netip.Addr{}, "", false
		}
		return u, netip.AddrPortFrom(u, ap.Port()).String(), true
	}
	return netip.Addr{}, "", false
}
