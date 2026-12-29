//go:build windows

package runtime

import (
	"errors"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ReadHostResolvers reads configured IPv4 and IPv6 DNS server addresses from
// active Windows network adapters via GetAdaptersAddresses.
func ReadHostResolvers() []netip.Addr {
	const flags = windows.GAA_FLAG_SKIP_UNICAST |
		windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_FRIENDLY_NAME

	const wordSize = unsafe.Sizeof(uintptr(0))
	size := uint32(15 * 1024)
	var words []uintptr
	var first *windows.IpAdapterAddresses
	for attempt := 0; attempt < 4; attempt++ {
		wordCount := (uintptr(size) + wordSize - 1) / wordSize
		if wordCount == 0 {
			wordCount = 1
		}
		words = make([]uintptr, wordCount)
		bufBytes := uint32(wordCount * wordSize)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&words[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, aa, &bufBytes)
		if err == nil {
			if bufBytes > 0 {
				first = aa
			}
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || bufBytes == 0 || bufBytes > 16<<20 {
			return nil
		}
		size = bufBytes
	}
	if first == nil {
		return nil
	}

	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for aa := first; aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if dns.Address.Sockaddr == nil || dns.Address.SockaddrLength <= 0 {
				continue
			}
			ip := dns.Address.IP()
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	runtime.KeepAlive(words)
	return out
}
