package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	// MaxNATPolicyBytes is the maximum raw or serialized size of a NAT policy document.
	MaxNATPolicyBytes = 64 << 10
	// MaxNATPolicyRules is the maximum number of rules allowed per direction.
	MaxNATPolicyRules = 1024
	maxYAMLDepth      = 64
)

var (
	// ssrfAlwaysBlocked contains prefixes that are unconditionally blocked
	// regardless of allowPrivateIP.
	ssrfAlwaysBlocked = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network" / unspecified
		netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud IMDS
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking / synthetic VIP pool
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // IPv4 reserved / broadcast
		netip.MustParsePrefix("::/96"),           // ::/128, ::1/128, deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated SIIT
		netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
		netip.MustParsePrefix("100::/64"),        // IPv6 discard-only
		netip.MustParsePrefix("2001::/32"),       // Teredo
		netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4
		netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 IMDS
		netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
		netip.MustParsePrefix("fec0::/10"),       // Deprecated IPv6 site-local
		netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
	}

	// ssrfPrivateAllowed contains prefixes that are blocked by default and
	// permitted only when allowPrivateIP is true.
	ssrfPrivateAllowed = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
		netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
		netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
		netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / Tailnet
		netip.MustParsePrefix("fc00::/7"),       // RFC 4193 IPv6 ULA
	}
)

// IsSSRFBlocked reports whether addr must be blocked by the SSRF filter.
// Loopback, unspecified, IMDS/link-local, synthetic VIPs, NAT64, 6to4, Teredo,
// documentation/test ranges, multicast, broadcast, and invalid or zoned
// addresses are always blocked. When allowPrivateIP is true, only RFC 1918,
// fc00::/7, and 100.64.0.0/10 are additionally permitted alongside global
// unicast addresses.
func IsSSRFBlocked(addr netip.Addr, allowPrivateIP bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}

	addr = addr.Unmap()

	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}

	for _, p := range ssrfAlwaysBlocked {
		if p.Contains(addr) {
			return true
		}
	}

	for _, p := range ssrfPrivateAllowed {
		if p.Contains(addr) {
			return !allowPrivateIP
		}
	}

	return !addr.IsGlobalUnicast()
}

// NATPolicy mirrors the host-side NAT firewall policy consumed by rungvx.
type NATPolicy struct {
	Egress  NATChain `json:"egress" yaml:"egress"`
	Ingress NATChain `json:"ingress" yaml:"ingress"`
}

// NATChain configures first-match rules and the fallback default action.
type NATChain struct {
	Default string    `json:"default" yaml:"default"`
	Rules   []NATRule `json:"rules,omitempty" yaml:"rules,omitempty"`
}

// NATRule specifies one allow/deny rule in a NATChain.
type NATRule struct {
	Action    string `json:"action" yaml:"action"`
	CIDR      string `json:"cidr,omitempty" yaml:"cidr,omitempty"`
	Protocol  string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Ports     string `json:"ports,omitempty" yaml:"ports,omitempty"`
	GuestCIDR string `json:"guest_cidr,omitempty" yaml:"guest_cidr,omitempty"`
}

// DefaultNATPolicy returns the baseline NAT firewall policy used in self mode
// and none --allow-net mode (paired with isolate-lan).
func DefaultNATPolicy() NATPolicy {
	return NATPolicy{
		Egress: NATChain{
			Default: "allow",
			Rules: []NATRule{
				{Action: "deny", CIDR: "0.0.0.0/8"},
				{Action: "deny", CIDR: "127.0.0.0/8"},
				{Action: "deny", CIDR: "169.254.0.0/16"},
				{Action: "deny", CIDR: "::/128"},
				{Action: "deny", CIDR: "::1/128"},
				{Action: "deny", CIDR: "::/96"},
				{Action: "deny", CIDR: "::ffff:0:0:0/96"},
				{Action: "deny", CIDR: "fe80::/10"},
				{Action: "deny", CIDR: "fec0::/10"},
				{Action: "deny", CIDR: "fd00:ec2::254/128"},
				{Action: "deny", CIDR: "100.64.0.0/10"},
				{Action: "deny", CIDR: "64:ff9b::/96"},
				{Action: "deny", CIDR: "64:ff9b:1::/48"},
				{Action: "deny", CIDR: "2002::/16"},
				{Action: "deny", CIDR: "2001::/32"},
				{Action: "deny", CIDR: "198.18.0.0/15"},
				{Action: "deny", CIDR: "240.0.0.0/4"},
			},
		},
		Ingress: NATChain{
			Default: "deny",
			Rules: []NATRule{
				{Action: "allow", CIDR: "127.0.0.1/32"},
			},
		},
	}
}

// MergeNATPolicy parses a user-supplied JSON or YAML NAT policy (at most
// 64 KiB, rejecting YAML aliases, anchors, merge keys, duplicate keys, and
// unknown fields) and merges it with base such that base deny rules are always
// prepended ahead of any custom egress rules.
func MergeNATPolicy(base NATPolicy, customData []byte) (NATPolicy, error) {
	if len(customData) == 0 {
		return NATPolicy{}, errors.New("policy: custom NAT policy is empty")
	}
	if len(customData) > MaxNATPolicyBytes {
		return NATPolicy{}, fmt.Errorf("policy: custom NAT policy size %d exceeds maximum %d bytes", len(customData), MaxNATPolicyBytes)
	}
	if !utf8.Valid(customData) {
		return NATPolicy{}, errors.New("policy: custom NAT policy is not valid UTF-8")
	}

	if err := validateBaseNATPolicy(base); err != nil {
		return NATPolicy{}, err
	}

	// First pass: parse into yaml.Node to reject anchors, aliases, merge keys,
	// duplicate keys, excessive nesting, and trailing documents.
	var doc yaml.Node
	nodeDec := yaml.NewDecoder(bytes.NewReader(customData))
	if err := nodeDec.Decode(&doc); err != nil {
		return NATPolicy{}, fmt.Errorf("policy: parse custom NAT policy: %w", err)
	}
	if doc.Kind == 0 {
		return NATPolicy{}, errors.New("policy: custom NAT policy document is empty")
	}
	var extra yaml.Node
	if err := nodeDec.Decode(&extra); err != io.EOF {
		if err == nil {
			return NATPolicy{}, errors.New("policy: custom NAT policy must contain a single document")
		}
		return NATPolicy{}, fmt.Errorf("policy: unexpected trailing NAT policy data: %w", err)
	}
	if err := checkYAMLNodeSafe(&doc, 0); err != nil {
		return NATPolicy{}, err
	}

	// Second pass: decode with KnownFields(true) into NATPolicy.
	var custom NATPolicy
	strictDec := yaml.NewDecoder(bytes.NewReader(customData))
	strictDec.KnownFields(true)
	if err := strictDec.Decode(&custom); err != nil {
		return NATPolicy{}, fmt.Errorf("policy: decode custom NAT policy: %w", err)
	}

	if custom.Egress.Default != "" {
		if err := validateNATAction(custom.Egress.Default); err != nil {
			return NATPolicy{}, fmt.Errorf("policy: custom egress default: %w", err)
		}
	}
	if custom.Ingress.Default != "" {
		if err := validateNATAction(custom.Ingress.Default); err != nil {
			return NATPolicy{}, fmt.Errorf("policy: custom ingress default: %w", err)
		}
	}
	for i, r := range custom.Egress.Rules {
		if err := validateNATRule(r); err != nil {
			return NATPolicy{}, fmt.Errorf("policy: custom egress rule %d: %w", i+1, err)
		}
	}
	for i, r := range custom.Ingress.Rules {
		if err := validateNATRule(r); err != nil {
			return NATPolicy{}, fmt.Errorf("policy: custom ingress rule %d: %w", i+1, err)
		}
	}

	if base.Egress.Default == "deny" {
		if custom.Egress.Default == "allow" {
			return NATPolicy{}, errors.New("policy: custom egress default 'allow' cannot widen default-deny base policy")
		}
		for i, r := range custom.Egress.Rules {
			if r.Action == "allow" {
				return NATPolicy{}, fmt.Errorf("policy: custom egress rule %d cannot use action 'allow' on default-deny base chain", i+1)
			}
		}
	}
	if base.Ingress.Default == "deny" {
		if custom.Ingress.Default == "allow" {
			return NATPolicy{}, errors.New("policy: custom ingress default 'allow' cannot widen default-deny base policy")
		}
		for i, r := range custom.Ingress.Rules {
			if r.Action == "allow" {
				return NATPolicy{}, fmt.Errorf("policy: custom ingress rule %d cannot use action 'allow' on default-deny base chain", i+1)
			}
		}
	}

	merged := NATPolicy{
		Egress: NATChain{
			Default: base.Egress.Default,
		},
		Ingress: NATChain{
			Default: base.Ingress.Default,
		},
	}

	if custom.Egress.Default == "deny" {
		merged.Egress.Default = "deny"
	}
	if custom.Ingress.Default == "deny" {
		merged.Ingress.Default = "deny"
	}

	// Preserve base rules in their original order ahead of custom rules.
	merged.Egress.Rules = make([]NATRule, 0, len(base.Egress.Rules)+len(custom.Egress.Rules))
	merged.Egress.Rules = append(merged.Egress.Rules, base.Egress.Rules...)
	merged.Egress.Rules = append(merged.Egress.Rules, custom.Egress.Rules...)

	merged.Ingress.Rules = make([]NATRule, 0, len(base.Ingress.Rules)+len(custom.Ingress.Rules))
	merged.Ingress.Rules = append(merged.Ingress.Rules, base.Ingress.Rules...)
	merged.Ingress.Rules = append(merged.Ingress.Rules, custom.Ingress.Rules...)

	if len(merged.Egress.Rules) > MaxNATPolicyRules {
		return NATPolicy{}, fmt.Errorf("policy: merged egress rules (%d) exceed maximum %d", len(merged.Egress.Rules), MaxNATPolicyRules)
	}
	if len(merged.Ingress.Rules) > MaxNATPolicyRules {
		return NATPolicy{}, fmt.Errorf("policy: merged ingress rules (%d) exceed maximum %d", len(merged.Ingress.Rules), MaxNATPolicyRules)
	}

	encoded, err := json.Marshal(merged)
	if err != nil {
		return NATPolicy{}, fmt.Errorf("policy: serialize merged NAT policy: %w", err)
	}
	if len(encoded) > MaxNATPolicyBytes {
		return NATPolicy{}, fmt.Errorf("policy: merged NAT policy size %d exceeds maximum %d bytes", len(encoded), MaxNATPolicyBytes)
	}

	return merged, nil
}

func validateBaseNATPolicy(base NATPolicy) error {
	if err := validateNATAction(base.Egress.Default); err != nil {
		return fmt.Errorf("policy: base egress default: %w", err)
	}
	if err := validateNATAction(base.Ingress.Default); err != nil {
		return fmt.Errorf("policy: base ingress default: %w", err)
	}
	for i, r := range base.Egress.Rules {
		if err := validateNATRule(r); err != nil {
			return fmt.Errorf("policy: base egress rule %d: %w", i+1, err)
		}
	}
	for i, r := range base.Ingress.Rules {
		if err := validateNATRule(r); err != nil {
			return fmt.Errorf("policy: base ingress rule %d: %w", i+1, err)
		}
	}
	return nil
}

func checkYAMLNodeSafe(n *yaml.Node, depth int) error {
	if n == nil {
		return nil
	}
	if depth > maxYAMLDepth {
		return errors.New("policy: YAML nesting depth exceeds limit")
	}
	if n.Kind == yaml.AliasNode {
		return errors.New("policy: YAML aliases are not allowed in NAT policy")
	}
	if n.Anchor != "" {
		return errors.New("policy: YAML anchors are not allowed in NAT policy")
	}
	if n.Tag == "!!merge" {
		return errors.New("policy: YAML merge keys are not allowed in NAT policy")
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			if k.Kind == yaml.AliasNode || k.Anchor != "" {
				return errors.New("policy: YAML aliases and anchors are not allowed in NAT policy")
			}
			if k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<") {
				return errors.New("policy: YAML merge key '<<' is not allowed in NAT policy")
			}
			if k.Kind == yaml.ScalarNode {
				if _, dup := seen[k.Value]; dup {
					return fmt.Errorf("policy: duplicate key %q in NAT policy", k.Value)
				}
				seen[k.Value] = struct{}{}
			}
			if err := checkYAMLNodeSafe(k, depth+1); err != nil {
				return err
			}
			if err := checkYAMLNodeSafe(v, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := checkYAMLNodeSafe(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validateNATAction(action string) error {
	switch action {
	case "allow", "deny":
		return nil
	default:
		return fmt.Errorf("expected 'allow' or 'deny', got %q", action)
	}
}

func validateNATRule(r NATRule) error {
	if err := validateNATAction(r.Action); err != nil {
		return fmt.Errorf("action: %w", err)
	}
	if r.CIDR != "" {
		if err := validateNATPrefix(r.CIDR); err != nil {
			return fmt.Errorf("cidr: %w", err)
		}
	}
	if r.GuestCIDR != "" {
		if err := validateNATPrefix(r.GuestCIDR); err != nil {
			return fmt.Errorf("guest_cidr: %w", err)
		}
	}
	var protoNum uint8
	switch r.Protocol {
	case "":
	case "tcp":
		protoNum = 6
	case "udp":
		protoNum = 17
	case "icmp":
		protoNum = 1
	case "icmpv6":
		protoNum = 58
	default:
		n, err := strconv.ParseUint(r.Protocol, 10, 8)
		if err != nil || n == 0 {
			return fmt.Errorf("unsupported protocol %q", r.Protocol)
		}
		protoNum = uint8(n)
	}
	if r.Ports != "" {
		if protoNum != 0 && protoNum != 6 && protoNum != 17 {
			return fmt.Errorf("protocol %q does not support service ports", r.Protocol)
		}
		if err := validateNATPorts(r.Ports); err != nil {
			return err
		}
	}
	return nil
}

func validateNATPrefix(text string) error {
	if !strings.Contains(text, "/") {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			return err
		}
		if addr.Zone() != "" {
			return fmt.Errorf("address %q must not contain a zone", text)
		}
		return nil
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return err
	}
	if addr := prefix.Addr(); addr.Is4In6() && prefix.Bits() < 96 {
		return fmt.Errorf("IPv4-mapped prefix %q is shorter than /96", text)
	}
	return nil
}

func validateNATPorts(text string) error {
	first, last, ranged := strings.Cut(text, "-")
	lo, loErr := strconv.ParseUint(first, 10, 16)
	hi, hiErr := lo, loErr
	if ranged {
		hi, hiErr = strconv.ParseUint(last, 10, 16)
	}
	if loErr != nil || hiErr != nil || lo == 0 || lo > hi {
		return fmt.Errorf("invalid ports %q: expected port or ascending range in 1..65535", text)
	}
	return nil
}
