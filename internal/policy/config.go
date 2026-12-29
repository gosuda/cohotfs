package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultCacheTTL is the default credential cache duration per host.
	DefaultCacheTTL = 60 * time.Second
	// DefaultSignRPM is the default commit-signing rate limit per minute.
	DefaultSignRPM = 20
	// DefaultGitReceiveMaxBytes is the default uncompressed git-receive-pack cap (256 MiB).
	DefaultGitReceiveMaxBytes int64 = 256 << 20
	// DefaultGraphQLMode is the default GraphQL policy mode.
	DefaultGraphQLMode = "deny"

	maxConfigFileBytes = 2 << 20
	maxSubsetStates    = 100000
)

// ProfilesConfig is the root schema of ~/.config/cohotfs/profiles.yaml.
type ProfilesConfig struct {
	DefaultProfile string             `yaml:"default_profile" json:"default_profile,omitempty"`
	Profiles       map[string]Profile `yaml:"profiles" json:"profiles"`
}

// Profile isolates Git author identity, repository/ref policy, and MITM hosts.
type Profile struct {
	Git    GitConfig             `yaml:"git" json:"git"`
	Policy RepoPolicy            `yaml:"policy" json:"policy"`
	Hosts  map[string]HostConfig `yaml:"hosts" json:"hosts"`
}

// GitConfig defines Git author metadata and optional commit-signing settings.
type GitConfig struct {
	Name           string   `yaml:"name" json:"name"`
	Email          string   `yaml:"email" json:"email"`
	SignCommits    bool     `yaml:"sign_commits" json:"sign_commits"`
	SSHAgentPubKey string   `yaml:"ssh_agent_pubkey" json:"ssh_agent_pubkey,omitempty"`
	SigningKeyCmd  []string `yaml:"signing_key_cmd" json:"signing_key_cmd,omitempty"`
	SignRPM        int      `yaml:"sign_rpm" json:"sign_rpm"`
}

// RepoPolicy defines profile-level repository and Git push-ref boundaries.
type RepoPolicy struct {
	AllowedRepos    []string `yaml:"allowed_repos" json:"allowed_repos"`
	AllowPushRefs   []string `yaml:"allow_push_refs" json:"allow_push_refs"`
	DenyPushRefs    []string `yaml:"deny_push_refs" json:"deny_push_refs"`
	DenyDeleteRefs  bool     `yaml:"deny_delete_refs" json:"deny_delete_refs"`
	AllowBroadOAuth bool     `yaml:"allow_broad_oauth" json:"allow_broad_oauth"`
}

// EffectivePolicy is the narrowed per-workspace policy persisted in sessions.json.
type EffectivePolicy struct {
	AllowedRepos   []string `json:"allowed_repos"`
	AllowPushRefs  []string `json:"allow_push_refs"`
	DenyPushRefs   []string `json:"deny_push_refs"`
	DenyDeleteRefs bool     `json:"deny_delete_refs"`
}

// HostConfig defines credential retrieval, MITM injection, and API policy for one host.
type HostConfig struct {
	Slot                  string        `yaml:"slot" json:"slot"`
	AuthType              string        `yaml:"auth_type" json:"auth_type"`
	BasicUsername         string        `yaml:"basic_username" json:"basic_username,omitempty"`
	HeaderName            string        `yaml:"header_name" json:"header_name,omitempty"`
	AcceptSchemes         []string      `yaml:"accept_schemes" json:"accept_schemes,omitempty"`
	CredentialCmd         []string      `yaml:"credential_cmd" json:"credential_cmd"`
	CacheTTL              time.Duration `yaml:"cache_ttl" json:"cache_ttl"`
	AllowLFS              bool          `yaml:"allow_lfs" json:"allow_lfs"`
	AllowPrivateIP        bool          `yaml:"allow_private_ip" json:"allow_private_ip"`
	AllowEncodedScopedPkg bool          `yaml:"allow_encoded_scoped_pkg" json:"allow_encoded_scoped_pkg"`
	GitReceiveMaxBytes    int64         `yaml:"git_receive_max_bytes" json:"git_receive_max_bytes"`
	Inject                InjectConfig  `yaml:"inject" json:"inject"`
	APIPolicy             *APIPolicy    `yaml:"api_policy" json:"api_policy,omitempty"`
	Limits                LimitsConfig  `yaml:"limits" json:"limits"`
}

// InjectConfig describes how a host placeholder is surfaced inside the container.
type InjectConfig struct {
	GitCredential bool   `yaml:"git_credential" json:"git_credential"`
	Env           string `yaml:"env" json:"env,omitempty"`
	GHHost        string `yaml:"gh_host" json:"gh_host,omitempty"`
	GHUser        string `yaml:"gh_user" json:"gh_user,omitempty"`
	NPMRCRegistry string `yaml:"npmrc_registry" json:"npmrc_registry,omitempty"`
}

// APIPolicy enforces a default-deny HTTP API allowlist and GraphQL policy.
type APIPolicy struct {
	Mode    string   `yaml:"mode" json:"mode"`
	Allow   []string `yaml:"allow" json:"allow"`
	GraphQL string   `yaml:"graphql" json:"graphql"`
}

// LimitsConfig bounds request rate and daily volume for a host.
type LimitsConfig struct {
	RPM           int `yaml:"rpm" json:"rpm"`
	DailyRequests int `yaml:"daily_requests" json:"daily_requests"`
}

// TargetsConfig is the root schema of ~/.config/cohotfs/targets.yaml.
type TargetsConfig struct {
	DefaultTarget string                  `yaml:"default_target" json:"default_target,omitempty"`
	Targets       map[string]TargetConfig `yaml:"targets" json:"targets"`
}

// TargetConfig describes a remote SSH execution node.
type TargetConfig struct {
	SSHHost    string         `yaml:"ssh_host" json:"ssh_host"`
	CohotfsBin string         `yaml:"cohotfs_bin" json:"cohotfs_bin,omitempty"`
	RungvxBin  string         `yaml:"rungvx_bin" json:"rungvx_bin,omitempty"`
	DNSServers []string       `yaml:"dns_servers" json:"dns_servers,omitempty"`
	Defaults   TargetDefaults `yaml:"defaults" json:"defaults"`
}

// TargetDefaults defines default CPU, memory, PID, and volume sizes for a target.
type TargetDefaults struct {
	CPUs          int    `yaml:"cpus" json:"cpus,omitempty"`
	Memory        string `yaml:"memory" json:"memory,omitempty"`
	PidsLimit     int    `yaml:"pids_limit" json:"pids_limit,omitempty"`
	HomeSize      string `yaml:"home_size" json:"home_size,omitempty"`
	WorkSize      string `yaml:"work_size" json:"work_size,omitempty"`
	RootMaxBlocks string `yaml:"root_max_blocks" json:"root_max_blocks,omitempty"`
	TmpSize       string `yaml:"tmp_size" json:"tmp_size,omitempty"`
}

// NormalizeHostKey strictly validates a profiles.yaml hosts map key and returns
// the canonical lowercase DNS hostname. It rejects empty strings, ports (':'),
// wildcards ('*'), IP literals, trailing or leading dots, consecutive dots,
// uppercase characters, whitespace, control characters, and invalid DNS labels.
func NormalizeHostKey(host string) (string, error) {
	if host == "" {
		return "", errors.New("policy: host key is empty")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("policy: host key %q exceeds 253 bytes", host)
	}
	for i := 0; i < len(host); i++ {
		b := host[i]
		if b <= 0x20 || b >= 0x7f {
			return "", fmt.Errorf("policy: host key %q contains whitespace or invalid byte 0x%02x", host, b)
		}
		if b >= 'A' && b <= 'Z' {
			return "", fmt.Errorf("policy: host key %q must be lowercase", host)
		}
		if b == ':' {
			return "", fmt.Errorf("policy: host key %q must not contain ':'", host)
		}
		if b == '*' {
			return "", fmt.Errorf("policy: host key %q must not contain wildcard '*'", host)
		}
	}
	if host[0] == '.' || host[len(host)-1] == '.' {
		return "", fmt.Errorf("policy: host key %q must not begin or end with '.'", host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", fmt.Errorf("policy: host key %q must not be an IP literal", host)
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("policy: host key %q contains invalid DNS label %q", host, label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("policy: host key %q has label %q starting or ending with '-'", host, label)
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return "", fmt.Errorf("policy: host key %q contains invalid character %q", host, b)
			}
		}
	}

	// Reject numeric IPv4 notations including decimal, octal, and hexadecimal
	// forms (e.g., 0177.0.0.1, 127.1, 2130706433, 0x7f000001, 127.0.0.0x1),
	// as well as all-numeric final TLD labels.
	allNumeric := true
	for _, label := range labels {
		if !isNumericIPv4Label(label) {
			allNumeric = false
			break
		}
	}
	if allNumeric || isAllDigits(labels[len(labels)-1]) {
		return "", fmt.Errorf("policy: host key %q must not be a numeric IP literal", host)
	}

	return host, nil
}

func isNumericIPv4Label(s string) bool {
	if s == "" {
		return false
	}
	if isAllDigits(s) {
		return true
	}
	if hexPart, ok := strings.CutPrefix(s, "0x"); ok && len(hexPart) > 0 {
		for i := 0; i < len(hexPart); i++ {
			b := hexPart[i]
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// LoadProfiles verifies file/directory security and reads profiles.yaml from
// the exact verified file descriptor/handle via ReadSecureFile.
func LoadProfiles(path string) (*ProfilesConfig, error) {
	data, err := ReadSecureFile(path, maxConfigFileBytes)
	if err != nil {
		return nil, fmt.Errorf("policy: load profiles %q: %w", path, err)
	}
	return ParseProfiles(data)
}

// ParseProfiles strictly decodes and validates profiles.yaml bytes, applying
// all schema defaults.
func ParseProfiles(data []byte) (*ProfilesConfig, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: profiles config is empty")
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("policy: profiles config size %d exceeds maximum %d bytes", len(data), maxConfigFileBytes)
	}

	var cfg ProfilesConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode profiles config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: profiles config must contain a single YAML document")
		}
		return nil, fmt.Errorf("policy: unexpected trailing YAML in profiles config: %w", err)
	}

	if cfg.Profiles == nil {
		cfg.Profiles = make(map[string]Profile)
	}

	if cfg.DefaultProfile != "" {
		if _, ok := cfg.Profiles[cfg.DefaultProfile]; !ok {
			return nil, fmt.Errorf("policy: default_profile %q not found in profiles", cfg.DefaultProfile)
		}
	}

	profNames := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		profNames = append(profNames, name)
	}
	slices.Sort(profNames)

	for _, profName := range profNames {
		if err := ValidateSafeName(profName); err != nil {
			return nil, fmt.Errorf("policy: invalid profile name %q: %w", profName, err)
		}
		prof := cfg.Profiles[profName]

		if err := validateAndDefaultGit(&prof.Git); err != nil {
			return nil, fmt.Errorf("policy: profile %q git: %w", profName, err)
		}
		if err := validateRepoPolicy(prof.Policy); err != nil {
			return nil, fmt.Errorf("policy: profile %q policy: %w", profName, err)
		}

		if prof.Hosts == nil {
			prof.Hosts = make(map[string]HostConfig)
		}
		hostKeys := make([]string, 0, len(prof.Hosts))
		for k := range prof.Hosts {
			hostKeys = append(hostKeys, k)
		}
		slices.Sort(hostKeys)

		seenSlots := make(map[string]string, len(hostKeys))
		normHosts := make(map[string]HostConfig, len(hostKeys))
		for _, rawHost := range hostKeys {
			normHost, err := NormalizeHostKey(rawHost)
			if err != nil {
				return nil, fmt.Errorf("policy: profile %q host %q: %w", profName, rawHost, err)
			}
			hc := prof.Hosts[rawHost]
			if err := validateAndDefaultHost(&hc); err != nil {
				return nil, fmt.Errorf("policy: profile %q host %q: %w", profName, normHost, err)
			}
			if prevHost, dup := seenSlots[hc.Slot]; dup {
				return nil, fmt.Errorf("policy: profile %q duplicate slot %q on hosts %q and %q", profName, hc.Slot, prevHost, normHost)
			}
			seenSlots[hc.Slot] = normHost
			normHosts[normHost] = hc
		}
		prof.Hosts = normHosts
		cfg.Profiles[profName] = prof
	}

	return &cfg, nil
}

func validateAndDefaultGit(g *GitConfig) error {
	if g.SignRPM < 0 {
		return fmt.Errorf("sign_rpm must be >= 0, got %d", g.SignRPM)
	}
	if g.SignRPM == 0 {
		g.SignRPM = DefaultSignRPM
	}
	if hasControlOrNewline(g.Name) || strings.ContainsAny(g.Name, "<>") {
		return errors.New("git.name contains invalid characters")
	}
	if hasControlOrNewline(g.Email) || strings.ContainsAny(g.Email, "<> \t") {
		return errors.New("git.email contains invalid characters")
	}
	if hasControlOrNewline(g.SSHAgentPubKey) {
		return errors.New("git.ssh_agent_pubkey contains control characters")
	}
	if len(g.SigningKeyCmd) > 0 {
		if strings.TrimSpace(g.SigningKeyCmd[0]) == "" {
			return errors.New("git.signing_key_cmd[0] must be non-empty")
		}
		for _, arg := range g.SigningKeyCmd {
			if strings.IndexByte(arg, 0x00) >= 0 {
				return errors.New("git.signing_key_cmd contains NUL byte")
			}
		}
	}
	if g.SignCommits {
		if strings.TrimSpace(g.Name) == "" {
			return errors.New("git.sign_commits requires non-empty git.name")
		}
		if strings.TrimSpace(g.Email) == "" {
			return errors.New("git.sign_commits requires non-empty git.email")
		}
		if strings.TrimSpace(g.SSHAgentPubKey) == "" && len(g.SigningKeyCmd) == 0 {
			return errors.New("git.sign_commits requires ssh_agent_pubkey or signing_key_cmd")
		}
	}
	return nil
}

func validateRepoPolicy(pol RepoPolicy) error {
	for _, pat := range pol.AllowedRepos {
		if err := validateRepoPattern(pat); err != nil {
			return fmt.Errorf("allowed_repos %q: %w", pat, err)
		}
	}
	for _, pat := range pol.AllowPushRefs {
		if err := validateRefPattern(pat); err != nil {
			return fmt.Errorf("allow_push_refs %q: %w", pat, err)
		}
	}
	for _, pat := range pol.DenyPushRefs {
		if err := validateRefPattern(pat); err != nil {
			return fmt.Errorf("deny_push_refs %q: %w", pat, err)
		}
	}
	return nil
}

func validateAndDefaultHost(hc *HostConfig) error {
	if err := validateSlotName(hc.Slot); err != nil {
		return fmt.Errorf("slot: %w", err)
	}

	switch hc.AuthType {
	case "basic":
		if hc.BasicUsername == "" {
			return errors.New("auth_type 'basic' requires non-empty basic_username")
		}
		if hasControlOrNewline(hc.BasicUsername) || strings.ContainsAny(hc.BasicUsername, ": \t") {
			return errors.New("basic_username contains invalid characters")
		}
	case "bearer":
		if len(hc.AcceptSchemes) == 0 {
			hc.AcceptSchemes = []string{"Bearer"}
		}
		for _, scheme := range hc.AcceptSchemes {
			if !isHTTPToken(scheme) {
				return fmt.Errorf("invalid accept_schemes entry %q", scheme)
			}
		}
	case "header":
		if !isHTTPToken(hc.HeaderName) {
			return fmt.Errorf("auth_type 'header' requires valid header_name, got %q", hc.HeaderName)
		}
		if isForbiddenAuthHeader(hc.HeaderName) {
			return fmt.Errorf("header_name %q is a forbidden framing or hop-by-hop header", hc.HeaderName)
		}
	default:
		return fmt.Errorf("unsupported auth_type %q (expected 'basic', 'bearer', or 'header')", hc.AuthType)
	}

	if len(hc.CredentialCmd) == 0 || strings.TrimSpace(hc.CredentialCmd[0]) == "" {
		return errors.New("credential_cmd must be non-empty")
	}
	for _, arg := range hc.CredentialCmd {
		if strings.IndexByte(arg, 0x00) >= 0 {
			return errors.New("credential_cmd contains NUL byte")
		}
	}

	if hc.CacheTTL < 0 {
		return fmt.Errorf("cache_ttl must be >= 0, got %s", hc.CacheTTL)
	}
	if hc.CacheTTL == 0 {
		hc.CacheTTL = DefaultCacheTTL
	}

	if hc.GitReceiveMaxBytes < 0 {
		return fmt.Errorf("git_receive_max_bytes must be >= 0, got %d", hc.GitReceiveMaxBytes)
	}
	if hc.GitReceiveMaxBytes == 0 {
		hc.GitReceiveMaxBytes = DefaultGitReceiveMaxBytes
	}

	if hc.Limits.RPM < 0 {
		return fmt.Errorf("limits.rpm must be >= 0, got %d", hc.Limits.RPM)
	}
	if hc.Limits.DailyRequests < 0 {
		return fmt.Errorf("limits.daily_requests must be >= 0, got %d", hc.Limits.DailyRequests)
	}

	if hc.Inject.Env != "" && !isValidEnvName(hc.Inject.Env) {
		return fmt.Errorf("inject.env %q is not a valid environment variable name", hc.Inject.Env)
	}
	if hc.Inject.GHHost != "" {
		if _, err := NormalizeHostKey(hc.Inject.GHHost); err != nil {
			return fmt.Errorf("inject.gh_host: %w", err)
		}
	}
	if hasControlOrNewline(hc.Inject.GHUser) {
		return errors.New("inject.gh_user contains control characters")
	}
	if hc.Inject.NPMRCRegistry != "" {
		if err := validateNPMRCRegistryURL(hc.Inject.NPMRCRegistry); err != nil {
			return fmt.Errorf("inject.npmrc_registry: %w", err)
		}
	}

	if !hc.Inject.GitCredential && hc.APIPolicy == nil {
		return errors.New("non-Git hosts must define api_policy")
	}
	if hc.APIPolicy != nil {
		if hc.APIPolicy.Mode != "allowlist" {
			return fmt.Errorf("api_policy.mode must be 'allowlist', got %q", hc.APIPolicy.Mode)
		}
		switch hc.APIPolicy.GraphQL {
		case "":
			hc.APIPolicy.GraphQL = DefaultGraphQLMode
		case "deny", "readonly":
		default:
			return fmt.Errorf("api_policy.graphql must be '', 'deny', or 'readonly', got %q", hc.APIPolicy.GraphQL)
		}
		for _, rule := range hc.APIPolicy.Allow {
			if err := validateAPIAllowRule(rule); err != nil {
				return fmt.Errorf("api_policy.allow %q: %w", rule, err)
			}
			if hc.APIPolicy.GraphQL == "deny" {
				_, pathPat, _ := strings.Cut(rule, " ")
				if isGraphQLPath(pathPat) {
					return fmt.Errorf("api_policy.allow %q cannot permit GraphQL endpoint while graphql is 'deny'", rule)
				}
			}
		}
	}

	return nil
}

func isForbiddenAuthHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection",
		"upgrade", "te", "proxy-connection", "keep-alive":
		return true
	default:
		return false
	}
}

func validateNPMRCRegistryURL(raw string) error {
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return errors.New("must not contain whitespace or control/non-ASCII bytes")
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("must not contain query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("scheme must be 'https', got %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("URL must include a non-empty host")
	}
	if u.User != nil {
		return errors.New("URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("URL must not contain query or fragment")
	}
	return nil
}

// ValidateSSHHost strictly validates an SSH host or alias (ssh_host), rejecting
// empty strings, leading '-', whitespace, control/non-ASCII bytes, and shell
// metacharacters (defense-in-depth for ~/.ssh/config ProxyCommand %h), while
// allowing valid SSH aliases, hostnames, user@host, IPv4, and IPv6 ([...] or raw).
func ValidateSSHHost(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("policy: ssh_host must be non-empty and at most 253 bytes")
	}
	if host[0] == '-' {
		return fmt.Errorf("policy: ssh_host %q must not start with '-'", host)
	}
	for i := 0; i < len(host); i++ {
		b := host[i]
		if b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("policy: ssh_host %q contains whitespace or invalid byte 0x%02x", host, b)
		}
		switch b {
		case ';', '|', '&', '$', '`', '(', ')', '<', '>', '\\', '\'', '"', '{', '}', '*', '?', '!', '~', '#':
			return fmt.Errorf("policy: ssh_host %q contains disallowed character %q", host, b)
		}
	}

	hostPart := host
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		userPart := host[:at]
		hostPart = host[at+1:]
		if userPart == "" || hostPart == "" {
			return fmt.Errorf("policy: ssh_host %q has empty user or host component", host)
		}
		if hostPart[0] == '-' {
			return fmt.Errorf("policy: ssh_host %q host component must not start with '-'", host)
		}
		if strings.ContainsAny(userPart, "[]") {
			return fmt.Errorf("policy: ssh_host %q user component contains disallowed bracket", host)
		}
	}

	if strings.ContainsAny(hostPart, "[]") {
		if !strings.HasPrefix(hostPart, "[") || !strings.HasSuffix(hostPart, "]") {
			return fmt.Errorf("policy: ssh_host %q contains invalid bracketed IPv6 syntax", host)
		}
		inner := hostPart[1 : len(hostPart)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("policy: ssh_host %q is not a valid bracketed IPv6 literal", host)
		}
	}

	return nil
}

// ValidateRemoteBinPath validates a remote binary path (cohotfs_bin or
// rungvx_bin). It allows an optional "~/" prefix followed by [A-Za-z0-9_./+-]+
// and rejects empty strings, leading '-', control/NUL/non-ASCII bytes,
// whitespace, shell metacharacters, backslashes, ".." traversal segments, "//",
// and trailing "/".
func ValidateRemoteBinPath(p string) error {
	if p == "" || len(p) > 512 {
		return errors.New("policy: remote binary path must be non-empty and at most 512 bytes")
	}
	if p[0] == '-' {
		return fmt.Errorf("policy: remote binary path %q must not start with '-'", p)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("policy: remote binary path %q has empty path segment", p)
	}

	rest := p
	if p[0] == '~' {
		if !strings.HasPrefix(p, "~/") {
			return fmt.Errorf("policy: remote binary path %q tilde prefix must be '~/'", p)
		}
		rest = p[2:]
		if rest == "" {
			return fmt.Errorf("policy: remote binary path %q missing path after '~/'", p)
		}
	}

	if rest == "." || strings.HasSuffix(rest, "/") {
		return fmt.Errorf("policy: remote binary path %q has invalid path segment", p)
	}

	for i := 0; i < len(rest); i++ {
		b := rest[i]
		allowed := (b >= 'a' && b <= 'z') ||
			(b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '_' || b == '.' || b == '/' || b == '+' || b == '-'
		if !allowed {
			return fmt.Errorf("policy: remote binary path %q contains disallowed byte 0x%02x", p, b)
		}
	}

	for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("policy: remote binary path %q must not contain '..' segment", p)
		}
	}
	return nil
}

// ValidateLocalBinPath validates a local binary path (such as rungvx_bin or
// cohotfs_bin for the local target). It rejects empty or whitespace-only
// paths, paths exceeding 512 bytes, leading '-', leading/trailing whitespace,
// NUL or ASCII control bytes, trailing path separators, malformed tilde
// prefixes, and ".." traversal segments across '/' or '\', while permitting
// Windows drive letters (e.g. C:\...) and embedded spaces.
func ValidateLocalBinPath(p string) error {
	if p == "" || len(p) > 512 {
		return errors.New("policy: local binary path must be non-empty and at most 512 bytes")
	}
	if strings.TrimSpace(p) != p {
		return fmt.Errorf("policy: local binary path %q must not have leading or trailing whitespace", p)
	}
	if p[0] == '-' {
		return fmt.Errorf("policy: local binary path %q must not start with '-'", p)
	}
	if p == "." || strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`) {
		return fmt.Errorf("policy: local binary path %q has invalid trailing segment", p)
	}
	if p[0] == '~' {
		if !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
			return fmt.Errorf("policy: local binary path %q tilde prefix must be '~/' or '~\\'", p)
		}
		if len(p) == 2 {
			return fmt.Errorf("policy: local binary path %q missing path after tilde prefix", p)
		}
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b < 0x20 || b == 0x7f {
			return fmt.Errorf("policy: local binary path %q contains control byte 0x%02x", p, b)
		}
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("policy: local binary path %q must not contain '..' segment", p)
		}
	}
	return nil
}

// AllowLANBaseNATPolicy returns the canonical baseline NAT firewall policy
// used when --allow-lan is merged with a custom --net-policy document.
func AllowLANBaseNATPolicy() *NATPolicy {
	return &NATPolicy{
		Egress: NATChain{Default: "allow"},
		Ingress: NATChain{
			Default: "deny",
			Rules:   []NATRule{{Action: "allow", CIDR: "127.0.0.1/32"}},
		},
	}
}

// LoadTargets verifies file/directory security and reads targets.yaml from
// the exact verified file descriptor/handle via ReadSecureFile.
func LoadTargets(path string) (*TargetsConfig, error) {
	data, err := ReadSecureFile(path, maxConfigFileBytes)
	if err != nil {
		return nil, fmt.Errorf("policy: load targets %q: %w", path, err)
	}
	return ParseTargets(data)
}

// ParseTargets strictly decodes and validates targets.yaml bytes.
func ParseTargets(data []byte) (*TargetsConfig, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: targets config is empty")
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("policy: targets config size %d exceeds maximum %d bytes", len(data), maxConfigFileBytes)
	}

	var cfg TargetsConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode targets config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: targets config must contain a single YAML document")
		}
		return nil, fmt.Errorf("policy: unexpected trailing YAML in targets config: %w", err)
	}

	if cfg.Targets == nil {
		cfg.Targets = make(map[string]TargetConfig)
	}

	if cfg.DefaultTarget != "" && cfg.DefaultTarget != "local" {
		if _, ok := cfg.Targets[cfg.DefaultTarget]; !ok {
			return nil, fmt.Errorf("policy: default_target %q not found in targets", cfg.DefaultTarget)
		}
	}

	targetNames := make([]string, 0, len(cfg.Targets))
	for name := range cfg.Targets {
		targetNames = append(targetNames, name)
	}
	slices.Sort(targetNames)

	for _, name := range targetNames {
		if err := ValidateSafeName(name); err != nil {
			return nil, fmt.Errorf("policy: invalid target name %q: %w", name, err)
		}
		tc := cfg.Targets[name]
		if name != "local" && tc.SSHHost == "" {
			return nil, fmt.Errorf("policy: target %q requires non-empty ssh_host", name)
		}
		if tc.SSHHost != "" {
			if err := ValidateSSHHost(tc.SSHHost); err != nil {
				return nil, fmt.Errorf("policy: target %q ssh_host: %w", name, err)
			}
		}
		if tc.CohotfsBin != "" {
			var binErr error
			if name == "local" {
				binErr = ValidateLocalBinPath(tc.CohotfsBin)
			} else {
				binErr = ValidateRemoteBinPath(tc.CohotfsBin)
			}
			if binErr != nil {
				return nil, fmt.Errorf("policy: target %q cohotfs_bin: %w", name, binErr)
			}
		}
		if tc.RungvxBin != "" {
			var binErr error
			if name == "local" {
				binErr = ValidateLocalBinPath(tc.RungvxBin)
			} else {
				binErr = ValidateRemoteBinPath(tc.RungvxBin)
			}
			if binErr != nil {
				return nil, fmt.Errorf("policy: target %q rungvx_bin: %w", name, binErr)
			}
		}
		for _, srv := range tc.DNSServers {
			addr, err := netip.ParseAddr(srv)
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("policy: target %q invalid dns_servers entry %q", name, srv)
			}
		}
		if tc.Defaults.CPUs < 0 {
			return nil, fmt.Errorf("policy: target %q defaults.cpus must be >= 0", name)
		}
		if tc.Defaults.PidsLimit < 0 {
			return nil, fmt.Errorf("policy: target %q defaults.pids_limit must be >= 0", name)
		}
		if err := validateTargetDefaults(tc.Defaults); err != nil {
			return nil, fmt.Errorf("policy: target %q defaults: %w", name, err)
		}
	}

	return &cfg, nil
}

const (
	// MinMemoryBytes is the minimum non-zero memory limit accepted by rungvx (6 MiB).
	MinMemoryBytes int64 = 6 << 20
	// Ext4AlignmentBytes is the required volume size alignment for ext4lite (16 MiB).
	Ext4AlignmentBytes int64 = 16 << 20
	// MaxExt4SizeBytes is the maximum supported ext4lite named volume size (64 TiB).
	MaxExt4SizeBytes int64 = 64 << 40
)

func validateTargetDefaults(d TargetDefaults) error {
	if d.Memory != "" {
		sz, err := ParseByteSize(d.Memory)
		if err != nil {
			return fmt.Errorf("memory %q: %w", d.Memory, err)
		}
		if sz < MinMemoryBytes {
			return fmt.Errorf("memory %q must be at least 6m", d.Memory)
		}
	}
	if d.HomeSize != "" {
		if _, err := ValidateExt4Size("home_size", d.HomeSize); err != nil {
			return err
		}
	}
	if d.WorkSize != "" {
		if _, err := ValidateExt4Size("work_size", d.WorkSize); err != nil {
			return err
		}
	}
	if d.RootMaxBlocks != "" {
		sz, err := ParseByteSize(d.RootMaxBlocks)
		if err != nil {
			return fmt.Errorf("root_max_blocks %q: %w", d.RootMaxBlocks, err)
		}
		if sz <= 0 {
			return fmt.Errorf("root_max_blocks %q must be greater than zero", d.RootMaxBlocks)
		}
	}
	if d.TmpSize != "" {
		sz, err := ParseByteSize(d.TmpSize)
		if err != nil {
			return fmt.Errorf("tmp_size %q: %w", d.TmpSize, err)
		}
		if sz <= 0 {
			return fmt.Errorf("tmp_size %q must be greater than zero", d.TmpSize)
		}
	}
	return nil
}

// ParseByteSize parses a non-negative byte size string with an optional binary
// unit suffix (b, k/kb/kib, m/mb/mib, g/gb/gib, t/tb/tib; case-insensitive).
func ParseByteSize(raw string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, errors.New("empty byte size")
	}

	split := strings.IndexFunc(s, func(r rune) bool {
		return r < '0' || r > '9'
	})
	numStr := s
	unit := ""
	if split >= 0 {
		numStr = s[:split]
		unit = s[split:]
	}
	if numStr == "" {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}

	var mult uint64
	switch unit {
	case "", "b":
		mult = 1
	case "k", "kb", "kib":
		mult = 1 << 10
	case "m", "mb", "mib":
		mult = 1 << 20
	case "g", "gb", "gib":
		mult = 1 << 30
	case "t", "tb", "tib":
		mult = 1 << 40
	default:
		return 0, fmt.Errorf("unknown byte size unit %q in %q", unit, raw)
	}

	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}
	if n > uint64(math.MaxInt64)/mult {
		return 0, fmt.Errorf("byte size %q overflows int64", raw)
	}
	return int64(n * mult), nil
}

// ValidateExt4Size parses raw and verifies it falls in [16 MiB, 64 TiB] and is
// an exact multiple of 16 MiB as required by ext4lite named volumes.
func ValidateExt4Size(name, raw string) (int64, error) {
	label := strings.TrimSpace(name)
	if label == "" {
		label = "ext4 volume size"
	}
	n, err := ParseByteSize(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q: %w", label, raw, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%s %q must be greater than zero", label, raw)
	}
	if n > MaxExt4SizeBytes {
		return 0, fmt.Errorf("%s %q (%d bytes) exceeds maximum 64 TiB", label, raw, n)
	}
	if n%Ext4AlignmentBytes != 0 {
		return 0, fmt.Errorf("%s %q (%d bytes) must be a multiple of 16 MiB", label, raw, n)
	}
	return n, nil
}

// ProfileDomains returns the sorted, deduplicated lowercase host keys of prof.
func ProfileDomains(prof Profile) []string {
	if len(prof.Hosts) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(prof.Hosts))
	domains := make([]string, 0, len(prof.Hosts))
	for k := range prof.Hosts {
		d := strings.ToLower(strings.TrimSuffix(k, "."))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}
	slices.Sort(domains)
	return domains
}

// CAGenerationHash returns the deterministic 8-hex-character SHA-256 prefix
// computed from the sorted ProfileDomains(prof).
func CAGenerationHash(prof Profile) string {
	domains := ProfileDomains(prof)
	sum := sha256.Sum256([]byte(strings.Join(domains, "\n")))
	return hex.EncodeToString(sum[:4])
}

// MatchRepo reports whether ownerRepo matches pattern using case-insensitive
// comparison where '*' matches a single path segment and '**' matches multiple
// segments across '/'.
func MatchRepo(pattern, ownerRepo string) bool {
	if pattern == "" || ownerRepo == "" {
		return false
	}
	if !isValidRepoTarget(ownerRepo) {
		return false
	}
	if !isValidGlobSyntax(pattern) {
		return false
	}
	nfa := compileGlobNFA(strings.ToLower(pattern))
	return nfa.match(strings.ToLower(ownerRepo))
}

// MatchRef reports whether ref matches pattern using case-sensitive comparison
// where '*' matches a single path segment and '**' matches multiple segments
// across '/'.
func MatchRef(pattern, ref string) bool {
	if pattern == "" || ref == "" {
		return false
	}
	if !isValidPathTarget(ref) {
		return false
	}
	if !isValidGlobSyntax(pattern) {
		return false
	}
	nfa := compileGlobNFA(pattern)
	return nfa.match(ref)
}

// IsRepoAllowed reports whether ownerRepo is permitted by eff.
func IsRepoAllowed(eff EffectivePolicy, ownerRepo string) bool {
	if len(eff.AllowedRepos) == 0 {
		return false
	}
	for _, pat := range eff.AllowedRepos {
		if MatchRepo(pat, ownerRepo) {
			return true
		}
	}
	return false
}

// IsPushRefAllowed reports whether ref may be pushed under eff. It requires a
// valid Git ref format, denies when allow_push_refs is empty, always prioritizes
// deny_push_refs, and denies non-refs/heads/ refs unless explicitly allowed by
// a concrete non-heads namespace pattern and not denied.
func IsPushRefAllowed(eff EffectivePolicy, ref string) bool {
	if len(eff.AllowPushRefs) == 0 {
		return false
	}
	if err := CheckRefFormat(ref); err != nil {
		return false
	}
	for _, denyPat := range eff.DenyPushRefs {
		if MatchRef(denyPat, ref) {
			return false
		}
	}
	isHead := strings.HasPrefix(ref, "refs/heads/")
	for _, allowPat := range eff.AllowPushRefs {
		if !isHead && !isExplicitNonHeadsRefPattern(allowPat) {
			continue
		}
		if MatchRef(allowPat, ref) {
			return true
		}
	}
	return false
}

// MergeEffectivePolicy computes a workspace's EffectivePolicy by intersecting
// optional CLI narrowing flags against prof. Any CLI attempt to widen beyond
// the profile or conflict with deny_push_refs returns an error.
func MergeEffectivePolicy(prof RepoPolicy, cliAllowRepos, cliAllowPush []string) (EffectivePolicy, error) {
	eff := EffectivePolicy{
		DenyPushRefs:   slices.Clone(prof.DenyPushRefs),
		DenyDeleteRefs: prof.DenyDeleteRefs,
	}

	if len(cliAllowRepos) == 0 {
		eff.AllowedRepos = slices.Clone(prof.AllowedRepos)
	} else {
		if len(prof.AllowedRepos) == 0 {
			return EffectivePolicy{}, errors.New("policy: CLI --allow-repo cannot grant access when profile allowed_repos is empty")
		}
		profLower := make([]string, len(prof.AllowedRepos))
		for i, p := range prof.AllowedRepos {
			profLower[i] = strings.ToLower(p)
		}
		narrowed := make([]string, 0, len(cliAllowRepos))
		seen := make(map[string]struct{}, len(cliAllowRepos))
		for _, c := range cliAllowRepos {
			if err := validateRepoPattern(c); err != nil {
				return EffectivePolicy{}, fmt.Errorf("policy: invalid CLI --allow-repo %q: %w", c, err)
			}
			cl := strings.ToLower(c)
			if !isGlobNonEmpty(cl, true) {
				return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-repo %q matches no valid repository", c)
			}
			if !isGlobSubset(cl, profLower, true) {
				return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-repo %q widens beyond profile allowed_repos", c)
			}
			if _, ok := seen[cl]; !ok {
				seen[cl] = struct{}{}
				narrowed = append(narrowed, c)
			}
		}
		eff.AllowedRepos = narrowed
	}

	if len(cliAllowPush) == 0 {
		eff.AllowPushRefs = slices.Clone(prof.AllowPushRefs)
	} else {
		if len(prof.AllowPushRefs) == 0 {
			return EffectivePolicy{}, errors.New("policy: CLI --allow-push cannot grant push access when profile allow_push_refs is empty")
		}
		explicitNonHeads := explicitNonHeadsPatterns(prof.AllowPushRefs)
		narrowed := make([]string, 0, len(cliAllowPush))
		seen := make(map[string]struct{}, len(cliAllowPush))
		for _, c := range cliAllowPush {
			if err := validateRefPattern(c); err != nil {
				return EffectivePolicy{}, fmt.Errorf("policy: invalid CLI --allow-push %q: %w", c, err)
			}
			if !isGlobNonEmpty(c, true) {
				return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-push %q matches no valid ref", c)
			}
			if isExplicitNonHeadsRefPattern(c) {
				if len(explicitNonHeads) == 0 || !isGlobSubset(c, explicitNonHeads, true) {
					return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-push %q widens beyond profile allow_push_refs", c)
				}
			} else {
				if !isGlobSubset(c, prof.AllowPushRefs, true) {
					return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-push %q widens beyond profile allow_push_refs", c)
				}
			}
			if len(prof.DenyPushRefs) > 0 && isGlobSubset(c, prof.DenyPushRefs, true) {
				return EffectivePolicy{}, fmt.Errorf("policy: CLI --allow-push %q violates profile deny_push_refs", c)
			}
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				narrowed = append(narrowed, c)
			}
		}
		eff.AllowPushRefs = narrowed
	}

	return eff, nil
}

// IntersectEffectivePolicies narrows a persisted workspace EffectivePolicy
// against the live profile RepoPolicy on broker restart recovery. Permissions
// can only be preserved or narrowed, never widened.
func IntersectEffectivePolicies(stored EffectivePolicy, live RepoPolicy) EffectivePolicy {
	out := EffectivePolicy{
		AllowedRepos:   intersectRepoPatterns(stored.AllowedRepos, live.AllowedRepos),
		AllowPushRefs:  intersectRefPatterns(stored.AllowPushRefs, live.AllowPushRefs),
		DenyPushRefs:   unionStrings(stored.DenyPushRefs, live.DenyPushRefs),
		DenyDeleteRefs: stored.DenyDeleteRefs || live.DenyDeleteRefs,
	}
	return out
}

func intersectRepoPatterns(stored, live []string) []string {
	if len(stored) == 0 || len(live) == 0 {
		return nil
	}
	var res []string
	seen := make(map[string]struct{})
	add := func(p string) {
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		res = append(res, p)
	}

	for _, s := range stored {
		if validateRepoPattern(s) != nil {
			continue
		}
		sl := strings.ToLower(s)
		for _, l := range live {
			if validateRepoPattern(l) != nil {
				continue
			}
			ll := strings.ToLower(l)
			if isGlobSubset(sl, []string{ll}, true) {
				add(s)
			} else if isGlobSubset(ll, []string{sl}, true) {
				add(l)
			}
		}
	}
	return res
}

func intersectRefPatterns(stored, live []string) []string {
	if len(stored) == 0 || len(live) == 0 {
		return nil
	}
	var res []string
	seen := make(map[string]struct{})
	add := func(p string) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		res = append(res, p)
	}

	for _, s := range stored {
		if validateRefPattern(s) != nil {
			continue
		}
		sNonHeads := isExplicitNonHeadsRefPattern(s)
		for _, l := range live {
			if validateRefPattern(l) != nil {
				continue
			}
			lNonHeads := isExplicitNonHeadsRefPattern(l)
			if (!sNonHeads || lNonHeads) && isGlobSubset(s, []string{l}, true) {
				add(s)
			} else if (!lNonHeads || sNonHeads) && isGlobSubset(l, []string{s}, true) {
				add(l)
			}
		}
	}
	return res
}

func unionStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// isExplicitNonHeadsRefPattern reports whether pat explicitly targets a
// concrete non-refs/heads/ ref namespace (e.g. "refs/tags/v*") without relying
// on wildcards in the namespace segment.
func isExplicitNonHeadsRefPattern(pat string) bool {
	rest, ok := strings.CutPrefix(pat, "refs/")
	if !ok {
		return false
	}
	idx := strings.IndexByte(rest, '/')
	if idx <= 0 {
		return false
	}
	ns := rest[:idx]
	if ns == "heads" || strings.ContainsRune(ns, '*') {
		return false
	}
	return true
}

func explicitNonHeadsPatterns(pats []string) []string {
	var out []string
	for _, p := range pats {
		if isExplicitNonHeadsRefPattern(p) {
			out = append(out, p)
		}
	}
	return out
}

// --- Pattern and identifier validation helpers ---

// ValidateSafeName validates a profile, target, or workspace identifier.
// It requires 1..64 bytes, starting with [A-Za-z0-9] and containing only
// [A-Za-z0-9._-] (rejecting empty, >64 chars, leading '-', '.', or '_').
func ValidateSafeName(name string) error {
	if name == "" {
		return errors.New("name must be non-empty")
	}
	if len(name) > 64 {
		return errors.New("name exceeds 64 characters")
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return fmt.Errorf("name %q must start with an ASCII letter or digit", name)
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
			return fmt.Errorf("name %q contains invalid character %q", name, b)
		}
	}
	return nil
}

func validateSlotName(slot string) error {
	if slot == "" {
		return errors.New("slot must be non-empty")
	}
	if len(slot) > 64 {
		return errors.New("slot exceeds 64 characters")
	}
	for i := 0; i < len(slot); i++ {
		b := slot[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return fmt.Errorf("slot contains invalid character %q", b)
		}
	}
	return nil
}

func isValidEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if i == 0 {
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_') {
				return false
			}
		} else {
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_') {
				return false
			}
		}
	}
	return true
}

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		switch b {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

func hasControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isValidPathTarget(s string) bool {
	if s == "" || s[0] == '/' || s[len(s)-1] == '/' {
		return false
	}
	if strings.Contains(s, "//") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func isValidRepoTarget(ownerRepo string) bool {
	if !isValidPathTarget(ownerRepo) {
		return false
	}
	if !strings.ContainsRune(ownerRepo, '/') {
		return false
	}
	for _, seg := range strings.Split(ownerRepo, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
				return false
			}
		}
	}
	return true
}

func isValidGlobSyntax(pattern string) bool {
	if pattern == "" || pattern[0] == '/' || pattern[len(pattern)-1] == '/' {
		return false
	}
	if strings.Contains(pattern, "//") {
		return false
	}
	for i := 0; i < len(pattern); i++ {
		if pattern[i] <= 0x20 || pattern[i] == 0x7f {
			return false
		}
	}
	return true
}

func validateRepoPattern(pat string) error {
	if !isValidGlobSyntax(pat) {
		return errors.New("invalid repo pattern syntax")
	}
	if !strings.ContainsRune(pat, '/') && !strings.Contains(pat, "**") {
		return errors.New("repo pattern must contain '/' (owner/repo)")
	}
	for _, seg := range strings.Split(pat, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("repo pattern must not contain '.' or '..' segments")
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-' || b == '*') {
				return fmt.Errorf("repo pattern contains invalid character %q", b)
			}
		}
	}
	return nil
}

func validateRefPattern(pat string) error {
	if !isValidGlobSyntax(pat) {
		return errors.New("invalid ref pattern syntax")
	}
	if !strings.ContainsRune(pat, '/') && !strings.Contains(pat, "**") {
		return errors.New("ref pattern must contain '/'")
	}
	if strings.Contains(pat, "..") || strings.Contains(pat, "@{") || strings.ContainsAny(pat, "~^:?[\\") {
		return errors.New("ref pattern contains forbidden git ref sequence or character")
	}
	if pat[len(pat)-1] == '.' {
		return errors.New("ref pattern must not end with '.'")
	}
	for _, seg := range strings.Split(pat, "/") {
		if seg[0] == '.' || strings.HasSuffix(seg, ".lock") {
			return errors.New("ref pattern segment cannot begin with '.' or end with '.lock'")
		}
	}
	return nil
}

func validateAPIAllowRule(rule string) error {
	method, pathPat, ok := strings.Cut(rule, " ")
	if !ok || method == "" || pathPat == "" {
		return errors.New("expected '<METHOD> <PATH_PATTERN>'")
	}
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return fmt.Errorf("unsupported HTTP method %q", method)
	}
	if pathPat[0] != '/' {
		return errors.New("path pattern must start with '/'")
	}
	if strings.Contains(pathPat, "//") || strings.Contains(pathPat, "..") {
		return errors.New("path pattern must not contain '//' or '..'")
	}
	for i := 0; i < len(pathPat); i++ {
		if pathPat[i] <= 0x20 || pathPat[i] >= 0x7f {
			return errors.New("path pattern contains whitespace or non-ASCII byte")
		}
	}
	return nil
}

// --- Deterministic NFA engine for glob matching and exact subset checks ---

type nfaState struct {
	eps          []int
	anyLoop      bool
	nonSlashLoop bool
	hasLit       bool
	litByte      byte
	litTargets   []int
}

type globNFA struct {
	states []nfaState
	accept int
}

func (n *globNFA) addState() int {
	id := len(n.states)
	n.states = append(n.states, nfaState{})
	return id
}

func normalizeGlobPattern(p string) string {
	var sb strings.Builder
	sb.Grow(len(p))
	stars := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '*' {
			stars++
			if stars <= 2 {
				sb.WriteByte('*')
			}
		} else {
			stars = 0
			sb.WriteByte(p[i])
		}
	}
	s := sb.String()
	for strings.Contains(s, "/**/**/") {
		s = strings.ReplaceAll(s, "/**/**/", "/**/")
	}
	for strings.HasSuffix(s, "/**/**") {
		s = strings.TrimSuffix(s, "/**")
	}
	return s
}

func compileGlobNFA(pattern string) globNFA {
	s := normalizeGlobPattern(pattern)
	var nfa globNFA
	cur := nfa.addState()

	for i := 0; i < len(s); {
		if i == 0 && strings.HasPrefix(s, "**/") {
			starState := nfa.addState()
			slashState := nfa.addState()
			afterState := nfa.addState()
			nfa.states[cur].eps = append(nfa.states[cur].eps, starState, afterState)
			nfa.states[starState].anyLoop = true
			nfa.states[starState].eps = append(nfa.states[starState].eps, slashState)
			nfa.states[slashState].hasLit = true
			nfa.states[slashState].litByte = '/'
			nfa.states[slashState].litTargets = []int{afterState}
			cur = afterState
			i += 3
			continue
		}
		if strings.HasPrefix(s[i:], "/**/") {
			starState := nfa.addState()
			slashState := nfa.addState()
			afterState := nfa.addState()
			nfa.states[cur].hasLit = true
			nfa.states[cur].litByte = '/'
			nfa.states[cur].litTargets = []int{starState, afterState}
			nfa.states[starState].anyLoop = true
			nfa.states[starState].eps = append(nfa.states[starState].eps, slashState)
			nfa.states[slashState].hasLit = true
			nfa.states[slashState].litByte = '/'
			nfa.states[slashState].litTargets = []int{afterState}
			cur = afterState
			i += 4
			continue
		}
		if strings.HasPrefix(s[i:], "**") {
			next := nfa.addState()
			nfa.states[cur].anyLoop = true
			nfa.states[cur].eps = append(nfa.states[cur].eps, next)
			cur = next
			i += 2
			continue
		}
		if s[i] == '*' {
			next := nfa.addState()
			nfa.states[cur].nonSlashLoop = true
			nfa.states[cur].eps = append(nfa.states[cur].eps, next)
			cur = next
			i++
			continue
		}
		next := nfa.addState()
		nfa.states[cur].hasLit = true
		nfa.states[cur].litByte = s[i]
		nfa.states[cur].litTargets = []int{next}
		cur = next
		i++
	}

	nfa.accept = cur
	return nfa
}

func (n *globNFA) epsClosure(active []bool) {
	stack := make([]int, 0, len(active))
	for i, on := range active {
		if on {
			stack = append(stack, i)
		}
	}
	for len(stack) > 0 {
		u := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, v := range n.states[u].eps {
			if !active[v] {
				active[v] = true
				stack = append(stack, v)
			}
		}
	}
}

func (n *globNFA) step(active []bool, ch byte) ([]bool, bool) {
	next := make([]bool, len(n.states))
	any := false
	for i, on := range active {
		if !on {
			continue
		}
		st := &n.states[i]
		if st.anyLoop || (st.nonSlashLoop && ch != '/') {
			next[i] = true
			any = true
		}
		if st.hasLit && st.litByte == ch {
			for _, t := range st.litTargets {
				next[t] = true
				any = true
			}
		}
	}
	if any {
		n.epsClosure(next)
	}
	return next, any
}

func (n *globNFA) match(target string) bool {
	active := make([]bool, len(n.states))
	active[0] = true
	n.epsClosure(active)
	for i := 0; i < len(target); i++ {
		var ok bool
		active, ok = n.step(active, target[i])
		if !ok {
			return false
		}
	}
	return active[n.accept]
}

// buildGlobAlphabet builds a complete finite representative alphabet for
// deciding subset/emptiness across narrow and broads: all literal bytes in the
// patterns, '/', and one sentinel non-slash byte outside all patterns.
func buildGlobAlphabet(narrow string, broads []string) []byte {
	var used [256]bool
	add := func(p string) {
		for i := 0; i < len(p); i++ {
			if p[i] != '*' {
				used[p[i]] = true
			}
		}
	}
	add(narrow)
	for _, b := range broads {
		add(b)
	}
	used['/'] = true

	// Pick one representative non-slash byte not present in any pattern.
	var sentinel byte
	found := false
	for c := byte(0x21); c < 0x7f; c++ {
		if c != '*' && c != '/' && !used[c] {
			sentinel = c
			found = true
			break
		}
	}
	if !found {
		for c := 1; c < 256; c++ {
			b := byte(c)
			if b != '*' && b != '/' && !used[b] {
				sentinel = b
				found = true
				break
			}
		}
	}

	alpha := make([]byte, 0, 32)
	for c := 0; c < 256; c++ {
		if used[c] {
			alpha = append(alpha, byte(c))
		}
	}
	if found {
		alpha = append(alpha, sentinel)
	}
	return alpha
}

func nextPathState(ps uint8, ch byte) (uint8, bool) {
	if ch == '/' {
		if ps == 0 || ps == 2 {
			return 0, false
		}
		return 2, true
	}
	if ps == 0 || ps == 1 {
		return 1, true
	}
	return 3, true
}

func isAcceptingPathState(ps uint8, requireSlash bool) bool {
	if requireSlash {
		return ps == 3
	}
	return ps == 1 || ps == 3
}

func isGlobNonEmpty(pattern string, requireSlash bool) bool {
	nfa := compileGlobNFA(pattern)
	alpha := buildGlobAlphabet(pattern, nil)

	type stateKey struct {
		ns int
		ps uint8
	}

	initActive := make([]bool, len(nfa.states))
	initActive[0] = true
	nfa.epsClosure(initActive)

	visited := make(map[stateKey]struct{})
	queue := make([]stateKey, 0, 32)
	for i, on := range initActive {
		if on {
			k := stateKey{ns: i, ps: 0}
			visited[k] = struct{}{}
			queue = append(queue, k)
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.ns == nfa.accept && isAcceptingPathState(cur.ps, requireSlash) {
			return true
		}
		for _, ch := range alpha {
			nps, ok := nextPathState(cur.ps, ch)
			if !ok {
				continue
			}
			single := make([]bool, len(nfa.states))
			single[cur.ns] = true
			nextAct, any := nfa.step(single, ch)
			if !any {
				continue
			}
			for nxt, on := range nextAct {
				if !on {
					continue
				}
				k := stateKey{ns: nxt, ps: nps}
				if _, seen := visited[k]; !seen {
					if len(visited) >= maxSubsetStates {
						return false
					}
					visited[k] = struct{}{}
					queue = append(queue, k)
				}
			}
		}
	}
	return false
}

// isGlobSubset reports whether every valid path string accepted by narrow is
// also accepted by at least one pattern in broads. Fails closed (returns false)
// if state exploration exceeds maxSubsetStates.
func isGlobSubset(narrow string, broads []string, requireSlash bool) bool {
	if len(broads) == 0 {
		return false
	}

	narrowNFA := compileGlobNFA(narrow)
	alpha := buildGlobAlphabet(narrow, broads)

	// Build disjoint union NFA of all broad patterns.
	var unionBroad globNFA
	broadStarts := make([]int, 0, len(broads))
	broadAccepts := make([]int, 0, len(broads))
	for _, b := range broads {
		bn := compileGlobNFA(b)
		offset := len(unionBroad.states)
		broadStarts = append(broadStarts, offset)
		broadAccepts = append(broadAccepts, offset+bn.accept)
		for _, st := range bn.states {
			cp := nfaState{
				anyLoop:      st.anyLoop,
				nonSlashLoop: st.nonSlashLoop,
				hasLit:       st.hasLit,
				litByte:      st.litByte,
			}
			if len(st.eps) > 0 {
				cp.eps = make([]int, len(st.eps))
				for i, e := range st.eps {
					cp.eps[i] = offset + e
				}
			}
			if len(st.litTargets) > 0 {
				cp.litTargets = make([]int, len(st.litTargets))
				for i, t := range st.litTargets {
					cp.litTargets[i] = offset + t
				}
			}
			unionBroad.states = append(unionBroad.states, cp)
		}
	}

	packMask := func(active []bool) string {
		buf := make([]byte, (len(active)+7)/8)
		for i, on := range active {
			if on {
				buf[i/8] |= 1 << (uint(i) % 8)
			}
		}
		return string(buf)
	}
	unpackMask := func(mask string) []bool {
		active := make([]bool, len(unionBroad.states))
		for i := range active {
			if mask[i/8]&(1<<(uint(i)%8)) != 0 {
				active[i] = true
			}
		}
		return active
	}
	maskAccepts := func(mask string) bool {
		for _, acc := range broadAccepts {
			if mask[acc/8]&(1<<(uint(acc)%8)) != 0 {
				return true
			}
		}
		return false
	}

	initNarrow := make([]bool, len(narrowNFA.states))
	initNarrow[0] = true
	narrowNFA.epsClosure(initNarrow)

	initBroad := make([]bool, len(unionBroad.states))
	for _, st := range broadStarts {
		initBroad[st] = true
	}
	unionBroad.epsClosure(initBroad)
	initBroadMask := packMask(initBroad)

	type prodKey struct {
		ns    int
		ps    uint8
		bmask string
	}

	visited := make(map[prodKey]struct{})
	queue := make([]prodKey, 0, 64)
	for ns, on := range initNarrow {
		if on {
			k := prodKey{ns: ns, ps: 0, bmask: initBroadMask}
			visited[k] = struct{}{}
			queue = append(queue, k)
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if cur.ns == narrowNFA.accept && isAcceptingPathState(cur.ps, requireSlash) && !maskAccepts(cur.bmask) {
			return false
		}

		curBroadActive := unpackMask(cur.bmask)
		for _, ch := range alpha {
			nps, ok := nextPathState(cur.ps, ch)
			if !ok {
				continue
			}

			single := make([]bool, len(narrowNFA.states))
			single[cur.ns] = true
			nextNarrow, any := narrowNFA.step(single, ch)
			if !any {
				continue
			}

			nextBroad, _ := unionBroad.step(curBroadActive, ch)
			nextBroadMask := packMask(nextBroad)

			for nns, on := range nextNarrow {
				if !on {
					continue
				}
				k := prodKey{ns: nns, ps: nps, bmask: nextBroadMask}
				if _, seen := visited[k]; !seen {
					if len(visited) >= maxSubsetStates {
						return false
					}
					visited[k] = struct{}{}
					queue = append(queue, k)
				}
			}
		}
	}

	return true
}
