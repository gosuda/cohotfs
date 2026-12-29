package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	// DefaultCPUs is the default guest vCPU allocation before host clamping.
	DefaultCPUs = 4
	// DefaultMemory is the default guest memory limit.
	DefaultMemory = "8g"
	// DefaultPIDsLimit is the default guest PID/task limit.
	DefaultPIDsLimit = 4096
	// DefaultTmpSize is the default tmpfs size for /tmp and /var/tmp.
	DefaultTmpSize = "1g"
	// ShimGuestPath is the read-only mount target for cohotfs-shim inside the guest.
	ShimGuestPath = "/run/cohotfs/bin/cohotfs-shim"
)

// RunSpec describes all parameters needed to build a `rungvx run --pull=never`
// command line for a cohotfs workspace.
type RunSpec struct {
	RungvxBin     string
	ImageRef      string
	CacheDir      string
	VolumeDir     string
	ControlSock   string
	WSID          string
	RootVolume    string
	HomeVolume    string
	HomeSize      string
	WorkVolume    string
	WorkSize      string
	TmpSize       string
	CPUs          int
	Memory        string
	PIDsLimit     int
	AuthMode      string
	Detached      bool
	NetworkCut    bool
	AllowLAN      bool
	AllowNet      bool
	L3SockPath    string
	NATPolicyPath string
	HostDNS       []string
	EnvFile       string
	ShimHostPath  string
	BootJSONPath  string
	ProfileCAPath string
	Hostname      string
	Workdir       string
}

// BuildRunArgs validates spec and returns the exact `rungvx` argument slice
// starting with "run" and "--pull=never".
func BuildRunArgs(spec RunSpec, hostCPUs int) ([]string, error) {
	imageRef, err := validateImageRef(spec.ImageRef)
	if err != nil {
		return nil, err
	}
	cacheDir, err := validateFlagValue("cache_dir", spec.CacheDir, true)
	if err != nil {
		return nil, err
	}
	volumeDir, err := validateFlagValue("volume_dir", spec.VolumeDir, true)
	if err != nil {
		return nil, err
	}
	controlSock, err := validateFlagValue("control_sock", spec.ControlSock, true)
	if err != nil {
		return nil, err
	}
	rootVolume, err := validateNamedVolume("root_volume", spec.RootVolume)
	if err != nil {
		return nil, err
	}
	homeVolume, err := validateNamedVolume("home_volume", spec.HomeVolume)
	if err != nil {
		return nil, err
	}
	workVolume, err := validateNamedVolume("work_volume", spec.WorkVolume)
	if err != nil {
		return nil, err
	}
	homeBytes, err := ValidateExt4Size(spec.HomeSize)
	if err != nil {
		return nil, fmt.Errorf("home_size: %w", err)
	}
	workBytes, err := ValidateExt4Size(spec.WorkSize)
	if err != nil {
		return nil, fmt.Errorf("work_size: %w", err)
	}

	tmpSize := strings.TrimSpace(spec.TmpSize)
	if tmpSize == "" {
		tmpSize = DefaultTmpSize
	}
	tmpBytes, err := ParseByteSize(tmpSize)
	if err != nil || tmpBytes <= 0 {
		return nil, fmt.Errorf("invalid tmp_size %q", spec.TmpSize)
	}

	memory := strings.TrimSpace(spec.Memory)
	if memory == "" {
		memory = DefaultMemory
	}
	memBytes, err := ParseByteSize(memory)
	if err != nil {
		return nil, fmt.Errorf("invalid memory limit %q: %w", spec.Memory, err)
	}
	if memBytes < MinMemoryBytes {
		return nil, fmt.Errorf("memory limit %q (%d bytes) must be at least 6 MiB", spec.Memory, memBytes)
	}

	pidsLimit := spec.PIDsLimit
	if pidsLimit < 0 {
		return nil, fmt.Errorf("pids_limit must be >= 0, got %d", pidsLimit)
	}
	if pidsLimit == 0 {
		pidsLimit = DefaultPIDsLimit
	}

	if spec.CPUs < 0 {
		return nil, fmt.Errorf("cpus must be >= 0, got %d", spec.CPUs)
	}

	shimHostPath, err := validateKVOptionPath("shim_host_path", spec.ShimHostPath)
	if err != nil {
		return nil, err
	}
	bootJSONPath, err := validateKVOptionPath("boot_json_path", spec.BootJSONPath)
	if err != nil {
		return nil, err
	}

	hostname, err := validateFlagValue("hostname", spec.Hostname, false)
	if err != nil {
		return nil, err
	}
	workdir, err := validateFlagValue("workdir", spec.Workdir, false)
	if err != nil {
		return nil, err
	}

	authMode := strings.TrimSpace(spec.AuthMode)
	switch authMode {
	case "broker", "self", "none":
	default:
		return nil, fmt.Errorf("unsupported auth_mode %q (want broker, self, or none)", spec.AuthMode)
	}

	if authMode == "broker" && spec.NetworkCut && !spec.Detached {
		return nil, errors.New("invalid broker configuration: network_cut requires detached=true")
	}

	var profileCAPath, envFile string
	brokerActive := authMode == "broker" && !spec.Detached
	if brokerActive {
		profileCAPath, err = validateKVOptionPath("profile_ca_path", spec.ProfileCAPath)
		if err != nil {
			return nil, err
		}
		envFile, err = validateFlagValue("env_file", spec.EnvFile, true)
		if err != nil {
			return nil, err
		}
	}

	netArg, usesNAT, err := buildNetFlag(authMode, spec)
	if err != nil {
		return nil, err
	}

	validatedDNS, err := validateHostDNSList(spec.HostDNS)
	if err != nil {
		return nil, err
	}

	if hostCPUs <= 0 {
		hostCPUs = runtime.NumCPU()
		if hostCPUs <= 0 {
			hostCPUs = 1
		}
	}
	cpus := spec.CPUs
	if cpus == 0 {
		cpus = DefaultCPUs
	}
	if cpus > hostCPUs {
		cpus = hostCPUs
	}

	tmpNorm := formatRungvxByteSize(tmpBytes)
	homeNorm := formatRungvxByteSize(homeBytes)
	workNorm := formatRungvxByteSize(workBytes)
	memNorm := formatRungvxByteSize(memBytes)

	args := []string{
		"run",
		"--pull=never",
		"-u", "0:0",
		"-cache-dir", cacheDir,
		"-volume-dir", volumeDir,
		"-S", controlSock,
		"-rootfs-volume", rootVolume,
	}

	if hostname != "" {
		args = append(args, "--hostname", hostname)
	}
	if workdir != "" {
		args = append(args, "-w", workdir)
	}

	// Mount /run as tmpfs before read-only submounts under /run/cohotfs/*.
	args = append(args,
		"--tmpfs", "/run:size=64m",
		"--tmpfs", fmt.Sprintf("/tmp:size=%s", tmpNorm),
		"--tmpfs", fmt.Sprintf("/var/tmp:size=%s", tmpNorm),
		"--mount", fmt.Sprintf("type=volume,src=%s,dst=/home/dev,size=%s,noatime", homeVolume, homeNorm),
		"--mount", fmt.Sprintf("type=volume,src=%s,dst=/workspace,size=%s,noatime", workVolume, workNorm),
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=%s,readonly", shimHostPath, ShimGuestPath),
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=/run/cohotfs/boot.json,readonly", bootJSONPath),
	)

	if brokerActive {
		args = append(args,
			"--mount", fmt.Sprintf("type=bind,src=%s,dst=/run/cohotfs/profile-ca.crt,readonly", profileCAPath),
			"--env-file", envFile,
		)
	}

	args = append(args, "--privileged=false")
	if authMode == "broker" || authMode == "self" {
		args = append(args, "--allow-suid=true")
	}

	args = append(args, netArg)
	if usesNAT {
		for _, d := range validatedDNS {
			args = append(args, "--host-dns", d)
		}
	}

	args = append(args,
		"--cpus", strconv.Itoa(cpus),
		"--memory", memNorm,
		"--pids-limit", strconv.Itoa(pidsLimit),
		"--entrypoint", ShimGuestPath,
		"-image", imageRef,
		"--",
		"init",
	)
	return args, nil
}

func buildNetFlag(authMode string, spec RunSpec) (string, bool, error) {
	if spec.NetworkCut {
		return "-net=none", false, nil
	}
	switch authMode {
	case "broker":
		l3Sock, err := validateKVOptionPath("l3_sock_path", spec.L3SockPath)
		if err != nil {
			return "", false, err
		}
		return fmt.Sprintf("-net=link,layer=l3,socket=%s", l3Sock), false, nil
	case "self":
		return buildNATFlag(spec.AllowLAN, spec.NATPolicyPath)
	case "none":
		if !spec.AllowNet {
			return "-net=none", false, nil
		}
		return buildNATFlag(spec.AllowLAN, spec.NATPolicyPath)
	default:
		return "", false, fmt.Errorf("unsupported auth_mode %q", authMode)
	}
}

func buildNATFlag(allowLAN bool, natPolicyPath string) (string, bool, error) {
	rawPolicy := strings.TrimSpace(natPolicyPath)
	if allowLAN {
		if rawPolicy != "" {
			policyPath, err := validateNATPolicyPath(rawPolicy)
			if err != nil {
				return "", false, err
			}
			return fmt.Sprintf("-net=nat,policy=%s", policyPath), true, nil
		}
		return "-net=nat", true, nil
	}
	if rawPolicy == "" {
		return "", false, errors.New("nat_policy_path is required when allow_lan is false")
	}
	policyPath, err := validateNATPolicyPath(rawPolicy)
	if err != nil {
		return "", false, err
	}
	return fmt.Sprintf("-net=nat,isolate-lan,policy=%s", policyPath), true, nil
}

func validateNATPolicyPath(raw string) (string, error) {
	p, err := validateKVOptionPath("nat_policy_path", raw)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(filepath.Ext(p)) {
	case ".json", ".yaml", ".yml":
		return p, nil
	default:
		return "", fmt.Errorf("nat_policy_path %q must have .json, .yaml, or .yml extension", raw)
	}
}

func validateFlagValue(field, val string, required bool) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		if required {
			return "", fmt.Errorf("%s is required", field)
		}
		return "", nil
	}
	if trimmed == "--" {
		return "", fmt.Errorf("%s must not be literal \"--\"", field)
	}
	if containsControlChars(trimmed) {
		return "", fmt.Errorf("%s contains disallowed control characters", field)
	}
	return trimmed, nil
}

func validateKVOptionPath(field, val string) (string, error) {
	trimmed, err := validateFlagValue(field, val, true)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(trimmed, ",=\"'") {
		return "", fmt.Errorf("%s must not contain ',', '=', '\"', or '\\''", field)
	}
	return trimmed, nil
}

func validateImageRef(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("image reference is required")
	}
	if strings.HasPrefix(trimmed, "-") || containsControlChars(trimmed) || strings.ContainsAny(trimmed, " \t") {
		return "", fmt.Errorf("invalid image reference %q", raw)
	}
	return trimmed, nil
}

func validateNamedVolume(field, name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%s %q must not start with '-'", field, name)
	}
	if containsControlChars(trimmed) || strings.ContainsAny(trimmed, "/\\,=\"' \t") {
		return "", fmt.Errorf("%s %q must be a plain named volume without path separators, quotes, '=', ',', or whitespace", field, name)
	}
	if strings.HasSuffix(strings.ToLower(trimmed), ".ext4") {
		return "", fmt.Errorf("%s %q must not include .ext4 suffix", field, name)
	}
	return trimmed, nil
}

func validatePortForwardSpec(spec string) (string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return "", errors.New("port-forward spec must not be empty")
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("port-forward spec %q must not start with '-'", spec)
	}
	if containsControlChars(trimmed) || strings.ContainsAny(trimmed, " \t") {
		return "", fmt.Errorf("port-forward spec %q contains disallowed characters", spec)
	}
	return trimmed, nil
}

func validateHostDNSList(entries []string) ([]string, error) {
	var out []string
	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if trimmed == "--" || containsControlChars(trimmed) {
			return nil, fmt.Errorf("invalid host DNS entry %q", raw)
		}
		_, normalized, ok := parseDNSServerEntry(trimmed)
		if !ok {
			return nil, fmt.Errorf("invalid host DNS entry %q (want IP or IP:PORT)", raw)
		}
		out = append(out, normalized)
	}
	return out, nil
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return true
		}
	}
	return false
}

// formatRungvxByteSize formats a positive byte count into a canonical value
// accepted uniformly by rungvx's tmpfs, memory, and ext4lite volume parsers
// (g, m, k, or plain integer bytes; never emitting t/ib/mb/gb suffixes).
func formatRungvxByteSize(n int64) string {
	switch {
	case n > 0 && n%(1<<30) == 0:
		return fmt.Sprintf("%dg", n/(1<<30))
	case n > 0 && n%(1<<20) == 0:
		return fmt.Sprintf("%dm", n/(1<<20))
	case n > 0 && n%(1<<10) == 0:
		return fmt.Sprintf("%dk", n/(1<<10))
	default:
		return strconv.FormatInt(n, 10)
	}
}

// BuildImageInspectArgs builds the arguments for `rungvx image inspect`.
func BuildImageInspectArgs(cacheDir, imageRef string) ([]string, error) {
	dir, err := validateFlagValue("cache_dir", cacheDir, false)
	if err != nil {
		return nil, err
	}
	ref, err := validateImageRef(imageRef)
	if err != nil {
		return nil, err
	}
	args := []string{"image", "inspect"}
	if dir != "" {
		args = append(args, "-cache-dir", dir)
	}
	args = append(args, "--", ref)
	return args, nil
}

// BuildPullArgs builds the arguments for `rungvx pull`.
func BuildPullArgs(cacheDir, imageRef string, hostDNS []string) ([]string, error) {
	dir, err := validateFlagValue("cache_dir", cacheDir, false)
	if err != nil {
		return nil, err
	}
	dnsList, err := validateHostDNSList(hostDNS)
	if err != nil {
		return nil, err
	}
	ref, err := validateImageRef(imageRef)
	if err != nil {
		return nil, err
	}
	args := []string{"pull"}
	if dir != "" {
		args = append(args, "-cache-dir", dir)
	}
	for _, d := range dnsList {
		args = append(args, "--host-dns", d)
	}
	args = append(args, "--", ref)
	return args, nil
}

// BuildExecArgs builds the arguments for `rungvx exec`.
func BuildExecArgs(ctrlSock, user, workdir string, interactive, tty bool, cmd []string) ([]string, error) {
	sock, err := validateFlagValue("control_sock", ctrlSock, true)
	if err != nil {
		return nil, err
	}
	u, err := validateFlagValue("user", user, false)
	if err != nil {
		return nil, err
	}
	w, err := validateFlagValue("workdir", workdir, false)
	if err != nil {
		return nil, err
	}
	if len(cmd) == 0 {
		return nil, errors.New("exec command must not be empty")
	}
	args := []string{"exec", "-S", sock}
	if interactive {
		args = append(args, "-i")
	}
	if tty {
		args = append(args, "-t")
	}
	if u != "" {
		args = append(args, "-u", u)
	}
	if w != "" {
		args = append(args, "-w", w)
	}
	args = append(args, "--")
	args = append(args, cmd...)
	return args, nil
}

// BuildPortForwardArgs builds the arguments for `rungvx port-forward`.
func BuildPortForwardArgs(ctrlSock string, specs []string) ([]string, error) {
	sock, err := validateFlagValue("control_sock", ctrlSock, true)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, errors.New("at least one port-forward spec is required")
	}
	validated := make([]string, 0, len(specs))
	for _, s := range specs {
		v, err := validatePortForwardSpec(s)
		if err != nil {
			return nil, err
		}
		validated = append(validated, v)
	}
	args := []string{"port-forward", "-S", sock, "--"}
	args = append(args, validated...)
	return args, nil
}

// BuildStopArgs builds the arguments for `rungvx stop`.
func BuildStopArgs(ctrlSock string, timeoutSec int) ([]string, error) {
	sock, err := validateFlagValue("control_sock", ctrlSock, true)
	if err != nil {
		return nil, err
	}
	if timeoutSec < 0 {
		return nil, fmt.Errorf("stop timeout must be >= 0, got %d", timeoutSec)
	}
	args := []string{"stop", "-S", sock}
	if timeoutSec > 0 {
		args = append(args, "-t", fmt.Sprintf("%ds", timeoutSec))
	}
	return args, nil
}

// BuildVolumeCompactArgs builds the arguments for `rungvx volume compact`.
func BuildVolumeCompactArgs(volumeDir string, names ...string) ([]string, error) {
	dir, err := validateFlagValue("volume_dir", volumeDir, false)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errors.New("at least one volume name is required")
	}
	validated := make([]string, 0, len(names))
	for _, name := range names {
		v, err := validateNamedVolume("volume", name)
		if err != nil {
			return nil, err
		}
		validated = append(validated, v)
	}
	args := []string{"volume", "compact"}
	if dir != "" {
		args = append(args, "-volume-dir", dir)
	}
	args = append(args, "--")
	args = append(args, validated...)
	return args, nil
}

// BuildVolumeRmArgs builds the arguments for `rungvx volume rm`.
func BuildVolumeRmArgs(volumeDir string, force bool, names ...string) ([]string, error) {
	dir, err := validateFlagValue("volume_dir", volumeDir, false)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errors.New("at least one volume name is required")
	}
	validated := make([]string, 0, len(names))
	for _, name := range names {
		v, err := validateNamedVolume("volume", name)
		if err != nil {
			return nil, err
		}
		validated = append(validated, v)
	}
	args := []string{"volume", "rm"}
	if dir != "" {
		args = append(args, "-volume-dir", dir)
	}
	if force {
		args = append(args, "-f")
	}
	args = append(args, "--")
	args = append(args, validated...)
	return args, nil
}

type imageInspectEntry struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
}

// EnsureImageCached checks whether imageRef is already in cacheDir using
// `rungvx image inspect`. If present, it returns the canonical
// `<repo>@sha256:<hex>` reference without touching the network. If missing,
// it invokes onPullStart (when non-nil), runs `rungvx pull`, and re-runs
// `rungvx image inspect` to resolve the pinned canonical digest reference.
func EnsureImageCached(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error) {
	bin := strings.TrimSpace(rungvxBin)
	if bin == "" {
		return "", errors.New("rungvx binary path is empty")
	}
	ref, err := validateImageRef(imageRef)
	if err != nil {
		return "", err
	}

	inspectArgs, err := BuildImageInspectArgs(cacheDir, ref)
	if err != nil {
		return "", err
	}
	pullArgs, err := BuildPullArgs(cacheDir, ref, hostDNS)
	if err != nil {
		return "", err
	}

	if canonical, err := inspectCachedImage(ctx, bin, inspectArgs, ref); err == nil {
		return canonical, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}

	if onPullStart != nil {
		onPullStart()
	}

	pullCmd := exec.CommandContext(ctx, bin, pullArgs...)
	var pullStderr bytes.Buffer
	pullCmd.Stderr = &pullStderr
	if err := pullCmd.Run(); err != nil {
		detail := strings.TrimSpace(pullStderr.String())
		if detail != "" {
			return "", fmt.Errorf("rungvx pull %s: %w: %s", ref, err, detail)
		}
		return "", fmt.Errorf("rungvx pull %s: %w", ref, err)
	}

	canonical, err := inspectCachedImage(ctx, bin, inspectArgs, ref)
	if err != nil {
		return "", fmt.Errorf("rungvx image inspect after pull (%s): %w", ref, err)
	}
	return canonical, nil
}

func inspectCachedImage(ctx context.Context, rungvxBin string, inspectArgs []string, imageRef string) (string, error) {
	cmd := exec.CommandContext(ctx, rungvxBin, inspectArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("image inspect %s: %w: %s", imageRef, err, detail)
		}
		return "", fmt.Errorf("image inspect %s: %w", imageRef, err)
	}
	return extractCanonicalDigestRef(stdout.Bytes(), imageRef)
}

func extractCanonicalDigestRef(inspectJSON []byte, imageRef string) (string, error) {
	trimmed := bytes.TrimSpace(inspectJSON)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("empty image inspect output for %q", imageRef)
	}

	var entries []imageInspectEntry
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return "", fmt.Errorf("decode image inspect array: %w", err)
		}
	case '{':
		var single imageInspectEntry
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return "", fmt.Errorf("decode image inspect object: %w", err)
		}
		entries = []imageInspectEntry{single}
	default:
		return "", fmt.Errorf("unexpected image inspect JSON for %q", imageRef)
	}
	if len(entries) == 0 {
		return "", fmt.Errorf("image inspect returned no entries for %q", imageRef)
	}

	entry := entries[0]
	wantRepo := stripTagAndDigest(imageRef)
	if wantRepo == "" {
		return "", fmt.Errorf("invalid image reference %q", imageRef)
	}

	if strings.ContainsRune(imageRef, '@') {
		_, pinnedDigest, ok := splitRepoDigest(imageRef)
		if !ok {
			return "", fmt.Errorf("invalid pinned sha256 digest in image reference %q", imageRef)
		}
		for _, rd := range entry.RepoDigests {
			candRepo, candDigest, ok := splitRepoDigest(rd)
			if !ok {
				continue
			}
			if repoMatches(candRepo, wantRepo) && candDigest == pinnedDigest {
				return canonicalizeRepo(candRepo) + "@" + candDigest, nil
			}
		}
		return "", fmt.Errorf("pinned image %q digest %s not found in inspected RepoDigests", imageRef, pinnedDigest)
	}

	for _, rd := range entry.RepoDigests {
		candRepo, candDigest, ok := splitRepoDigest(rd)
		if !ok {
			continue
		}
		if repoMatches(candRepo, wantRepo) {
			return canonicalizeRepo(candRepo) + "@" + candDigest, nil
		}
	}
	return "", fmt.Errorf("image inspect for %q produced no matching sha256 RepoDigest", imageRef)
}

func stripTagAndDigest(ref string) string {
	s := strings.TrimSpace(ref)
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		s = s[:lastColon]
	}
	return s
}

func splitRepoDigest(s string) (repo, digest string, ok bool) {
	idx := strings.IndexByte(s, '@')
	if idx <= 0 {
		return "", "", false
	}
	repo = strings.TrimSpace(s[:idx])
	digest = strings.TrimSpace(s[idx+1:])
	if repo == "" || strings.ContainsRune(repo, '@') {
		return "", "", false
	}
	if !isValidSHA256Digest(digest) {
		return "", "", false
	}
	return repo, digest, true
}

func isValidSHA256Digest(digest string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) {
		return false
	}
	hexPart := digest[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func canonicalizeRepo(repo string) string {
	s := strings.TrimSpace(repo)
	if s == "" {
		return ""
	}
	first, rest, hasSlash := strings.Cut(s, "/")
	if !hasSlash {
		return "docker.io/library/" + s
	}
	isRegistry := first == "localhost" || strings.ContainsAny(first, ".:")
	if !isRegistry {
		return "docker.io/" + s
	}
	host := strings.ToLower(first)
	if host == "index.docker.io" || host == "registry-1.docker.io" {
		host = "docker.io"
	}
	if host == "docker.io" && !strings.ContainsRune(rest, '/') {
		return "docker.io/library/" + rest
	}
	return host + "/" + rest
}

func repoMatches(candidate, want string) bool {
	c := canonicalizeRepo(candidate)
	w := canonicalizeRepo(want)
	return c != "" && c == w
}
