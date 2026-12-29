package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckSecureFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		if err := CheckSecureFile(""); err == nil {
			t.Fatal("expected error for empty path on Windows")
		}
		if err := CheckSecureFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
			t.Fatal("expected error for missing file on Windows")
		}
		return
	}

	makeDir := func(mode os.FileMode) string {
		d := filepath.Join(t.TempDir(), "cfg")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}

	writeSecure := func(dir, name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("test: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("valid_0700_dir_0600_file", func(t *testing.T) {
		dir := makeDir(0o700)
		p := writeSecure(dir, "profiles.yaml", 0o600)
		if err := CheckSecureFile(p); err != nil {
			t.Fatalf("expected valid secure file, got error: %v", err)
		}
	})

	t.Run("valid_0700_dir_0400_file", func(t *testing.T) {
		dir := makeDir(0o700)
		p := writeSecure(dir, "profiles.yaml", 0o400)
		if err := CheckSecureFile(p); err != nil {
			t.Fatalf("expected valid 0400 file, got error: %v", err)
		}
	})

	t.Run("reject_empty_and_missing", func(t *testing.T) {
		if err := CheckSecureFile(""); err == nil {
			t.Fatal("expected error for empty path")
		}
		if err := CheckSecureFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
			t.Fatal("expected error for missing file")
		}
	})

	t.Run("reject_insecure_file_modes", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o601, 0o777} {
			dir := makeDir(0o700)
			p := writeSecure(dir, "profiles.yaml", mode)
			if err := CheckSecureFile(p); err == nil {
				t.Errorf("expected error for file mode %04o", mode)
			}
		}
	})

	t.Run("reject_insecure_parent_dir_modes", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o750, 0o705, 0o711, 0o770} {
			dir := makeDir(mode)
			p := writeSecure(dir, "profiles.yaml", 0o600)
			if err := CheckSecureFile(p); err == nil {
				t.Errorf("expected error for parent dir mode %04o", mode)
			}
		}
	})

	t.Run("reject_file_symlink", func(t *testing.T) {
		dir := makeDir(0o700)
		realPath := writeSecure(dir, "real.yaml", 0o600)
		linkPath := filepath.Join(dir, "link.yaml")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if err := CheckSecureFile(linkPath); err == nil {
			t.Fatal("expected error for symlink file")
		}
	})

	t.Run("reject_parent_dir_symlink", func(t *testing.T) {
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeSecure(realDir, "profiles.yaml", 0o600)
		linkDir := filepath.Join(base, "linkdir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		if err := CheckSecureFile(filepath.Join(linkDir, "profiles.yaml")); err == nil {
			t.Fatal("expected error when parent directory is a symlink")
		}
	})

	t.Run("reject_directory_target", func(t *testing.T) {
		dir := makeDir(0o700)
		sub := filepath.Join(dir, "subdir")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := CheckSecureFile(sub); err == nil {
			t.Fatal("expected error when target is a directory")
		}
	})

	t.Run("read_secure_file_fd_bounded", func(t *testing.T) {
		dir := makeDir(0o700)
		p := writeSecure(dir, "profiles.yaml", 0o600)
		data, err := ReadSecureFile(p, 1024)
		if err != nil {
			t.Fatalf("ReadSecureFile valid failed: %v", err)
		}
		if string(data) != "test: true\n" {
			t.Fatalf("ReadSecureFile data = %q, want %q", string(data), "test: true\n")
		}
		if _, err := ReadSecureFile(p, 4); err == nil {
			t.Fatal("ReadSecureFile should reject file exceeding maxBytes")
		}
		if _, err := ReadSecureFile(p, -1); err == nil {
			t.Fatal("ReadSecureFile should reject negative maxBytes")
		}
		linkPath := filepath.Join(dir, "link.yaml")
		if err := os.Symlink(p, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSecureFile(linkPath, 1024); err == nil {
			t.Fatal("ReadSecureFile should reject symlink")
		}
	})
}

func TestNormalizeHostKey(t *testing.T) {
	valid := []string{
		"github.com",
		"api.github.com",
		"api.anthropic.com",
		"npm.internal.local",
		"a-b.c0.example.com",
		"app0x1.internal.local",
		"localhost",
		"x.io",
	}
	for _, h := range valid {
		got, err := NormalizeHostKey(h)
		if err != nil {
			t.Errorf("NormalizeHostKey(%q) unexpected error: %v", h, err)
		}
		if got != h {
			t.Errorf("NormalizeHostKey(%q) = %q, want %q", h, got, h)
		}
	}

	invalid := []string{
		"",
		"github.com:443",
		"github.com:",
		":443",
		"*.github.com",
		"github.*",
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"::1",
		"[::1]",
		"0177.0.0.1",
		"127.1",
		"2130706433",
		"0x7f000001",
		"127.0.0.0x1",
		"0x7f.0.0.1",
		"0x7f.0x0.0x0.0x1",
		"0x0a000001",
		"github.com.",
		".github.com",
		"api..github.com",
		"GitHub.com",
		"API.GITHUB.COM",
		" github.com",
		"github.com ",
		"github.com\n",
		"github.com\t",
		"-bad.example.com",
		"bad-.example.com",
		"bad_host.example.com",
		"host/path",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com",
	}
	for _, h := range invalid {
		if got, err := NormalizeHostKey(h); err == nil {
			t.Errorf("NormalizeHostKey(%q) succeeded with %q, want error", h, got)
		}
	}
}

func TestParseProfilesAndDefaults(t *testing.T) {
	const sampleYAML = `
default_profile: personal

profiles:
  work:
    git:
      name: "work-dev"
      email: "dev@company.local"
      sign_commits: false
      ssh_agent_pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
    policy:
      allowed_repos: ["myorg/backend", "myorg/sdk"]
      allow_push_refs: ["refs/heads/work/**", "refs/heads/feat/**"]
      deny_push_refs: ["refs/heads/main", "refs/heads/release/**", "refs/tags/**"]
      deny_delete_refs: true
      allow_broad_oauth: false
    hosts:
      github.com:
        slot: gh_git
        auth_type: basic
        basic_username: "x-access-token"
        credential_cmd: ["cohotfs-ghapp-token", "--profile", "work"]
        cache_ttl: 300s
        allow_lfs: true
        inject:
          git_credential: true
      api.github.com:
        slot: gh_api
        auth_type: bearer
        accept_schemes: ["Bearer", "token"]
        credential_cmd: ["cohotfs-ghapp-token", "--profile", "work"]
        inject:
          env: "GH_TOKEN"
          gh_host: "github.com"
          gh_user: "work-dev"
        api_policy:
          mode: allowlist
          allow:
            - "GET /user"
            - "GET /repos/{allowed_repo}"
            - "GET /repos/{allowed_repo}/**"
            - "POST /repos/{allowed_repo}/pulls"
            - "POST /repos/{allowed_repo}/issues/*/comments"
      api.anthropic.com:
        slot: anthropic
        auth_type: header
        header_name: "x-api-key"
        credential_cmd: ["secret-get", "anthropic-work"]
        inject:
          env: "ANTHROPIC_API_KEY"
        api_policy:
          mode: allowlist
          allow:
            - "POST /v1/messages"
            - "POST /v1/messages/count_tokens"
            - "GET /v1/models"
        limits:
          rpm: 60
          daily_requests: 2000
      npm.internal.local:
        slot: npm_corp
        auth_type: bearer
        allow_private_ip: true
        allow_encoded_scoped_pkg: true
        credential_cmd: ["secret-get", "npm-work"]
        inject:
          npmrc_registry: "https://npm.internal.local/"
        api_policy:
          mode: allowlist
          allow:
            - "GET /**"
            - "HEAD /**"

  personal:
    git:
      name: "me"
      email: "me@personal.local"
      sign_rpm: 15
    policy:
      allowed_repos: ["myuser/*"]
      allow_push_refs: ["refs/heads/**"]
      deny_push_refs: ["refs/heads/main", "refs/tags/**"]
      deny_delete_refs: true
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: ["gh", "auth", "token"]
        api_policy:
          mode: allowlist
          allow:
            - "GET /user"
          graphql: readonly
`

	cfg, err := ParseProfiles([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("ParseProfiles valid sample failed: %v", err)
	}
	if cfg.DefaultProfile != "personal" {
		t.Fatalf("DefaultProfile = %q, want personal", cfg.DefaultProfile)
	}

	work := cfg.Profiles["work"]
	if work.Git.SignRPM != 20 {
		t.Errorf("work.Git.SignRPM = %d, want default 20", work.Git.SignRPM)
	}
	gh := work.Hosts["github.com"]
	if gh.CacheTTL != 300*time.Second {
		t.Errorf("github.com CacheTTL = %s, want 300s", gh.CacheTTL)
	}
	if gh.GitReceiveMaxBytes != 256<<20 {
		t.Errorf("github.com GitReceiveMaxBytes = %d, want %d", gh.GitReceiveMaxBytes, int64(256<<20))
	}
	ghAPI := work.Hosts["api.github.com"]
	if ghAPI.CacheTTL != 60*time.Second {
		t.Errorf("api.github.com CacheTTL = %s, want default 60s", ghAPI.CacheTTL)
	}
	if ghAPI.APIPolicy == nil || ghAPI.APIPolicy.GraphQL != "deny" {
		t.Errorf("api.github.com graphql = %+v, want default 'deny'", ghAPI.APIPolicy)
	}
	npm := work.Hosts["npm.internal.local"]
	if !slices.Equal(npm.AcceptSchemes, []string{"Bearer"}) {
		t.Errorf("npm AcceptSchemes = %v, want default [Bearer]", npm.AcceptSchemes)
	}
	if !npm.AllowPrivateIP || !npm.AllowEncodedScopedPkg {
		t.Errorf("npm flags AllowPrivateIP=%v AllowEncodedScopedPkg=%v, want both true", npm.AllowPrivateIP, npm.AllowEncodedScopedPkg)
	}

	personal := cfg.Profiles["personal"]
	if personal.Git.SignRPM != 15 {
		t.Errorf("personal.Git.SignRPM = %d, want 15", personal.Git.SignRPM)
	}
	if personal.Hosts["api.github.com"].APIPolicy.GraphQL != "readonly" {
		t.Errorf("personal api.github.com graphql = %q, want readonly", personal.Hosts["api.github.com"].APIPolicy.GraphQL)
	}

	// Verify LoadProfiles integrates CheckSecureFile.
	if runtime.GOOS != "windows" {
		dir := filepath.Join(t.TempDir(), "cfg")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "profiles.yaml")
		if err := os.WriteFile(p, []byte(sampleYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadProfiles(p); err != nil {
			t.Fatalf("LoadProfiles secure file failed: %v", err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadProfiles(p); err == nil {
			t.Fatal("LoadProfiles should reject 0644 file")
		}
	}

	badCases := []struct {
		name string
		yaml string
	}{
		{
			name: "empty",
			yaml: "   \n",
		},
		{
			name: "unknown_field",
			yaml: `
profiles:
  p:
    extra_unknown: true
`,
		},
		{
			name: "missing_default_profile",
			yaml: `
default_profile: nonexistent
profiles:
  p: {}
`,
		},
		{
			name: "host_with_port",
			yaml: `
profiles:
  p:
    hosts:
      "github.com:443":
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "host_wildcard",
			yaml: `
profiles:
  p:
    hosts:
      "*.github.com":
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "host_ip_literal",
			yaml: `
profiles:
  p:
    hosts:
      "127.0.0.1":
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "host_trailing_dot",
			yaml: `
profiles:
  p:
    hosts:
      "github.com.":
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "host_uppercase",
			yaml: `
profiles:
  p:
    hosts:
      "GitHub.com":
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "non_git_missing_api_policy",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: ["cmd"]
`,
		},
		{
			name: "bad_auth_type",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: oauth2
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "missing_credential_cmd",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "bad_graphql_mode",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
          graphql: allow
`,
		},
		{
			name: "duplicate_slot",
			yaml: `
profiles:
  p:
    hosts:
      github.com:
        slot: shared
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
      api.github.com:
        slot: shared
        auth_type: bearer
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "basic_missing_username",
			yaml: `
profiles:
  p:
    hosts:
      github.com:
        slot: gh
        auth_type: basic
        credential_cmd: ["cmd"]
        inject:
          git_credential: true
`,
		},
		{
			name: "header_missing_header_name",
			yaml: `
profiles:
  p:
    hosts:
      api.anthropic.com:
        slot: anth
        auth_type: header
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "negative_cache_ttl",
			yaml: `
profiles:
  p:
    hosts:
      github.com:
        slot: gh
        auth_type: basic
        basic_username: x
        credential_cmd: ["cmd"]
        cache_ttl: -5s
        inject:
          git_credential: true
`,
		},
		{
			name: "profile_name_traversal",
			yaml: `
profiles:
  "../escape": {}
`,
		},
		{
			name: "trailing_yaml_doc",
			yaml: `
profiles:
  p: {}
---
profiles:
  q: {}
`,
		},
		{
			name: "sign_commits_missing_name",
			yaml: `
profiles:
  p:
    git:
      email: "dev@example.com"
      sign_commits: true
      ssh_agent_pubkey: "ssh-ed25519 AAAAC3Test"
`,
		},
		{
			name: "sign_commits_missing_email",
			yaml: `
profiles:
  p:
    git:
      name: "dev"
      sign_commits: true
      ssh_agent_pubkey: "ssh-ed25519 AAAAC3Test"
`,
		},
		{
			name: "sign_commits_missing_key_backend",
			yaml: `
profiles:
  p:
    git:
      name: "dev"
      email: "dev@example.com"
      sign_commits: true
`,
		},
		{
			name: "forbidden_header_host",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Host"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_transfer_encoding",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Transfer-Encoding"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_content_length",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "content-length"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_connection",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Connection"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_upgrade",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Upgrade"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_te",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "TE"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_proxy_connection",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Proxy-Connection"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "forbidden_header_keep_alive",
			yaml: `
profiles:
  p:
    hosts:
      api.example.com:
        slot: api
        auth_type: header
        header_name: "Keep-Alive"
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "npmrc_registry_http_rejected",
			yaml: `
profiles:
  p:
    hosts:
      npm.internal.local:
        slot: npm
        auth_type: bearer
        credential_cmd: ["cmd"]
        inject:
          npmrc_registry: "http://npm.internal.local/"
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "npmrc_registry_userinfo_rejected",
			yaml: `
profiles:
  p:
    hosts:
      npm.internal.local:
        slot: npm
        auth_type: bearer
        credential_cmd: ["cmd"]
        inject:
          npmrc_registry: "https://user:pass@npm.internal.local/"
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "npmrc_registry_query_rejected",
			yaml: `
profiles:
  p:
    hosts:
      npm.internal.local:
        slot: npm
        auth_type: bearer
        credential_cmd: ["cmd"]
        inject:
          npmrc_registry: "https://npm.internal.local/?foo=bar"
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "npmrc_registry_fragment_rejected",
			yaml: `
profiles:
  p:
    hosts:
      npm.internal.local:
        slot: npm
        auth_type: bearer
        credential_cmd: ["cmd"]
        inject:
          npmrc_registry: "https://npm.internal.local/#sec"
        api_policy:
          mode: allowlist
`,
		},
		{
			name: "explicit_graphql_rule_when_graphql_unset",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
          allow:
            - "POST /graphql"
`,
		},
		{
			name: "explicit_api_graphql_rule_when_graphql_deny",
			yaml: `
profiles:
  p:
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: ["cmd"]
        api_policy:
          mode: allowlist
          allow:
            - "POST /api/graphql/"
          graphql: deny
`,
		},
	}

	// Verify sign_commits: true succeeds when name, email, and key backend are provided.
	validSignYAML := `
profiles:
  signed:
    git:
      name: "work-dev"
      email: "dev@company.local"
      sign_commits: true
      signing_key_cmd: ["secret-key-get", "work"]
`
	if _, err := ParseProfiles([]byte(validSignYAML)); err != nil {
		t.Fatalf("ParseProfiles valid sign_commits with signing_key_cmd failed: %v", err)
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseProfiles([]byte(tc.yaml)); err == nil {
				t.Errorf("ParseProfiles(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestParseTargets(t *testing.T) {
	const validTargets = `
default_target: local
targets:
  remote-dev:
    ssh_host: "devbox"
    cohotfs_bin: "~/.local/bin/cohotfs"
    rungvx_bin: "~/.local/bin/rungvx"
    dns_servers: ["1.1.1.1", "8.8.8.8"]
    defaults:
      cpus: 4
      memory: "8g"
      pids_limit: 4096
      home_size: "8g"
      work_size: "32g"
      root_max_blocks: "8g"
      tmp_size: "1g"
`
	cfg, err := ParseTargets([]byte(validTargets))
	if err != nil {
		t.Fatalf("ParseTargets valid failed: %v", err)
	}
	if cfg.DefaultTarget != "local" {
		t.Errorf("DefaultTarget = %q, want local", cfg.DefaultTarget)
	}
	rd, ok := cfg.Targets["remote-dev"]
	if !ok {
		t.Fatal("missing remote-dev target")
	}
	if rd.SSHHost != "devbox" || rd.Defaults.CPUs != 4 || rd.Defaults.PidsLimit != 4096 {
		t.Errorf("unexpected target config: %+v", rd)
	}

	// Verify boundary valid sizes (memory 6m/8gib, home_size 16mib, work_size 64t, plain integer bytes).
	const boundaryTargets = `
targets:
  edge:
    ssh_host: "edgebox"
    defaults:
      memory: "8gib"
      home_size: "16mib"
      work_size: "64t"
      root_max_blocks: "512kib"
      tmp_size: "4096"
  local:
    cohotfs_bin: 'C:\Program Files\cohotfs\cohotfs.exe'
    rungvx_bin: 'C:\tools\rungvx.exe'
    defaults:
      memory: "6m"
      home_size: "16m"
      work_size: "32gb"
      tmp_size: "4096b"
`
	if _, err := ParseTargets([]byte(boundaryTargets)); err != nil {
		t.Fatalf("ParseTargets boundary/multi-letter/local-windows valid config failed: %v", err)
	}

	// Verify LoadTargets enforces file/directory permissions and symlink checks.
	if runtime.GOOS != "windows" {
		dir := filepath.Join(t.TempDir(), "cfg")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "targets.yaml")
		if err := os.WriteFile(p, []byte(validTargets), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTargets(p); err != nil {
			t.Fatalf("LoadTargets secure file failed: %v", err)
		}
		linkPath := filepath.Join(dir, "targets-link.yaml")
		if err := os.Symlink(p, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTargets(linkPath); err == nil {
			t.Fatal("LoadTargets should reject symlink")
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTargets(p); err == nil {
			t.Fatal("LoadTargets should reject 0644 file")
		}
	}

	badTargets := []struct {
		name string
		yaml string
	}{
		{"unknown_field", "default_target: local\nunknown: 1\n"},
		{"missing_default_target", "default_target: ghost\ntargets: {}\n"},
		{"missing_ssh_host", "targets:\n  remote:\n    defaults:\n      cpus: 2\n"},
		{"ssh_flag_injection", "targets:\n  remote:\n    ssh_host: \"-oProxyCommand=evil\"\n"},
		{"ssh_shell_metachar", "targets:\n  remote:\n    ssh_host: \"devbox;id\"\n"},
		{"ssh_backtick_injection", "targets:\n  remote:\n    ssh_host: \"devbox`id`\"\n"},
		{"cohotfs_bin_traversal", "targets:\n  remote:\n    ssh_host: \"box\"\n    cohotfs_bin: \"~/../evil/cohotfs\"\n"},
		{"cohotfs_bin_metachar", "targets:\n  remote:\n    ssh_host: \"box\"\n    cohotfs_bin: \"/usr/bin/cohotfs;id\"\n"},
		{"rungvx_bin_traversal", "targets:\n  remote:\n    ssh_host: \"box\"\n    rungvx_bin: \"/usr/../bin/rungvx\"\n"},
		{"rungvx_bin_metachar", "targets:\n  remote:\n    ssh_host: \"box\"\n    rungvx_bin: \"rungvx$(id)\"\n"},
		{"bad_dns_ip", "targets:\n  remote:\n    ssh_host: \"box\"\n    dns_servers: [\"not-an-ip\"]\n"},
		{"negative_cpus", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      cpus: -1\n"},
		{"memory_below_6m", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      memory: \"5m\"\n"},
		{"memory_unknown_unit", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      memory: \"8gbb\"\n"},
		{"home_size_not_16m_multiple", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      home_size: \"10m\"\n"},
		{"work_size_exceeds_64t", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      work_size: \"65t\"\n"},
		{"root_max_blocks_zero", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      root_max_blocks: \"0g\"\n"},
		{"tmp_size_zero", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      tmp_size: \"0\"\n"},
		{"tmp_size_bad_unit", "targets:\n  remote:\n    ssh_host: \"box\"\n    defaults:\n      tmp_size: \"1024x\"\n"},
		{"target_name_leading_dash", "targets:\n  \"-evil\":\n    ssh_host: \"box\"\n"},
		{"remote_windows_rungvx_rejected", "targets:\n  remote:\n    ssh_host: \"box\"\n    rungvx_bin: 'C:\\tools\\rungvx.exe'\n"},
		{"local_traversal_rungvx_rejected", "targets:\n  local:\n    rungvx_bin: 'C:\\tools\\..\\evil\\rungvx.exe'\n"},
	}
	for _, tc := range badTargets {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseTargets([]byte(tc.yaml)); err == nil {
				t.Errorf("ParseTargets(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestValidateSSHHostAndRemoteBinPath(t *testing.T) {
	validHosts := []string{
		"devbox",
		"prod-node_02.internal",
		"dev.example.com",
		"dev@devbox.example.com",
		"alice_2@192.0.2.10",
		"192.0.2.10",
		"::1",
		"2001:db8::1",
		"[::1]",
		"[2001:db8::1]",
		"dev@[2001:db8::1]",
		"dev@2001:db8::1",
	}
	for _, h := range validHosts {
		if err := ValidateSSHHost(h); err != nil {
			t.Errorf("ValidateSSHHost(%q) unexpected error: %v", h, err)
		}
	}

	invalidHosts := []string{
		"",
		"-oProxyCommand=evil",
		"user@-oProxyCommand=evil",
		" devbox",
		"devbox ",
		"dev box",
		"devbox\t1",
		"devbox\n1",
		"devbox\x001",
		"devbox\x7f",
		"devbox\u00e9",
		"box;id",
		"box|id",
		"box&id",
		"box$HOME",
		"box`id`",
		"box(x)",
		"box)x",
		"box<in",
		"box>out",
		"box\\x",
		"box'x",
		`box"x`,
		"box{x}",
		"box*",
		"box?",
		"box!",
		"~box",
		"box#comment",
		"box[0-9]",
		"[192.0.2.1]",
		"@host",
		"user@",
		"[user]@host",
		strings.Repeat("b", 254),
	}
	for _, h := range invalidHosts {
		if err := ValidateSSHHost(h); err == nil {
			t.Errorf("ValidateSSHHost(%q) succeeded, want error", h)
		}
	}

	validBins := []string{
		"rungvx",
		"cohotfs",
		"~/.local/bin/rungvx",
		"~/.local/bin/cohotfs-v2+rc1",
		"/usr/local/bin/cohotfs_2.0",
		"/opt/bin/rungvx",
		"./bin/rungvx",
	}
	for _, b := range validBins {
		if err := ValidateRemoteBinPath(b); err != nil {
			t.Errorf("ValidateRemoteBinPath(%q) unexpected error: %v", b, err)
		}
	}

	invalidBins := []string{
		"",
		"-rungvx",
		"~",
		"~/",
		"~other/bin/rungvx",
		"~//bin/rungvx",
		".",
		"..",
		"../rungvx",
		"~/../evil/rungvx",
		"/usr/../bin/rungvx",
		"foo\\..\\bar",
		"C:\\bin\\rungvx.exe",
		"/usr//bin/rungvx",
		"/usr/bin/",
		"rungvx with space",
		" rungvx",
		"rungvx\t",
		"rungvx\n",
		"rungvx\x00",
		"rungvx\x7f",
		"rungvx\u00e9",
		"rungvx;id",
		"rungvx|id",
		"rungvx&id",
		"rungvx$HOME",
		"rungvx`id`",
		"rungvx(x)",
		"rungvx<in",
		"rungvx>out",
		"rungvx'x",
		`rungvx"x`,
		"rungvx{x}",
		"rungvx*",
		"rungvx?",
		"rungvx!",
		"rungvx#comment",
		"rungvx=1",
		strings.Repeat("b", 513),
	}
	for _, b := range invalidBins {
		if err := ValidateRemoteBinPath(b); err == nil {
			t.Errorf("ValidateRemoteBinPath(%q) succeeded, want error", b)
		}
	}
}

func TestValidateSafeNameLocalBinPathAndCanonicalByteSizes(t *testing.T) {
	for _, good := range []string{"work", "0prod", "My_Profile-2.0", "remote-dev"} {
		if err := ValidateSafeName(good); err != nil {
			t.Errorf("ValidateSafeName(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "-leading", ".hidden", "_under", "bad name", "bad/name", strings.Repeat("b", 65)} {
		if err := ValidateSafeName(bad); err == nil {
			t.Errorf("ValidateSafeName(%q) succeeded, want error", bad)
		}
	}

	for _, good := range []string{
		"rungvx",
		"rungvx.exe",
		"~/.local/bin/rungvx",
		"/usr/local/bin/rungvx",
		`C:\tools\rungvx.exe`,
		`C:\Program Files\Cohotfs\rungvx.exe`,
		`~\AppData\Local\cohotfs\bin\rungvx.exe`,
	} {
		if err := ValidateLocalBinPath(good); err != nil {
			t.Errorf("ValidateLocalBinPath(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"   ",
		"-rungvx",
		" rungvx",
		"rungvx ",
		".",
		"~",
		"~/",
		`~\`,
		"~other/rungvx",
		"../evil/rungvx",
		"~/../evil/rungvx",
		`C:\tools\..\evil\rungvx.exe`,
		"/usr/bin/",
		`C:\tools\`,
		"rungvx\x00bad",
		"rungvx\nbad",
		"rungvx\x7fbad",
		strings.Repeat("b", 513),
	} {
		if err := ValidateLocalBinPath(bad); err == nil {
			t.Errorf("ValidateLocalBinPath(%q) succeeded, want error", bad)
		}
	}

	if got, err := ParseByteSize("8gib"); err != nil || got != 8<<30 {
		t.Fatalf("ParseByteSize(8gib) = (%d, %v), want %d", got, err, int64(8<<30))
	}
	if got, err := ValidateExt4Size("home_size", "16mib"); err != nil || got != 16<<20 {
		t.Fatalf("ValidateExt4Size(16mib) = (%d, %v), want %d", got, err, int64(16<<20))
	}
	if _, err := ValidateExt4Size("home_size", "10mib"); err == nil {
		t.Fatal("ValidateExt4Size(10mib) unexpectedly succeeded")
	}

	base := AllowLANBaseNATPolicy()
	if base == nil || base.Egress.Default != "allow" || base.Ingress.Default != "deny" || len(base.Ingress.Rules) != 1 || base.Ingress.Rules[0].CIDR != "127.0.0.1/32" {
		t.Fatalf("unexpected AllowLANBaseNATPolicy: %+v", base)
	}
}

func TestProfileDomainsAndCAGenerationHash(t *testing.T) {
	p1 := Profile{
		Hosts: map[string]HostConfig{
			"api.github.com":    {},
			"github.com":        {},
			"api.anthropic.com": {},
		},
	}
	p2 := Profile{
		Hosts: map[string]HostConfig{
			"github.com":        {},
			"api.anthropic.com": {},
			"api.github.com":    {},
		},
	}

	got := ProfileDomains(p1)
	want := []string{"api.anthropic.com", "api.github.com", "github.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("ProfileDomains = %v, want %v", got, want)
	}

	h1 := CAGenerationHash(p1)
	h2 := CAGenerationHash(p2)
	if len(h1) != 8 {
		t.Fatalf("CAGenerationHash len = %d (%q), want 8", len(h1), h1)
	}
	if h1 != h2 {
		t.Fatalf("CAGenerationHash not deterministic: %q != %q", h1, h2)
	}

	// Independent oracle check.
	sum := sha256.Sum256([]byte(strings.Join(want, "\n")))
	wantHash := hex.EncodeToString(sum[:4])
	if h1 != wantHash {
		t.Fatalf("CAGenerationHash = %q, oracle want %q", h1, wantHash)
	}

	p3 := Profile{
		Hosts: map[string]HostConfig{
			"github.com":     {},
			"api.github.com": {},
		},
	}
	if CAGenerationHash(p3) == h1 {
		t.Fatal("CAGenerationHash should change when domain set changes")
	}
}

func TestMatchRepoAndMatchRef(t *testing.T) {
	repoCases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"myorg/backend", "myorg/backend", true},
		{"myorg/backend", "MyOrg/Backend", true},
		{"MyOrg/Backend", "myorg/backend", true},
		{"myorg/backend", "myorg/backend2", false},
		{"myorg/*", "myorg/sdk", true},
		{"myorg/*", "MYORG/SDK", true},
		{"myorg/*", "myorg/a/b", false},
		{"myorg/*", "myorg/", false},
		{"myorg/**", "myorg/sdk", true},
		{"myorg/**", "myorg/team/sdk", true},
		{"myorg/**", "myorg", false},
		{"myorg/app-*", "myorg/app-api", true},
		{"myorg/app-*", "myorg/app-api/sub", false},
		{"**", "noslash", false},
		{"myorg/*", "myorg/..", false},
		{"myorg/*", "myorg/.", false},
		{"myorg/*", "myorg/repo?foo=bar", false},
		{"myorg/*", "myorg/repo#frag", false},
		{"myorg/*", "myorg/repo;evil", false},
		{"myorg/*", "myorg/user@repo", false},
		{"myorg/**", "myorg/repo%20x", false},
		{"", "myorg/backend", false},
	}
	for _, tc := range repoCases {
		if got := MatchRepo(tc.pattern, tc.target); got != tc.want {
			t.Errorf("MatchRepo(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}

	refCases := []struct {
		pattern string
		ref     string
		want    bool
	}{
		{"refs/heads/main", "refs/heads/main", true},
		{"refs/heads/main", "refs/heads/MAIN", false},
		{"refs/heads/work/**", "refs/heads/work/feat", true},
		{"refs/heads/work/**", "refs/heads/work/a/b/c", true},
		{"refs/heads/work/**", "refs/heads/work", false},
		{"refs/heads/work/**", "refs/heads/work/", false},
		{"refs/heads/work/**", "refs/heads/WORK/feat", false},
		{"refs/heads/work/*", "refs/heads/work/feat", true},
		{"refs/heads/work/*", "refs/heads/work/a/b", false},
		{"refs/heads/a/**/b", "refs/heads/a/b", true},
		{"refs/heads/a/**/b", "refs/heads/a/x/b", true},
		{"refs/heads/a/**/b", "refs/heads/a/x/y/b", true},
		{"refs/heads/a/**/b", "refs/heads/a/xb", false},
		{"refs/heads/**", "refs/tags/v1", false},
	}
	for _, tc := range refCases {
		if got := MatchRef(tc.pattern, tc.ref); got != tc.want {
			t.Errorf("MatchRef(%q, %q) = %v, want %v", tc.pattern, tc.ref, got, tc.want)
		}
	}

	// ReDoS resilience check: must complete rapidly in linear-time NFA simulation.
	evilPat := "refs/heads/" + strings.Repeat("a*", 20) + "b"
	evilRef := "refs/heads/" + strings.Repeat("a", 60) + "c"
	if MatchRef(evilPat, evilRef) {
		t.Fatal("adversarial pattern unexpectedly matched")
	}
}

func TestIsRepoAllowedAndIsPushRefAllowed(t *testing.T) {
	empty := EffectivePolicy{}
	if IsRepoAllowed(empty, "myorg/backend") {
		t.Error("empty policy must deny all repos")
	}
	if IsPushRefAllowed(empty, "refs/heads/work/feat") {
		t.Error("empty policy must deny all push refs")
	}

	eff := EffectivePolicy{
		AllowedRepos:   []string{"myorg/backend", "myuser/*"},
		AllowPushRefs:  []string{"refs/heads/**", "refs/tags/dev-*"},
		DenyPushRefs:   []string{"refs/heads/main", "refs/heads/release/**", "refs/tags/dev-blocked"},
		DenyDeleteRefs: true,
	}

	if !IsRepoAllowed(eff, "MyOrg/Backend") {
		t.Error("expected case-insensitive repo allow")
	}
	if !IsRepoAllowed(eff, "myuser/tool") {
		t.Error("expected wildcard repo allow")
	}
	if IsRepoAllowed(eff, "otherorg/backend") {
		t.Error("expected disallowed org to be denied")
	}

	if !IsPushRefAllowed(eff, "refs/heads/work/feat-1") {
		t.Error("expected refs/heads/work/feat-1 allowed")
	}
	if IsPushRefAllowed(eff, "refs/heads/main") {
		t.Error("deny_push_refs must override allow_push_refs for main")
	}
	if IsPushRefAllowed(eff, "refs/heads/release/v1.0") {
		t.Error("deny_push_refs must override allow_push_refs for release/**")
	}
	if !IsPushRefAllowed(eff, "refs/tags/dev-1") {
		t.Error("explicit non-heads tag pattern should allow non-denied tag")
	}
	if IsPushRefAllowed(eff, "refs/tags/dev-blocked") {
		t.Error("deny_push_refs must override explicit tag allow")
	}
	if IsPushRefAllowed(eff, "refs/heads/bad..ref") {
		t.Error("invalid git ref format must be denied")
	}
	if IsPushRefAllowed(eff, "refs/heads/foo.lock") {
		t.Error(".lock ref must be denied")
	}

	// Broad wildcard allow_push_refs must NOT implicitly allow non-refs/heads/ refs.
	broadEff := EffectivePolicy{
		AllowPushRefs: []string{"refs/**", "**"},
	}
	if !IsPushRefAllowed(broadEff, "refs/heads/feature") {
		t.Error("broad allow should still permit refs/heads/*")
	}
	if IsPushRefAllowed(broadEff, "refs/tags/v1.0") {
		t.Error("non-refs/heads/ must be denied unless explicitly allowed")
	}
	if IsPushRefAllowed(broadEff, "refs/notes/commits") {
		t.Error("refs/notes/* must be denied unless explicitly allowed")
	}
}

func TestMergeEffectivePolicy(t *testing.T) {
	prof := RepoPolicy{
		AllowedRepos:   []string{"myorg/*", "partner/shared"},
		AllowPushRefs:  []string{"refs/heads/work/**", "refs/heads/feat/*"},
		DenyPushRefs:   []string{"refs/heads/main", "refs/heads/work/protected/**", "refs/tags/**"},
		DenyDeleteRefs: true,
	}

	t.Run("inherit_profile_defaults", func(t *testing.T) {
		eff, err := MergeEffectivePolicy(prof, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(eff.AllowedRepos, prof.AllowedRepos) ||
			!slices.Equal(eff.AllowPushRefs, prof.AllowPushRefs) ||
			!slices.Equal(eff.DenyPushRefs, prof.DenyPushRefs) ||
			!eff.DenyDeleteRefs {
			t.Fatalf("inherited policy mismatch: %+v", eff)
		}
	})

	t.Run("valid_narrowing", func(t *testing.T) {
		eff, err := MergeEffectivePolicy(
			prof,
			[]string{"MYORG/Backend", "myorg/app-*"},
			[]string{"refs/heads/work/team/**", "refs/heads/feat/ui-*"},
		)
		if err != nil {
			t.Fatalf("valid narrowing failed: %v", err)
		}
		if !IsRepoAllowed(eff, "myorg/backend") || !IsRepoAllowed(eff, "myorg/app-web") {
			t.Errorf("expected narrowed repos allowed: %+v", eff.AllowedRepos)
		}
		if IsRepoAllowed(eff, "partner/shared") {
			t.Error("narrowed policy should not allow omitted partner/shared")
		}
		if !IsPushRefAllowed(eff, "refs/heads/work/team/x/y") || !IsPushRefAllowed(eff, "refs/heads/feat/ui-btn") {
			t.Error("expected narrowed push refs allowed")
		}
		if IsPushRefAllowed(eff, "refs/heads/work/other") {
			t.Error("narrowed push refs should reject work/other")
		}
		if !eff.DenyDeleteRefs || !slices.Equal(eff.DenyPushRefs, prof.DenyPushRefs) {
			t.Error("deny rules must remain intact")
		}
	})

	wideningCases := []struct {
		name  string
		prof  RepoPolicy
		repos []string
		push  []string
	}{
		{
			name:  "repo_outside_org",
			prof:  prof,
			repos: []string{"evilorg/repo"},
		},
		{
			name:  "repo_widen_single_star_to_double_star",
			prof:  prof,
			repos: []string{"myorg/**"},
		},
		{
			name:  "repo_widen_concrete_to_star",
			prof:  RepoPolicy{AllowedRepos: []string{"myorg/backend"}},
			repos: []string{"myorg/*"},
		},
		{
			name:  "repo_empty_profile",
			prof:  RepoPolicy{},
			repos: []string{"myorg/backend"},
		},
		{
			name: "push_widen_single_star_to_double_star",
			prof: prof,
			push: []string{"refs/heads/feat/**"},
		},
		{
			name: "push_widen_beyond_work",
			prof: prof,
			push: []string{"refs/heads/**"},
		},
		{
			name: "push_violate_deny_concrete",
			prof: RepoPolicy{
				AllowPushRefs: []string{"refs/heads/**"},
				DenyPushRefs:  []string{"refs/heads/main"},
			},
			push: []string{"refs/heads/main"},
		},
		{
			name: "push_violate_deny_subtree",
			prof: prof,
			push: []string{"refs/heads/work/protected/sub"},
		},
		{
			name: "push_violate_deny_glob",
			prof: prof,
			push: []string{"refs/heads/work/protected/**"},
		},
		{
			name: "push_non_heads_under_broad_refs_wildcard",
			prof: RepoPolicy{
				AllowPushRefs: []string{"refs/**"},
			},
			push: []string{"refs/tags/v1.0"},
		},
		{
			name: "push_empty_profile",
			prof: RepoPolicy{},
			push: []string{"refs/heads/work/a"},
		},
	}
	for _, tc := range wideningCases {
		t.Run(tc.name, func(t *testing.T) {
			if eff, err := MergeEffectivePolicy(tc.prof, tc.repos, tc.push); err == nil {
				t.Errorf("MergeEffectivePolicy(%s) unexpectedly succeeded: %+v", tc.name, eff)
			}
		})
	}
}

func TestIntersectEffectivePolicies(t *testing.T) {
	stored := EffectivePolicy{
		AllowedRepos:   []string{"myorg/*", "legacy/repo"},
		AllowPushRefs:  []string{"refs/heads/**"},
		DenyPushRefs:   []string{"refs/heads/main"},
		DenyDeleteRefs: false,
	}
	live := RepoPolicy{
		AllowedRepos:   []string{"myorg/backend", "myorg/newrepo"},
		AllowPushRefs:  []string{"refs/heads/work/**"},
		DenyPushRefs:   []string{"refs/heads/work/locked/**"},
		DenyDeleteRefs: true,
	}

	got := IntersectEffectivePolicies(stored, live)
	if !IsRepoAllowed(got, "myorg/backend") || !IsRepoAllowed(got, "myorg/newrepo") {
		t.Errorf("expected myorg/* intersected with live myorg/{backend,newrepo} to allow both: %+v", got)
	}
	if IsRepoAllowed(got, "myorg/sdk") {
		t.Error("live profile removed myorg/* -> myorg/sdk must now be denied")
	}
	if IsRepoAllowed(got, "legacy/repo") {
		t.Error("live profile removed legacy/repo -> must be denied")
	}

	if !IsPushRefAllowed(got, "refs/heads/work/feat") {
		t.Error("expected refs/heads/work/feat allowed")
	}
	if IsPushRefAllowed(got, "refs/heads/other") {
		t.Error("live profile narrowed allow_push_refs to work/** -> other must be denied")
	}
	if IsPushRefAllowed(got, "refs/heads/main") {
		t.Error("stored deny_push_refs must stay enforced even if removed from live")
	}
	if IsPushRefAllowed(got, "refs/heads/work/locked/x") {
		t.Error("new live deny_push_refs must immediately take effect")
	}
	if !got.DenyDeleteRefs {
		t.Error("DenyDeleteRefs must be monotone OR")
	}

	// Ensure stored narrower policy is NOT widened when live adds a repo.
	narrowStored := EffectivePolicy{
		AllowedRepos:   []string{"myorg/backend"},
		AllowPushRefs:  []string{"refs/heads/work/task-1"},
		DenyPushRefs:   []string{"refs/heads/main"},
		DenyDeleteRefs: true,
	}
	wideLive := RepoPolicy{
		AllowedRepos:   []string{"myorg/backend", "myorg/secret"},
		AllowPushRefs:  []string{"refs/heads/**"},
		DenyPushRefs:   nil,
		DenyDeleteRefs: false,
	}
	got2 := IntersectEffectivePolicies(narrowStored, wideLive)
	if IsRepoAllowed(got2, "myorg/secret") {
		t.Error("restart recovery must never widen stored repo list")
	}
	if !IsRepoAllowed(got2, "myorg/backend") {
		t.Error("myorg/backend should remain allowed")
	}
	if IsPushRefAllowed(got2, "refs/heads/work/task-2") {
		t.Error("restart recovery must never widen stored push refs")
	}
	if !got2.DenyDeleteRefs {
		t.Error("stored DenyDeleteRefs=true must not downgrade to false")
	}

	// Non-heads stored tag must NOT survive if live only has broad refs/**.
	tagStored := EffectivePolicy{
		AllowPushRefs: []string{"refs/tags/v*"},
	}
	broadLive := RepoPolicy{
		AllowPushRefs: []string{"refs/**"},
	}
	got3 := IntersectEffectivePolicies(tagStored, broadLive)
	if IsPushRefAllowed(got3, "refs/tags/v1") {
		t.Error("stored non-heads pattern must be dropped when live only has non-explicit refs/**")
	}
}

func TestIsSSRFBlocked(t *testing.T) {
	alwaysBlocked := []string{
		"0.0.0.0",
		"0.10.20.30",
		"127.0.0.1",
		"127.255.255.254",
		"169.254.169.254",
		"169.254.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"239.255.255.250",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::127.0.0.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:0.0.0.0",
		"::ffff:198.18.0.1",
		"::ffff:0:127.0.0.1",
		"fe80::1",
		"fe80::1%eth0",
		"fec0::1",
		"fd00:ec2::254",
		"64:ff9b::10.0.0.1",
		"64:ff9b:1::1",
		"2002:0a00:0001::1",
		"2001:0000:4136:e378::1",
		"100::1",
		"2001:db8::1",
		"ff02::1",
	}

	if !IsSSRFBlocked(netip.Addr{}, false) || !IsSSRFBlocked(netip.Addr{}, true) {
		t.Error("invalid netip.Addr must always be blocked")
	}
	for _, s := range alwaysBlocked {
		addr := netip.MustParseAddr(s)
		if !IsSSRFBlocked(addr, false) {
			t.Errorf("IsSSRFBlocked(%s, false) = false, want true", s)
		}
		if !IsSSRFBlocked(addr, true) {
			t.Errorf("IsSSRFBlocked(%s, true) = false, want true (must NEVER allow)", s)
		}
	}

	privateOnly := []string{
		"10.0.0.1",
		"10.255.255.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.0.1",
		"192.168.1.100",
		"100.64.0.1",
		"100.100.100.100",
		"100.127.255.254",
		"fc00::1",
		"fd12:3456:789a::1",
		"::ffff:10.0.0.1",
		"::ffff:172.16.5.4",
		"::ffff:192.168.1.5",
		"::ffff:100.64.0.1",
	}
	for _, s := range privateOnly {
		addr := netip.MustParseAddr(s)
		if !IsSSRFBlocked(addr, false) {
			t.Errorf("IsSSRFBlocked(%s, false) = false, want true", s)
		}
		if IsSSRFBlocked(addr, true) {
			t.Errorf("IsSSRFBlocked(%s, true) = true, want false", s)
		}
	}

	publicAllowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"140.82.114.4",
		"172.15.255.254",
		"172.32.0.1",
		"100.63.255.254",
		"100.128.0.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"::ffff:1.1.1.1",
	}
	for _, s := range publicAllowed {
		addr := netip.MustParseAddr(s)
		if IsSSRFBlocked(addr, false) {
			t.Errorf("IsSSRFBlocked(%s, false) = true, want false", s)
		}
		if IsSSRFBlocked(addr, true) {
			t.Errorf("IsSSRFBlocked(%s, true) = true, want false", s)
		}
	}
}

func TestNATPolicyDefaultAndMerge(t *testing.T) {
	base := DefaultNATPolicy()
	if base.Egress.Default != "allow" || base.Ingress.Default != "deny" {
		t.Fatalf("unexpected defaults: egress=%q ingress=%q", base.Egress.Default, base.Ingress.Default)
	}

	requiredDeny := []string{
		"0.0.0.0/8",
		"::/128",
		"::1/128",
		"::/96",
		"::ffff:0:0:0/96",
		"fe80::/10",
		"fec0::/10",
		"fd00:ec2::254/128",
		"100.64.0.0/10",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"2002::/16",
		"2001::/32",
		"198.18.0.0/15",
		"240.0.0.0/4",
	}
	denySet := make(map[string]bool)
	for _, r := range base.Egress.Rules {
		if r.Action == "deny" {
			denySet[r.CIDR] = true
		}
	}
	for _, cidr := range requiredDeny {
		if !denySet[cidr] {
			t.Errorf("DefaultNATPolicy missing egress deny rule for %s", cidr)
		}
	}
	if len(base.Ingress.Rules) != 1 || base.Ingress.Rules[0].Action != "allow" || base.Ingress.Rules[0].CIDR != "127.0.0.1/32" {
		t.Errorf("DefaultNATPolicy ingress rules = %+v, want allow 127.0.0.1/32", base.Ingress.Rules)
	}

	// Verify JSON serialization produces clean rungvx-compatible document.
	rawJSON, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("json.Marshal(DefaultNATPolicy) failed: %v", err)
	}
	if !bytes.Contains(rawJSON, []byte(`"100.64.0.0/10"`)) {
		t.Errorf("serialized NAT policy missing CGNAT block: %s", rawJSON)
	}

	// Merge custom policy narrowing egress default to deny and adding egress rules
	// plus an additional ingress deny rule.
	customYAML := `
egress:
  default: deny
  rules:
    - action: allow
      cidr: "169.254.169.254/32"
    - action: allow
      cidr: "93.184.216.34/32"
      protocol: tcp
      ports: "443"
ingress:
  default: deny
  rules:
    - action: deny
      cidr: "198.51.100.0/24"
`
	merged, err := MergeNATPolicy(base, []byte(customYAML))
	if err != nil {
		t.Fatalf("MergeNATPolicy valid custom failed: %v", err)
	}
	if merged.Egress.Default != "deny" {
		t.Errorf("merged.Egress.Default = %q, want deny", merged.Egress.Default)
	}
	if merged.Ingress.Default != "deny" {
		t.Errorf("merged.Ingress.Default = %q, want deny", merged.Ingress.Default)
	}

	// Base rules MUST remain in their exact original order ahead of custom rules.
	if len(merged.Egress.Rules) != len(base.Egress.Rules)+2 {
		t.Fatalf("merged egress rules len = %d, want %d", len(merged.Egress.Rules), len(base.Egress.Rules)+2)
	}
	for i := 0; i < len(base.Egress.Rules); i++ {
		if merged.Egress.Rules[i] != base.Egress.Rules[i] {
			t.Errorf("rule %d mismatch: got %+v, want %+v", i, merged.Egress.Rules[i], base.Egress.Rules[i])
		}
	}
	if merged.Egress.Rules[len(base.Egress.Rules)].Action != "allow" {
		t.Errorf("custom rule should follow base rules, got %+v", merged.Egress.Rules[len(base.Egress.Rules)])
	}

	// Verify MergeNATPolicy preserves mixed allow/deny base ordering verbatim without reordering.
	mixedBase := NATPolicy{
		Egress: NATChain{
			Default: "allow",
			Rules: []NATRule{
				{Action: "allow", CIDR: "1.1.1.1/32", Protocol: "tcp", Ports: "443"},
				{Action: "deny", CIDR: "1.1.1.0/24"},
			},
		},
		Ingress: NATChain{Default: "deny"},
	}
	mergedMixed, err := MergeNATPolicy(mixedBase, []byte(`{"egress":{"rules":[{"action":"deny","cidr":"8.8.8.8/32"}]}}`))
	if err != nil {
		t.Fatalf("MergeNATPolicy mixedBase failed: %v", err)
	}
	if len(mergedMixed.Egress.Rules) != 3 ||
		mergedMixed.Egress.Rules[0] != mixedBase.Egress.Rules[0] ||
		mergedMixed.Egress.Rules[1] != mixedBase.Egress.Rules[1] {
		t.Fatalf("MergeNATPolicy reordered base rules: %+v", mergedMixed.Egress.Rules)
	}

	// Verify default-deny base egress rejects custom allow rules and default widening.
	denyEgressBase := NATPolicy{
		Egress:  NATChain{Default: "deny"},
		Ingress: NATChain{Default: "deny"},
	}
	if _, err := MergeNATPolicy(denyEgressBase, []byte(`{"egress":{"rules":[{"action":"allow","cidr":"1.1.1.1/32"}]}}`)); err == nil {
		t.Fatal("MergeNATPolicy should reject custom allow rule on default-deny egress base")
	}
	if _, err := MergeNATPolicy(denyEgressBase, []byte(`{"egress":{"default":"allow"}}`)); err == nil {
		t.Fatal("MergeNATPolicy should reject custom default=allow on default-deny egress base")
	}

	// Rejections.
	oversized := append([]byte(`{"egress":{"default":"allow"},"ingress":{"default":"deny"}}`), bytes.Repeat([]byte(" "), MaxNATPolicyBytes)...)
	badNAT := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"oversized", oversized},
		{"invalid_utf8", []byte{0xff, 0xfe}},
		{
			"custom_allow_on_default_deny_ingress",
			[]byte(`{"ingress":{"rules":[{"action":"allow","cidr":"0.0.0.0/0"}]}}`),
		},
		{
			"custom_default_allow_on_default_deny_ingress",
			[]byte(`{"ingress":{"default":"allow"}}`),
		},
		{
			"yaml_anchor_and_alias",
			[]byte("base: &r\n  action: allow\negress:\n  default: allow\n  rules:\n    - *r\n"),
		},
		{
			"yaml_alias_only",
			[]byte("egress:\n  default: &d allow\n  rules: []\ningress:\n  default: *d\n"),
		},
		{
			"yaml_merge_key",
			[]byte("egress:\n  <<: {default: allow}\n"),
		},
		{
			"duplicate_key",
			[]byte("{\"egress\":{\"default\":\"allow\"},\"egress\":{\"default\":\"deny\"}}\n"),
		},
		{
			"unknown_field",
			[]byte(`{"egress":{"default":"allow"},"bogus":true}`),
		},
		{
			"bad_cidr",
			[]byte(`{"egress":{"default":"allow","rules":[{"action":"allow","cidr":"not-a-cidr"}]}}`),
		},
		{
			"bad_action",
			[]byte(`{"egress":{"default":"allow","rules":[{"action":"drop","cidr":"1.1.1.1/32"}]}}`),
		},
		{
			"bad_port_range",
			[]byte(`{"egress":{"default":"allow","rules":[{"action":"allow","protocol":"tcp","ports":"443-80"}]}}`),
		},
		{
			"ports_with_icmp",
			[]byte(`{"egress":{"default":"allow","rules":[{"action":"allow","protocol":"icmp","ports":"80"}]}}`),
		},
		{
			"trailing_doc",
			[]byte("egress:\n  default: allow\n---\negress:\n  default: deny\n"),
		},
	}
	for _, tc := range badNAT {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := MergeNATPolicy(base, tc.data); err == nil {
				t.Errorf("MergeNATPolicy(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestValidateRequestPath(t *testing.T) {
	validPaths := []string{
		"/",
		"/user",
		"/v1/messages",
		"/repos/myorg/backend/pulls",
		"/repos/myorg/backend/issues/42/comments",
		"/@myorg/mypkg/-/mypkg-1.0.0.tgz",
		"/v1/items/foo%20bar",
	}
	for _, p := range validPaths {
		if err := ValidateRequestPath(p, nil, false); err != nil {
			t.Errorf("ValidateRequestPath(%q, nil, false) failed: %v", p, err)
		}
	}

	// Header override rejection (canonical and non-canonical keys).
	for _, hdr := range []string{
		"X-HTTP-Method-Override",
		"x-http-method-override",
		"X-Method-Override",
		"x-method-override",
		"X-HTTP-Method",
		"x-http-method",
	} {
		if err := ValidateRequestPath("/user", http.Header{hdr: {"DELETE"}}, false); err == nil {
			t.Errorf("expected %s rejection", hdr)
		}
	}

	// Scoped npm %2f exception.
	if err := ValidateRequestPath("/@myorg%2fmypkg", nil, false); err == nil {
		t.Error("expected %2f rejected when allowEncodedScopedPkg=false")
	}
	if err := ValidateRequestPath("/@myorg%2Fmypkg", nil, false); err == nil {
		t.Error("expected %2F rejected when allowEncodedScopedPkg=false")
	}
	if err := ValidateRequestPath("/@myorg%2fmypkg", nil, true); err != nil {
		t.Errorf("expected /@myorg%%2fmypkg allowed when allowEncodedScopedPkg=true, got %v", err)
	}
	if err := ValidateRequestPath("/@my-org%2Fmy_pkg.js", nil, true); err != nil {
		t.Errorf("expected /@my-org%%2Fmy_pkg.js allowed when allowEncodedScopedPkg=true, got %v", err)
	}

	// %2f outside exact /@<scope>%2f<pkg> must still be rejected even when allowEncodedScopedPkg=true.
	badScoped := []string{
		"/repos/myorg%2fbackend",
		"/@myorg%2fmypkg/extra",
		"/@myorg%2fmypkg%2fextra",
		"/@%2fmypkg",
		"/@myorg%2f",
		"/@.%2fmypkg",
		"/@myorg%2f.",
		"/@myorg%2f..",
		"/@myorg%2fmypkg%20x",
	}
	for _, p := range badScoped {
		if err := ValidateRequestPath(p, nil, true); err == nil {
			t.Errorf("ValidateRequestPath(%q, nil, true) unexpectedly succeeded", p)
		}
	}

	// Always-rejected paths.
	alwaysBad := []string{
		"",
		"relative/path",
		"/a//b",
		"/repos/myorg/../other",
		"/repos/myorg/..foo",
		"/repos/./backend",
		"/repos/.",
		"/repos/myorg/%2e%2e/other",
		"/repos/myorg/%2E/other",
		"/repos/myorg\\backend",
		"/repos/myorg%5cbackend",
		"/repos/myorg%5Cbackend",
		"/repos/myorg\x00backend",
		"/repos/myorg%00backend",
		"/repos/myorg%0abackend",
		"/repos/myorg%0dbackend",
		"/repos/myorg%7fbackend",
		"/repos/myorg\nbackend",
		"/repos/myorg backend",
		"/repos/myorg?query=1",
		"/repos/myorg#fragment",
		"/repos/myorg%3fquery=1",
		"/repos/myorg%3Fquery=1",
		"/repos/myorg%23fragment",
		"/repos/myorg/\x80",
		"/repos/myorg/caf\xc3\xa9",
		"/repos/myorg%2",
		"/repos/myorg%zz",
	}
	for _, p := range alwaysBad {
		if err := ValidateRequestPath(p, nil, false); err == nil {
			t.Errorf("ValidateRequestPath(%q, nil, false) unexpectedly succeeded", p)
		}
		if err := ValidateRequestPath(p, nil, true); err == nil {
			t.Errorf("ValidateRequestPath(%q, nil, true) unexpectedly succeeded", p)
		}
	}
}

func TestMatchAPIAllowlist(t *testing.T) {
	eff := EffectivePolicy{
		AllowedRepos: []string{"myorg/backend", "myorg/sdk"},
	}
	ghPol := APIPolicy{
		Mode: "allowlist",
		Allow: []string{
			"GET /user",
			"GET /repos/{allowed_repo}",
			"GET /repos/{allowed_repo}/**",
			"POST /repos/{allowed_repo}/pulls",
			"POST /repos/{allowed_repo}/issues/*/comments",
		},
	}

	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{"GET", "/user", true},
		{"DELETE", "/user", false},
		{"GET", "/users", false},
		{"GET", "/user/emails", false},
		{"GET", "/repos/myorg/backend", true},
		{"GET", "/repos/MyOrg/Backend", true},
		{"GET", "/repos/otherorg/backend", false},
		{"GET", "/repos/myorg/backend/pulls/123", true},
		{"GET", "/repos/myorg/backend/", false},
		{"POST", "/repos/myorg/backend/pulls", true},
		{"POST", "/repos/myorg/backend/pulls/1/merge", false},
		{"POST", "/repos/myorg/sdk/issues/99/comments", true},
		{"POST", "/repos/myorg/sdk/issues/99/extra/comments", false},
		{"GET", "/repos/myorg/backend/../secret/pulls", false},
		{"GET", "/repos/myorg%2fbackend", false},
	}
	for _, tc := range cases {
		if got := MatchAPIAllowlist(ghPol, eff, tc.method, tc.path, false); got != tc.want {
			t.Errorf("MatchAPIAllowlist(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}

	// LLM allowlist blocks batch/fine-tuning endpoints.
	llmPol := APIPolicy{
		Mode: "allowlist",
		Allow: []string{
			"POST /v1/messages",
			"POST /v1/messages/count_tokens",
			"GET /v1/models",
		},
	}
	if !MatchAPIAllowlist(llmPol, eff, "POST", "/v1/messages", false) {
		t.Error("expected POST /v1/messages allowed")
	}
	if MatchAPIAllowlist(llmPol, eff, "POST", "/v1/messages/batches", false) {
		t.Error("expected POST /v1/messages/batches denied")
	}
	if MatchAPIAllowlist(llmPol, eff, "POST", "/V1/messages", false) {
		t.Error("API path matching must be case-sensitive")
	}

	// Scoped npm registry.
	npmPol := APIPolicy{
		Mode:  "allowlist",
		Allow: []string{"GET /**", "HEAD /**"},
	}
	if !MatchAPIAllowlist(npmPol, eff, "GET", "/@myorg%2fmypkg", true) {
		t.Error("expected scoped npm GET allowed with allowEncodedScopedPkg=true")
	}
	if MatchAPIAllowlist(npmPol, eff, "GET", "/@myorg%2fmypkg", false) {
		t.Error("expected scoped npm GET denied with allowEncodedScopedPkg=false")
	}
	if MatchAPIAllowlist(npmPol, eff, "PUT", "/@myorg%2fmypkg", true) {
		t.Error("expected scoped npm PUT denied")
	}

	// GraphQL paths (raw, case-variant, trailing slash, subpath, and single/double/multi
	// percent-encoded forms) must be unconditionally denied by MatchAPIAllowlist even
	// under wildcard or explicit rules.
	broadPols := []struct {
		name string
		pol  APIPolicy
	}{
		{"wildcard_double_star", APIPolicy{Mode: "allowlist", Allow: []string{"POST /**", "GET /**"}}},
		{"wildcard_single_star", APIPolicy{Mode: "allowlist", Allow: []string{"POST /*", "GET /*"}}},
		{"wildcard_api_double_star", APIPolicy{Mode: "allowlist", Allow: []string{"POST /api/**", "GET /api/**"}}},
		{"explicit_graphql", APIPolicy{Mode: "allowlist", Allow: []string{"POST /graphql", "POST /api/graphql"}}},
	}
	encodedAndRawGraphQL := []string{
		"/graphql",
		"/graphql/",
		"/GraphQL",
		"/GRAPHQL/",
		"/api/graphql",
		"/api/graphql/",
		"/API/GraphQL",
		"/graphql/batch",
		"/%67raphql",
		"/%47raphql",
		"/graphq%6c",
		"/graphq%6C/",
		"/api/%67raphql",
		"/%61pi/graphql",
		"/%2567raphql",
		"/%2567raphql/",
		"/%2561pi/%2567raphql",
		"/%2525252567raphql",
	}
	for _, bp := range broadPols {
		for _, gqlPath := range encodedAndRawGraphQL {
			if MatchAPIAllowlist(bp.pol, eff, "POST", gqlPath, false) {
				t.Errorf("MatchAPIAllowlist(%s) must unconditionally deny POST %s", bp.name, gqlPath)
			}
			if MatchAPIAllowlist(bp.pol, eff, "GET", gqlPath, false) {
				t.Errorf("MatchAPIAllowlist(%s) must unconditionally deny GET %s", bp.name, gqlPath)
			}
		}
	}

	// Normal non-GraphQL percent-encoded paths must still pass wildcard allowlists.
	if !MatchAPIAllowlist(broadPols[0].pol, eff, "GET", "/v1/items/foo%20bar", false) {
		t.Error("normal percent-encoded non-GraphQL path should still be allowed")
	}

	// Non-allowlist mode must fail closed.
	if MatchAPIAllowlist(APIPolicy{Mode: "permissive", Allow: []string{"GET /**"}}, eff, "GET", "/user", false) {
		t.Error("non-allowlist mode must always return false")
	}
}

func TestValidateGraphQLRequest(t *testing.T) {
	validBodies := []struct {
		name string
		ct   string
		body string
	}{
		{
			name: "shorthand_query",
			ct:   "application/json",
			body: `{"query":"{ viewer { login } }"}`,
		},
		{
			name: "named_query_with_charset_and_vars",
			ct:   "application/json; charset=utf-8",
			body: `{"query":"query GetRepo($o: String!) { repository(owner: $o, name: \"backend\") { id } }","variables":{"o":"myorg"},"operationName":"GetRepo"}`,
		},
		{
			name: "multiple_queries_and_fragment",
			ct:   "application/json",
			body: `{"query":"query Q1 { viewer { ...U } } query Q2 { rateLimit { remaining } } fragment U on User { login }"}`,
		},
		{
			name: "string_literal_containing_mutation_word",
			ct:   "application/json",
			body: `{"query":"query { search(query: \"mutation deleteRepo\", type: ISSUE, first: 1) { issueCount } }"}`,
		},
		{
			name: "null_variables_and_opname",
			ct:   "application/json; charset=UTF-8",
			body: `{"query":"query { viewer { login } }","variables":null,"operationName":null}`,
		},
	}
	for _, tc := range validBodies {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateGraphQLRequest("readonly", http.MethodPost, tc.ct, []byte(tc.body)); err != nil {
				t.Errorf("ValidateGraphQLRequest(%s) failed: %v", tc.name, err)
			}
		})
	}

	invalidCases := []struct {
		name   string
		mode   string
		method string
		ct     string
		body   []byte
	}{
		{"mode_deny", "deny", "POST", "application/json", []byte(`{"query":"{ viewer { login } }"}`)},
		{"mode_empty", "", "POST", "application/json", []byte(`{"query":"{ viewer { login } }"}`)},
		{"method_get", "readonly", "GET", "application/json", []byte(`{"query":"{ viewer { login } }"}`)},
		{"ct_graphql", "readonly", "POST", "application/graphql", []byte(`{"query":"{ viewer { login } }"}`)},
		{"ct_plain", "readonly", "POST", "text/plain", []byte(`{"query":"{ viewer { login } }"}`)},
		{"ct_charset_latin1", "readonly", "POST", "application/json; charset=latin1", []byte(`{"query":"{ viewer { login } }"}`)},
		{"ct_charset_utf16", "readonly", "POST", "application/json; charset=utf-16", []byte(`{"query":"{ viewer { login } }"}`)},
		{"ct_charset_empty", "readonly", "POST", "application/json; charset=\"\"", []byte(`{"query":"{ viewer { login } }"}`)},
		{"invalid_utf8_body", "readonly", "POST", "application/json", []byte("{\"query\":\"{ viewer { login } }\"}\xff")},
		{"invalid_utf8_in_query", "readonly", "POST", "application/json", []byte("{\"query\":\"{ a }\xfe\"}")},
		{"token_limit_exceeded", "readonly", "POST", "application/json", []byte(`{"query":"{ ` + strings.Repeat("a ", 70000) + `}"}`)},
		{"empty_body", "readonly", "POST", "application/json", nil},
		{"oversized_body", "readonly", "POST", "application/json", append([]byte(`{"query":"{ viewer { login } }"}`), bytes.Repeat([]byte(" "), MaxGraphQLBodyBytes)...)},
		{"mutation", "readonly", "POST", "application/json", []byte(`{"query":"mutation { deleteRef(input: {}) { clientMutationId } }"}`)},
		{"subscription", "readonly", "POST", "application/json", []byte(`{"query":"subscription { onIssue { id } }"}`)},
		{"mixed_query_and_mutation", "readonly", "POST", "application/json", []byte(`{"query":"query Q { viewer { login } } mutation M { deleteRef(input: {}) { clientMutationId } }","operationName":"Q"}`)},
		{"comment_hiding_mutation", "readonly", "POST", "application/json", []byte(`{"query":"# query { viewer { login } }\nmutation { closeIssue(input: {}) { clientMutationId } }"}`)},
		{"fragment_only_zero_ops", "readonly", "POST", "application/json", []byte(`{"query":"fragment F on User { login }"}`)},
		{"comment_only_zero_ops", "readonly", "POST", "application/json", []byte(`{"query":"# just a comment"}`)},
		{"syntax_error", "readonly", "POST", "application/json", []byte(`{"query":"query {"}`)},
		{"batched_array", "readonly", "POST", "application/json", []byte(`[{"query":"{ viewer { login } }"}]`)},
		{"duplicate_query_key", "readonly", "POST", "application/json", []byte(`{"query":"mutation { x }","query":"{ viewer { login } }"}`)},
		{"case_colliding_query_key", "readonly", "POST", "application/json", []byte(`{"Query":"mutation { x }","query":"{ viewer { login } }"}`)},
		{"persisted_query_extensions", "readonly", "POST", "application/json", []byte(`{"query":"{ viewer { login } }","extensions":{"persistedQuery":{"version":1}}}`)},
		{"trailing_json", "readonly", "POST", "application/json", []byte(`{"query":"{ viewer { login } }"}{"query":"mutation { x }"}`)},
		{"missing_query_field", "readonly", "POST", "application/json", []byte(`{"variables":{}}`)},
		{"non_string_query", "readonly", "POST", "application/json", []byte(`{"query":123}`)},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateGraphQLRequest(tc.mode, tc.method, tc.ct, tc.body); err == nil {
				t.Errorf("ValidateGraphQLRequest(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestCheckRefFormatAndOIDs(t *testing.T) {
	validRefs := []string{
		"refs/heads/main",
		"refs/heads/work/feat-123_abc.v2",
		"refs/tags/v1.0.0",
		"refs/heads/a@b",
		"refs/heads/a{b}",
		"refs/heads/lock",
		"refs/heads/my.lockfile",
		"refs/heads/branch-utf8-이름",
	}
	for _, r := range validRefs {
		if err := CheckRefFormat(r); err != nil {
			t.Errorf("CheckRefFormat(%q) unexpected error: %v", r, err)
		}
	}

	invalidRefs := []string{
		"",
		"@",
		"HEAD",
		"main",
		"/refs/heads/main",
		"refs/heads/main/",
		"refs/heads//main",
		"refs/heads/foo.",
		"refs/heads/foo..bar",
		"refs/heads/.hidden",
		"refs/.hidden/main",
		"refs/heads/foo.lock",
		"refs/heads/foo.lock/sub",
		"refs/heads/.lock",
		"refs/heads/a@{0}",
		"refs/heads/a b",
		"refs/heads/a\tb",
		"refs/heads/a\nb",
		"refs/heads/a\x00b",
		"refs/heads/a\x7fb",
		"refs/heads/a~1",
		"refs/heads/a^2",
		"refs/heads/a:b",
		"refs/heads/a?b",
		"refs/heads/a*b",
		"refs/heads/a[b",
		"refs/heads/a\\b",
	}
	for _, r := range invalidRefs {
		if err := CheckRefFormat(r); err == nil {
			t.Errorf("CheckRefFormat(%q) unexpectedly succeeded", r)
		}
	}

	zero40 := strings.Repeat("0", 40)
	zero64 := strings.Repeat("0", 64)
	valid40 := "0123456789abcdef0123456789abcdefdeadbeef"
	valid64 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	if !IsZeroOID(zero40) || !IsZeroOID(zero64) {
		t.Error("40 and 64 zero OIDs must satisfy IsZeroOID")
	}
	if IsZeroOID(valid40) || IsZeroOID(strings.Repeat("0", 39)) || IsZeroOID(strings.Repeat("0", 41)) || IsZeroOID(strings.Repeat("0", 63)) {
		t.Error("non-zero or wrong-length OIDs must not satisfy IsZeroOID")
	}

	if !IsValidOID(zero40) || !IsValidOID(zero64) || !IsValidOID(valid40) || !IsValidOID(valid64) {
		t.Error("valid 40/64 lowercase hex OIDs must satisfy IsValidOID")
	}
	badOIDs := []string{
		"",
		strings.ToUpper(valid40),
		strings.ToUpper(valid64),
		valid40[:39],
		valid40 + "0",
		valid64[:63],
		valid64 + "0",
		strings.Repeat("g", 40),
		strings.Repeat("z", 64),
	}
	for _, oid := range badOIDs {
		if IsValidOID(oid) {
			t.Errorf("IsValidOID(%q) = true, want false", oid)
		}
	}
}

func TestValidateCommitPayload(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	tree40 := "2222222222222222222222222222222222222222"
	parent1 := "3333333333333333333333333333333333333333"
	parent2 := "4444444444444444444444444444444444444444"
	tree64 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	parent64 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	t.Run("valid_normal_and_amend_old_author_time", func(t *testing.T) {
		payload := "tree " + tree40 + "\n" +
			"parent " + parent1 + "\n" +
			"author work-dev <dev@company.local> 1600000000 -0700\n" +
			"committer work-dev <dev@company.local> 1700000120 +0900\n\n" +
			"fix: preserve original author timestamp on amend\n\n" +
			"body line mentioning gpgsig safely\n"

		info, err := ValidateCommitPayload([]byte(payload), "work-dev", "dev@company.local", now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if info.TreeOID != tree40 {
			t.Errorf("TreeOID = %q, want %q", info.TreeOID, tree40)
		}
		if !slices.Equal(info.ParentOIDs, []string{parent1}) {
			t.Errorf("ParentOIDs = %v, want [%s]", info.ParentOIDs, parent1)
		}
		if info.AuthorTime.Unix() != 1600000000 || info.CommitterTime.Unix() != 1700000120 {
			t.Errorf("unexpected timestamps: author=%d committer=%d", info.AuthorTime.Unix(), info.CommitterTime.Unix())
		}
	})

	t.Run("valid_root_and_merge_and_sha256_and_skew_boundaries", func(t *testing.T) {
		rootCommit := "tree " + tree40 + "\n" +
			"author work-dev <dev@company.local> 1700000000 +0000\n" +
			"committer work-dev <dev@company.local> 1700000300 -0000\n\n"
		info, err := ValidateCommitPayload([]byte(rootCommit), "work-dev", "dev@company.local", now)
		if err != nil {
			t.Fatalf("root commit failed: %v", err)
		}
		if len(info.ParentOIDs) != 0 || info.Message != "" {
			t.Errorf("unexpected root commit info: %+v", info)
		}

		mergeCommit := "tree " + tree40 + "\n" +
			"parent " + parent1 + "\n" +
			"parent " + parent2 + "\n" +
			"author work-dev <dev@company.local> 1700000000 +0000\n" +
			"committer work-dev <dev@company.local> 1699999700 +0000\n\n" +
			"merge branch\n"
		info, err = ValidateCommitPayload([]byte(mergeCommit), "work-dev", "dev@company.local", now)
		if err != nil {
			t.Fatalf("merge commit failed: %v", err)
		}
		if !slices.Equal(info.ParentOIDs, []string{parent1, parent2}) {
			t.Errorf("merge parents = %v", info.ParentOIDs)
		}

		sha256Commit := "tree " + tree64 + "\n" +
			"parent " + parent64 + "\n" +
			"author work-dev <dev@company.local> 1700000000 +0000\n" +
			"committer work-dev <dev@company.local> 1700000000 +0000\n\n" +
			"sha256 commit\n"
		if _, err := ValidateCommitPayload([]byte(sha256Commit), "work-dev", "dev@company.local", now); err != nil {
			t.Fatalf("sha256 commit failed: %v", err)
		}
	})

	badPayloads := []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"oversized", append([]byte("tree "+tree40+"\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\n"), bytes.Repeat([]byte("x"), MaxCommitPayloadBytes)...)},
		{"contains_cr_in_body", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nhello\r\n")},
		{"contains_nul", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nhello\x00")},
		{"missing_separator", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n")},
		{"git_tag_s_rejected", []byte("object " + tree40 + "\ntype commit\ntag v1.0\ntagger work-dev <dev@company.local> 1700000000 +0000\n\nrelease\n")},
		{"duplicate_tree", []byte("tree " + tree40 + "\ntree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"parent_after_author", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\nparent " + parent1 + "\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"committer_before_author", []byte("tree " + tree40 + "\ncommitter work-dev <dev@company.local> 1700000000 +0000\nauthor work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"missing_committer", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"duplicate_committer", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"gpgsig_header", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n\nmsg\n")},
		{"mergetag_header", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\nmergetag object " + parent1 + "\n\nmsg\n")},
		{"encoding_header", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\nencoding UTF-8\n\nmsg\n")},
		{"continuation_space_header", []byte("tree " + tree40 + "\n continuation\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"uppercase_oid", []byte("tree " + strings.Repeat("A", 40) + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"mixed_oid_lengths", []byte("tree " + tree40 + "\nparent " + parent64 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"author_name_mismatch", []byte("tree " + tree40 + "\nauthor evil <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"author_email_mismatch", []byte("tree " + tree40 + "\nauthor work-dev <evil@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"committer_name_mismatch", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter other <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"committer_skew_too_future", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000301 +0000\n\nmsg\n")},
		{"committer_skew_too_past", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1699999699 +0000\n\nmsg\n")},
		{"spoofed_extra_angle_brackets", []byte("tree " + tree40 + "\nauthor evil <x@y> work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"invalid_tz_hour", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +2400\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"invalid_tz_minute", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0060\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"invalid_tz_colon", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +00:00\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"negative_timestamp", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> -100 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
		{"leading_zero_timestamp", []byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 01700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nmsg\n")},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if info, err := ValidateCommitPayload(tc.payload, "work-dev", "dev@company.local", now); err == nil {
				t.Errorf("ValidateCommitPayload(%s) unexpectedly succeeded: %+v", tc.name, info)
			}
		})
	}
}
