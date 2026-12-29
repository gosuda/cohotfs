package broker

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
)

// ProtoVersion is the broker control HTTP/JSON protocol version on broker.sock.
const ProtoVersion = 1

const (
	containerCABundlePath = "/run/cohotfs/ca-bundle.crt"
	containerAPTConfPath  = "/run/cohotfs/apt-ca.conf"
	containerGHConfigDir  = "/run/cohotfs/gh"
	containerNPMRCPath    = "/run/cohotfs/npmrc"
	containerShimBinPath  = "/run/cohotfs/bin/cohotfs-shim"
)

// HealthResponse is returned by GET /health.
type HealthResponse struct {
	ProtoVersion int    `json:"proto_version"`
	OK           bool   `json:"ok"`
	BrokerPubKey string `json:"broker_pubkey"`
}

// PrepareRequest is sent to POST /sessions/prepare before launching a broker workspace.
type PrepareRequest struct {
	ProtoVersion       int      `json:"proto_version"`
	WSID               string   `json:"ws_id"`
	Target             string   `json:"target"`
	Profile            string   `json:"profile"`
	CLIAllowRepos      []string `json:"cli_allow_repos,omitempty"`
	CLIAllowPush       []string `json:"cli_allow_push,omitempty"`
	ExistingDetached   bool     `json:"existing_detached"`
	ExistingNetworkCut bool     `json:"existing_network_cut"`
}

// PrepareResponse is returned by POST /sessions/prepare.
type PrepareResponse struct {
	ProtoVersion     int                    `json:"proto_version"`
	WSID             string                 `json:"ws_id"`
	Profile          string                 `json:"profile"`
	BrokerPubKey     string                 `json:"broker_pubkey"`
	ProfileCACRT     string                 `json:"profile_ca_crt,omitempty"`
	CAGenerationHash string                 `json:"ca_generation_hash,omitempty"`
	MITMDomains      []string               `json:"mitm_domains,omitempty"`
	Git              store.BootGitInfo      `json:"git"`
	Hosts            []store.BootHostEntry  `json:"hosts,omitempty"`
	EnvLines         []string               `json:"env_lines,omitempty"`
	EffectivePolicy  policy.EffectivePolicy `json:"effective_policy"`
	Detached         bool                   `json:"detached"`
	NetworkCut       bool                   `json:"network_cut"`
	Error            string                 `json:"error,omitempty"`
}

// AttachRequest is sent to POST /sessions/attach after worker bootstrap succeeds.
type AttachRequest struct {
	ProtoVersion int    `json:"proto_version"`
	WSID         string `json:"ws_id"`
	Target       string `json:"target"`
	RuntimeDir   string `json:"runtime_dir,omitempty"`
	WorkerPubKey string `json:"worker_pubkey"`
}

// AttachResponse is returned by POST /sessions/attach.
type AttachResponse struct {
	ProtoVersion int    `json:"proto_version"`
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
}

// DetachRequest is sent to POST /sessions/detach to irreversibly disconnect a workspace.
type DetachRequest struct {
	ProtoVersion int    `json:"proto_version"`
	WSID         string `json:"ws_id"`
	CutNetwork   bool   `json:"cut_network"`
}

// DetachResponse is returned by POST /sessions/detach.
type DetachResponse struct {
	ProtoVersion int    `json:"proto_version"`
	OK           bool   `json:"ok"`
	Detached     bool   `json:"detached"`
	NetworkCut   bool   `json:"network_cut"`
	Error        string `json:"error,omitempty"`
}

// RemoveRequest is sent to POST /sessions/remove when deleting a workspace.
type RemoveRequest struct {
	ProtoVersion int    `json:"proto_version"`
	WSID         string `json:"ws_id"`
}

// SessionsResponse is returned by GET /sessions.
type SessionsResponse struct {
	ProtoVersion int                   `json:"proto_version"`
	Sessions     []store.SessionRecord `json:"sessions"`
}

// StatusResponse is returned by POST /sessions/remove and POST /reload.
type StatusResponse struct {
	ProtoVersion int    `json:"proto_version"`
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
}

type gitConfigKV struct {
	key string
	val string
}

// BuildBrokerEnvLines constructs the exact rungvx --env-file KEY=VALUE lines
// for a non-detached broker workspace. Values are never quoted because rungvx
// does not strip quotes when parsing --env-file entries.
func BuildBrokerEnvLines(prof policy.Profile, hosts []store.BootHostEntry, signingPubKey string) []string {
	lines := []string{
		"SSL_CERT_FILE=" + containerCABundlePath,
		"NODE_EXTRA_CA_CERTS=" + containerCABundlePath,
		"REQUESTS_CA_BUNDLE=" + containerCABundlePath,
		"CURL_CA_BUNDLE=" + containerCABundlePath,
		"GIT_SSL_CAINFO=" + containerCABundlePath,
		"CARGO_HTTP_CAINFO=" + containerCABundlePath,
		"DENO_CERT=" + containerCABundlePath,
		"UV_NATIVE_TLS=true",
		"APT_CONFIG=" + containerAPTConfPath,
	}

	hostPlaceholder := make(map[string]string, len(hosts))
	slotPlaceholder := make(map[string]string, len(hosts))
	hasGHHost := false
	hasNPMRC := false

	for _, h := range hosts {
		normHost := strings.ToLower(strings.TrimSuffix(h.Host, "."))
		if normHost != "" && h.Placeholder != "" {
			hostPlaceholder[normHost] = h.Placeholder
		}
		if h.Slot != "" && h.Placeholder != "" {
			slotPlaceholder[h.Slot] = h.Placeholder
		}
		if h.GHHost != "" {
			hasGHHost = true
		}
		if h.NPMRCRegistry != "" {
			hasNPMRC = true
		}
	}

	sortedHosts := make([]string, 0, len(prof.Hosts))
	for rawHost := range prof.Hosts {
		sortedHosts = append(sortedHosts, rawHost)
	}
	slices.Sort(sortedHosts)

	for _, rawHost := range sortedHosts {
		hc := prof.Hosts[rawHost]
		if hc.Inject.GHHost != "" {
			hasGHHost = true
		}
		if hc.Inject.NPMRCRegistry != "" {
			hasNPMRC = true
		}
	}

	if hasGHHost {
		lines = append(lines, "GH_CONFIG_DIR="+containerGHConfigDir)
	}
	if hasNPMRC {
		lines = append(lines, "NPM_CONFIG_USERCONFIG="+containerNPMRCPath)
	}

	emittedEnv := make(map[string]struct{}, len(sortedHosts))
	for _, rawHost := range sortedHosts {
		hc := prof.Hosts[rawHost]
		if !isValidBrokerEnvName(hc.Inject.Env) {
			continue
		}
		if _, dup := emittedEnv[hc.Inject.Env]; dup {
			continue
		}
		normHost := strings.ToLower(strings.TrimSuffix(rawHost, "."))
		ph := hostPlaceholder[normHost]
		if ph == "" && hc.Slot != "" {
			ph = slotPlaceholder[hc.Slot]
		}
		if ph == "" || hasNewlineOrNUL(ph) {
			continue
		}
		emittedEnv[hc.Inject.Env] = struct{}{}
		lines = append(lines, hc.Inject.Env+"="+ph)
	}

	var gitEntries []gitConfigKV
	if prof.Git.Name != "" && !hasNewlineOrNUL(prof.Git.Name) {
		gitEntries = append(gitEntries, gitConfigKV{key: "user.name", val: prof.Git.Name})
	}
	if prof.Git.Email != "" && !hasNewlineOrNUL(prof.Git.Email) {
		gitEntries = append(gitEntries, gitConfigKV{key: "user.email", val: prof.Git.Email})
	}

	var gitCredHosts []string
	for _, rawHost := range sortedHosts {
		hc := prof.Hosts[rawHost]
		if !hc.Inject.GitCredential {
			continue
		}
		normHost := strings.ToLower(strings.TrimSuffix(rawHost, "."))
		if normHost == "" || hasNewlineOrNUL(normHost) || strings.ContainsAny(normHost, "= \t") {
			continue
		}
		gitCredHosts = append(gitCredHosts, normHost)
		insteadKey := fmt.Sprintf("url.https://%s/.insteadOf", normHost)
		gitEntries = append(gitEntries,
			gitConfigKV{key: insteadKey, val: fmt.Sprintf("git@%s:", normHost)},
			gitConfigKV{key: insteadKey, val: fmt.Sprintf("ssh://git@%s/", normHost)},
		)
	}

	// Reset inherited global and URL-scoped credential helpers before registering
	// the cohotfs-shim helper so container git never falls back to external helpers.
	gitEntries = append(gitEntries, gitConfigKV{key: "credential.helper", val: ""})
	for _, normHost := range gitCredHosts {
		gitEntries = append(gitEntries, gitConfigKV{
			key: fmt.Sprintf("credential.https://%s.helper", normHost),
			val: "",
		})
	}
	gitEntries = append(gitEntries, gitConfigKV{
		key: "credential.helper",
		val: "!" + containerShimBinPath + " credential-helper",
	})

	if prof.Git.SignCommits {
		gitEntries = append(gitEntries,
			gitConfigKV{key: "commit.gpgsign", val: "true"},
			gitConfigKV{key: "gpg.format", val: "ssh"},
			gitConfigKV{key: "gpg.ssh.program", val: containerShimBinPath},
		)
		trimmedPub := strings.TrimPrefix(strings.TrimSpace(signingPubKey), "key::")
		if trimmedPub != "" && !hasNewlineOrNUL(trimmedPub) {
			gitEntries = append(gitEntries, gitConfigKV{
				key: "user.signingkey",
				val: "key::" + trimmedPub,
			})
		}
	}

	lines = append(lines, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(gitEntries)))
	for i, kv := range gitEntries {
		lines = append(lines,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv.key),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv.val),
		)
	}

	return lines
}

func hasNewlineOrNUL(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func isValidBrokerEnvName(s string) bool {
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
