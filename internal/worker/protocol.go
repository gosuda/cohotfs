package worker

import (
	"encoding/json"

	"github.com/gosuda/cohotfs/internal/store"
)

const (
	// ProtoVersion is the worker control HTTP/JSON protocol version.
	ProtoVersion = 1

	// PhaseAwaitingBootstrap is the initial in-RAM phase before POST /bootstrap succeeds.
	PhaseAwaitingBootstrap = "awaiting_bootstrap"
	// PhasePulling indicates a cold image pull via rungvx pull is in progress.
	PhasePulling = "pulling"
	// PhaseBooting indicates rungvx run has been launched and readiness is pending.
	PhaseBooting = "booting"
	// PhaseRunning indicates the PID 1 readiness marker matched and the workspace is live.
	PhaseRunning = "running"
	// PhaseStopping indicates an explicit stop sequence is in progress.
	PhaseStopping = "stopping"
	// PhaseStopped indicates the sandbox process exited cleanly or was stopped.
	PhaseStopped = "stopped"
	// PhaseFailed indicates boot or runtime supervision terminated with an error.
	PhaseFailed = "failed"
)

// BootstrapRequest is the one-shot POST /bootstrap payload delivered to worker.sock.
type BootstrapRequest struct {
	ProtoVersion     int                      `json:"proto_version"`
	WSID             string                   `json:"ws_id"`
	Name             string                   `json:"name,omitempty"`
	AuthMode         string                   `json:"auth_mode"`
	Profile          string                   `json:"profile,omitempty"`
	ImageRef         string                   `json:"image_ref"`
	ImageDigest      string                   `json:"image_digest,omitempty"`
	BrokerPubKey     string                   `json:"broker_pubkey,omitempty"`
	ProfileCACRT     string                   `json:"profile_ca_crt,omitempty"`
	DNSServers       []string                 `json:"dns_servers,omitempty"`
	MITMDomains      []string                 `json:"mitm_domains,omitempty"`
	SignCommits      bool                     `json:"sign_commits,omitempty"`
	Detached         bool                     `json:"detached,omitempty"`
	NetworkCut       bool                     `json:"network_cut,omitempty"`
	NetOptions       store.NetOptions         `json:"net_options,omitempty"`
	CustomPolicyJSON []byte                   `json:"custom_policy_json,omitempty"`
	Volumes          store.WorkspaceVolumes   `json:"volumes"`
	Sizes            store.WorkspaceSizes     `json:"sizes"`
	Resources        store.WorkspaceResources `json:"resources"`
	BootConfig       store.BootConfig         `json:"boot_config"`
	EnvLines         []string                 `json:"env_lines,omitempty"`
	RungvxBin        string                   `json:"rungvx_bin,omitempty"`
	ShimVersion      string                   `json:"shim_version,omitempty"`
	CreateMode       bool                     `json:"create_mode,omitempty"`
}

// BootstrapResponse is returned by POST /bootstrap.
type BootstrapResponse struct {
	ProtoVersion int    `json:"proto_version"`
	WorkerPubKey string `json:"worker_pubkey,omitempty"`
	Detached     bool   `json:"detached"`
	NetworkCut   bool   `json:"network_cut"`
	Phase        string `json:"phase,omitempty"`
	Error        string `json:"error,omitempty"`
}

// StatusResponse is returned by GET /status.
type StatusResponse struct {
	ProtoVersion       int                  `json:"proto_version"`
	WSID               string               `json:"ws_id"`
	State              store.WorkspaceState `json:"state"`
	Phase              string               `json:"phase"`
	Error              string               `json:"error,omitempty"`
	Detached           bool                 `json:"detached"`
	NetworkCut         bool                 `json:"network_cut"`
	PID                int                  `json:"pid,omitempty"`
	UplinkOnline       bool                 `json:"uplink_online"`
	RootAllocatedBytes int64                `json:"root_allocated_bytes,omitempty"`
}

// AllocatePortRequest is the POST /allocate-port request payload.
type AllocatePortRequest struct {
	ProtoVersion int `json:"proto_version"`
}

// AllocatePortResponse is returned by POST /allocate-port.
type AllocatePortResponse struct {
	ProtoVersion int    `json:"proto_version"`
	Port         int    `json:"port,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ControlRequest is the request payload for POST /detach, POST /cut-network, and POST /stop.
type ControlRequest struct {
	ProtoVersion int `json:"proto_version"`
}

// ControlResponse is returned by POST /detach, POST /cut-network, and POST /stop.
type ControlResponse struct {
	ProtoVersion int    `json:"proto_version"`
	OK           bool   `json:"ok"`
	Detached     bool   `json:"detached"`
	NetworkCut   bool   `json:"network_cut"`
	Error        string `json:"error,omitempty"`
}

// CtlEnvelope is the JSON request read from stdin by `cohotfs worker ctl <ws_id>`.
type CtlEnvelope struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// CtlResponse is the JSON response written to stdout by `cohotfs worker ctl <ws_id>`.
type CtlResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
	Error  string          `json:"error,omitempty"`
}
