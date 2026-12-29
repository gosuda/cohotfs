package cli

// Version is the cohotfs CLI version string, overridable at build time via
// -ldflags "-X github.com/gosuda/cohotfs/internal/cli.Version=vX.Y.Z".
var Version = "v2.0.0-dev"

// DefaultImage is the default container image reference used by `cohotfs create`.
const DefaultImage = "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable"
