//go:build embed_shim

package embed

import _ "embed"

//go:embed cohotfs-shim-linux-amd64
var shimLinuxAMD64 []byte

//go:embed cohotfs-shim-linux-arm64
var shimLinuxARM64 []byte

// EmbeddedBinary returns the embedded static Linux ELF64 cohotfs-shim binary
// for goarch ("amd64" or "arm64").
func EmbeddedBinary(goarch string) ([]byte, bool) {
	switch goarch {
	case "amd64":
		if len(shimLinuxAMD64) > 0 {
			return shimLinuxAMD64, true
		}
	case "arm64":
		if len(shimLinuxARM64) > 0 {
			return shimLinuxARM64, true
		}
	}
	return nil, false
}
