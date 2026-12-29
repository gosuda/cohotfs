//go:build !embed_shim

package embed

// EmbeddedBinary returns nil, false when built without the embed_shim build tag.
func EmbeddedBinary(goarch string) ([]byte, bool) {
	return nil, false
}
