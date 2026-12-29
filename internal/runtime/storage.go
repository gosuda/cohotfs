package runtime

import "github.com/gosuda/cohotfs/internal/policy"

const (
	// Ext4AlignmentBytes is the required volume size alignment for ext4lite (16 MiB).
	Ext4AlignmentBytes = policy.Ext4AlignmentBytes
	// MaxExt4SizeBytes is the maximum supported ext4lite named volume size (64 TiB).
	MaxExt4SizeBytes = policy.MaxExt4SizeBytes
	// MinMemoryBytes is the minimum non-zero memory limit accepted by rungvx (6 MiB).
	MinMemoryBytes = policy.MinMemoryBytes
)

// ParseByteSize parses a non-negative byte size string with optional binary
// unit suffix (b, k/kb/kib, m/mb/mib, g/gb/gib, t/tb/tib; case-insensitive).
func ParseByteSize(s string) (int64, error) {
	return policy.ParseByteSize(s)
}

// ValidateExt4Size parses s and verifies it falls in [16 MiB, 64 TiB] and is
// an exact multiple of 16 MiB as required by ext4lite named volumes.
func ValidateExt4Size(s string) (int64, error) {
	return policy.ValidateExt4Size("ext4 volume size", s)
}
