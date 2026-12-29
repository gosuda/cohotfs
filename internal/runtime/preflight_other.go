//go:build !linux

package runtime

import "context"

// CheckHostPreflight returns host readiness defaults on non-Linux systems.
func CheckHostPreflight(_ context.Context) PreflightCheck {
	return PreflightCheck{
		PtraceScope: -1,
	}
}
