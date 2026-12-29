//go:build !darwin && !windows

package runtime

func clearQuarantine(_ string) error {
	return nil
}
