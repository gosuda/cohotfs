package policy

import (
	"errors"
	"fmt"
	"strings"
)

// CheckRefFormat validates ref against standard git-check-ref-format(1) rules
// (without --allow-onelevel, so at least one '/' is required).
func CheckRefFormat(ref string) error {
	if ref == "" {
		return errors.New("policy: empty git ref")
	}
	if ref == "@" {
		return errors.New("policy: git ref cannot be '@'")
	}
	if !strings.ContainsRune(ref, '/') {
		return fmt.Errorf("policy: git ref %q must contain at least one '/'", ref)
	}
	if ref[0] == '/' || ref[len(ref)-1] == '/' {
		return fmt.Errorf("policy: git ref %q must not begin or end with '/'", ref)
	}
	if ref[len(ref)-1] == '.' {
		return fmt.Errorf("policy: git ref %q must not end with '.'", ref)
	}

	compStart := 0
	for i := 0; i < len(ref); i++ {
		b := ref[i]
		if b <= 0x20 || b == 0x7f {
			return fmt.Errorf("policy: git ref %q contains forbidden control or space character 0x%02x", ref, b)
		}
		switch b {
		case '~', '^', ':', '?', '*', '[', '\\':
			return fmt.Errorf("policy: git ref %q contains forbidden character %q", ref, b)
		case '.':
			if i+1 < len(ref) && ref[i+1] == '.' {
				return fmt.Errorf("policy: git ref %q contains forbidden '..' sequence", ref)
			}
		case '@':
			if i+1 < len(ref) && ref[i+1] == '{' {
				return fmt.Errorf("policy: git ref %q contains forbidden '@{' sequence", ref)
			}
		case '/':
			if i == compStart {
				return fmt.Errorf("policy: git ref %q contains consecutive '/'", ref)
			}
			if err := checkRefComponent(ref, ref[compStart:i]); err != nil {
				return err
			}
			compStart = i + 1
		}
	}

	if err := checkRefComponent(ref, ref[compStart:]); err != nil {
		return err
	}
	return nil
}

func checkRefComponent(fullRef, comp string) error {
	if comp == "" {
		return fmt.Errorf("policy: git ref %q contains an empty path component", fullRef)
	}
	if comp[0] == '.' {
		return fmt.Errorf("policy: git ref %q has component %q beginning with '.'", fullRef, comp)
	}
	if strings.HasSuffix(comp, ".lock") {
		return fmt.Errorf("policy: git ref %q has component %q ending with '.lock'", fullRef, comp)
	}
	return nil
}

// IsValidOID reports whether oid is a valid 40-character (SHA-1) or
// 64-character (SHA-256) lowercase hexadecimal Git object ID.
func IsValidOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		b := oid[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

// IsZeroOID reports whether oid is an all-zero 40-character (SHA-1) or
// 64-character (SHA-256) Git object ID (used to signal ref creation/deletion).
func IsZeroOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		if oid[i] != '0' {
			return false
		}
	}
	return true
}
