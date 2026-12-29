package shim

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxCredHelperInputBytes bounds Git credential helper stdin queries to 64 KiB.
	MaxCredHelperInputBytes int64 = 64 << 10
)

// RunCredentialHelper implements the Git credential helper protocol for
// cohotfs-shim. On "store" or "erase" it returns nil silently. On "get" it
// parses key=value lines up to a blank line or EOF (bounded to 64 KiB),
// requires protocol=https and a normalized non-empty host, looks up a matching
// host entry with non-empty BasicUsername and Placeholder in boot.json, and
// emits username/password lines on stdout.
func RunCredentialHelper(bootPath, op string, stdin io.Reader, stdout io.Writer) error {
	switch op {
	case "store", "erase":
		return nil
	case "get":
	default:
		return fmt.Errorf("unsupported credential helper operation %q", op)
	}

	if bootPath == "" {
		bootPath = DefaultBootJSONPath
	}
	if stdin == nil || stdout == nil {
		return nil
	}

	protocol, rawHost, conflict, err := readCredentialQuery(stdin)
	if err != nil {
		return err
	}
	if conflict {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(protocol), "https") {
		return nil
	}

	host, ok := normalizeCredHost(rawHost)
	if !ok {
		return nil
	}

	cfg, err := LoadBootConfig(bootPath)
	if err != nil {
		return err
	}
	if cfg.AuthMode != "broker" || cfg.Detached {
		return nil
	}

	for _, entry := range cfg.Hosts {
		entryHost, ok := normalizeCredHost(entry.Host)
		if !ok || entryHost != host {
			continue
		}
		if entry.BasicUsername == "" || entry.Placeholder == "" {
			continue
		}
		if hasLineControlChars(entry.BasicUsername) {
			return fmt.Errorf("credential helper: basic_username for %q contains disallowed newline or control characters", host)
		}
		if hasLineControlChars(entry.Placeholder) {
			return fmt.Errorf("credential helper: placeholder for %q contains disallowed newline or control characters", host)
		}

		out := fmt.Sprintf("username=%s\npassword=%s\n\n", entry.BasicUsername, entry.Placeholder)
		if _, err := io.WriteString(stdout, out); err != nil {
			return fmt.Errorf("write credential response: %w", err)
		}
		return nil
	}

	return nil
}

func readCredentialQuery(r io.Reader) (protocol, host string, conflict bool, err error) {
	lr := &io.LimitedReader{R: r, N: MaxCredHelperInputBytes + 1}
	br := bufio.NewReader(lr)

	var total int64
	var seenProto, seenHost bool

	for {
		line, readErr := br.ReadString('\n')
		total += int64(len(line))
		if total > MaxCredHelperInputBytes {
			return "", "", false, fmt.Errorf("credential helper input exceeds maximum %d bytes", MaxCredHelperInputBytes)
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return "", "", false, fmt.Errorf("read credential helper input: %w", readErr)
		}

		trimmed := strings.TrimSuffix(line, "\n")
		trimmed = strings.TrimSuffix(trimmed, "\r")
		if trimmed == "" {
			break
		}

		if k, v, ok := strings.Cut(trimmed, "="); ok {
			switch k {
			case "protocol":
				if seenProto && protocol != v {
					conflict = true
				}
				protocol = v
				seenProto = true
			case "host":
				if seenHost && host != v {
					conflict = true
				}
				host = v
				seenHost = true
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	return protocol, host, conflict, nil
}

func normalizeCredHost(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '@' {
			return "", false
		}
	}
	if strings.HasSuffix(h, ":443") {
		h = strings.TrimSuffix(h, ":443")
	}
	if h == "" || strings.Contains(h, ":") {
		return "", false
	}
	return h, true
}
