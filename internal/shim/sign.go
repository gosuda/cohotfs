package shim

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"time"
)

const (
	// DefaultSignRPCAddr is the worker netstack virtual endpoint for commit
	// signing RPC inside a broker-mode container.
	DefaultSignRPCAddr = "10.0.2.4:18081"

	// DefaultSSHKeygenPath is the local ssh-keygen binary used for verification
	// subcommands (check-novalidate, find-principals, verify).
	DefaultSSHKeygenPath = "/usr/bin/ssh-keygen"

	// MaxSignPayloadBytes is the maximum commit payload size (64 KiB).
	MaxSignPayloadBytes = 65536

	// MaxSignReqFrameBytes is the maximum length-prefixed JSON request frame
	// size sent to the worker sign RPC endpoint (96 KiB).
	MaxSignReqFrameBytes = 96 << 10

	// MaxSignRespFrameBytes is the maximum length-prefixed JSON response frame
	// size accepted from the worker sign RPC endpoint (16 KiB).
	MaxSignRespFrameBytes = 16 << 10

	// SignDialTimeout bounds TCP connection establishment to the sign RPC endpoint.
	SignDialTimeout = 5 * time.Second

	// SignTotalTimeout bounds the entire TCP sign RPC round trip, including
	// up to 60s hardware key touch wait on the local broker.
	SignTotalTimeout = 65 * time.Second
)

// SignRPCRequest is the JSON request frame body sent over TCP to 10.0.2.4:18081.
type SignRPCRequest struct {
	Op      string `json:"op"`
	Payload string `json:"payload"`
}

// SignRPCResponse is the JSON response frame body received from 10.0.2.4:18081.
type SignRPCResponse struct {
	OK        bool   `json:"ok"`
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

// HasSSHSignFlag reports whether args contains an ssh-keygen -Y action flag,
// indicating gpg.ssh.program dispatch mode.
func HasSSHSignFlag(args []string) bool {
	_, found, err := findSSHKeygenAction(args)
	return err == nil && found
}

// RunSSHSignProgram implements Git's gpg.ssh.program interface for
// cohotfs-shim. Verification actions ("check-novalidate", "find-principals",
// "verify") validate all flags against an explicit verification allowlist and
// delegate locally to sshKeygenPath. Only "-Y sign" with namespace "git" is
// forwarded over TCP to signAddr. All other actions and flags fail closed.
func RunSSHSignProgram(ctx context.Context, args []string, signAddr, sshKeygenPath string, stdin io.Reader, stdout, stderr io.Writer) error {
	action, found, err := findSSHKeygenAction(args)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("ssh sign program: missing -Y action")
	}

	switch action {
	case "check-novalidate", "find-principals", "verify":
		if err := validateVerifyModeArgs(args, action); err != nil {
			return err
		}
		if sshKeygenPath == "" {
			sshKeygenPath = DefaultSSHKeygenPath
		}
		cmd := exec.CommandContext(ctx, sshKeygenPath, args...)
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		return cmd.Run()

	case "sign":
		return runSSHSignRPC(ctx, args, signAddr, stdin, stdout)

	default:
		return fmt.Errorf("ssh sign program: disallowed -Y action %q", action)
	}
}

func runSSHSignRPC(ctx context.Context, args []string, signAddr string, stdin io.Reader, stdout io.Writer) error {
	parsed, err := parseSignModeArgs(args)
	if err != nil {
		return err
	}

	useStdin := parsed.bufferFile == "" || parsed.bufferFile == "-"
	var payload []byte
	if useStdin {
		if stdin == nil {
			return errors.New("ssh sign program: nil stdin")
		}
		payload, err = readAllBounded(stdin, "stdin", MaxSignPayloadBytes)
		if err != nil {
			return fmt.Errorf("ssh sign program: read payload from stdin: %w", err)
		}
	} else {
		payload, err = readRegularFileBounded(parsed.bufferFile, MaxSignPayloadBytes)
		if err != nil {
			return fmt.Errorf("ssh sign program: read payload from %q: %w", parsed.bufferFile, err)
		}
	}

	if len(payload) > MaxSignPayloadBytes {
		return fmt.Errorf("ssh sign program: payload size %d exceeds maximum %d bytes", len(payload), MaxSignPayloadBytes)
	}

	if signAddr == "" {
		signAddr = DefaultSignRPCAddr
	}
	sig, err := callSignRPC(ctx, signAddr, payload)
	if err != nil {
		return err
	}

	if useStdin {
		if stdout == nil {
			return errors.New("ssh sign program: nil stdout")
		}
		if _, err := io.WriteString(stdout, sig); err != nil {
			return fmt.Errorf("ssh sign program: write signature to stdout: %w", err)
		}
		return nil
	}

	sigPath := parsed.bufferFile + ".sig"
	if err := writeFileModeAtomic(sigPath, []byte(sig), 0o600, false, false); err != nil {
		return fmt.Errorf("ssh sign program: write signature file %q: %w", sigPath, err)
	}
	return nil
}

func callSignRPC(ctx context.Context, signAddr string, payload []byte) (string, error) {
	reqBytes, err := json.Marshal(SignRPCRequest{
		Op:      "sign",
		Payload: base64.StdEncoding.EncodeToString(payload),
	})
	if err != nil {
		return "", fmt.Errorf("sign rpc: marshal request: %w", err)
	}
	if len(reqBytes) == 0 || len(reqBytes) > MaxSignReqFrameBytes {
		return "", fmt.Errorf("sign rpc: request frame size %d exceeds maximum %d bytes", len(reqBytes), MaxSignReqFrameBytes)
	}

	dialer := &net.Dialer{Timeout: SignDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", signAddr)
	if err != nil {
		return "", fmt.Errorf("sign rpc: dial %s: %w", signAddr, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(SignTotalTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return "", fmt.Errorf("sign rpc: set deadline: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	frame := make([]byte, 4+len(reqBytes))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(reqBytes)))
	copy(frame[4:], reqBytes)
	if err := writeAll(conn, frame); err != nil {
		return "", fmt.Errorf("sign rpc: write request frame: %w", err)
	}

	var respLenBuf [4]byte
	if _, err := io.ReadFull(conn, respLenBuf[:]); err != nil {
		return "", fmt.Errorf("sign rpc: read response length: %w", err)
	}
	respLen := binary.BigEndian.Uint32(respLenBuf[:])
	if respLen == 0 {
		return "", errors.New("sign rpc: empty response frame")
	}
	// Enforce upper bound BEFORE allocating memory for the response body.
	if respLen > MaxSignRespFrameBytes {
		return "", fmt.Errorf("sign rpc: response frame length %d exceeds maximum %d bytes", respLen, MaxSignRespFrameBytes)
	}

	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return "", fmt.Errorf("sign rpc: read response body: %w", err)
	}

	var resp SignRPCResponse
	if err := json.Unmarshal(respBuf, &resp); err != nil {
		return "", fmt.Errorf("sign rpc: decode response JSON: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return "", fmt.Errorf("sign rpc rejected: %s", resp.Error)
		}
		return "", errors.New("sign rpc rejected request")
	}
	if resp.Signature == "" {
		return "", errors.New("sign rpc returned empty signature")
	}
	return resp.Signature, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

type signModeArgs struct {
	namespace  string
	keyFile    string
	useAgent   bool
	bufferFile string
}

// sshKeygenValueFlag reports whether short flag c takes an option value in
// ssh-keygen invocations so pass-1 -Y scanning matches getopt argument binding.
func sshKeygenValueFlag(c byte) bool {
	switch c {
	case 'Y', 'n', 'f', 's', 'I', 'O', 'r', 'P', 'N', 'C', 't', 'b', 'a', 'c',
		'D', 'E', 'F', 'G', 'J', 'K', 'M', 'R', 'S', 'T', 'V', 'W', 'Z', 'j', 'm', 'w', 'z':
		return true
	default:
		return false
	}
}

func findSSHKeygenAction(args []string) (action string, found bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") {
			return "", false, fmt.Errorf("ssh sign program: unsupported option %q", arg)
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		for j := 1; j < len(arg); j++ {
			c := arg[j]
			if !sshKeygenValueFlag(c) {
				continue
			}
			var val string
			if j+1 < len(arg) {
				val = arg[j+1:]
			} else {
				if i+1 >= len(args) {
					if c == 'Y' {
						return "", true, errors.New("ssh sign program: -Y requires an action argument")
					}
					break
				}
				i++
				val = args[i]
			}
			if c == 'Y' {
				if found && action != val {
					return "", true, fmt.Errorf("ssh sign program: conflicting -Y actions %q and %q", action, val)
				}
				action = val
				found = true
			}
			break
		}
	}
	return action, found, nil
}

// validateVerifyModeArgs strictly validates all options before "--" against
// the explicit verification allowlist (-Y, -n, -f, -I, -s, -O, -r, -v, -q)
// before delegating to local /usr/bin/ssh-keygen.
func validateVerifyModeArgs(args []string, expectedAction string) error {
	var seenAction bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") {
			return fmt.Errorf("ssh sign program: unsupported option %q in %s mode", arg, expectedAction)
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		for j := 1; j < len(arg); j++ {
			c := arg[j]
			switch c {
			case 'v', 'q':
				continue
			case 'Y', 'n', 'f', 'I', 's', 'O', 'r':
				var val string
				if j+1 < len(arg) {
					val = arg[j+1:]
				} else {
					if i+1 >= len(args) {
						return fmt.Errorf("ssh sign program: flag -%c requires a value", c)
					}
					i++
					val = args[i]
				}
				if c == 'Y' {
					if val != expectedAction {
						return fmt.Errorf("ssh sign program: conflicting -Y action %q (want %q)", val, expectedAction)
					}
					seenAction = true
				}
				j = len(arg)
			default:
				return fmt.Errorf("ssh sign program: disallowed flag -%c in %s mode", c, expectedAction)
			}
		}
	}
	if !seenAction {
		return fmt.Errorf("ssh sign program: missing -Y %s action", expectedAction)
	}
	return nil
}

func parseSignModeArgs(args []string) (*signModeArgs, error) {
	var parsed signModeArgs
	var seenNamespace bool
	var seenBuffer bool
	afterDoubleDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !afterDoubleDash && arg == "--" {
			afterDoubleDash = true
			continue
		}
		if afterDoubleDash || arg == "-" || len(arg) < 2 || arg[0] != '-' {
			if seenBuffer {
				return nil, fmt.Errorf("ssh sign program: unexpected extra positional argument %q", arg)
			}
			parsed.bufferFile = arg
			seenBuffer = true
			continue
		}
		if strings.HasPrefix(arg, "--") {
			return nil, fmt.Errorf("ssh sign program: unsupported option %q in sign mode", arg)
		}
		for j := 1; j < len(arg); j++ {
			c := arg[j]
			switch c {
			case 'U', 'q':
				if c == 'U' {
					parsed.useAgent = true
				}
			case 'Y', 'n', 'f':
				var val string
				if j+1 < len(arg) {
					val = arg[j+1:]
				} else {
					if i+1 >= len(args) {
						return nil, fmt.Errorf("ssh sign program: flag -%c requires a value", c)
					}
					i++
					val = args[i]
				}
				switch c {
				case 'Y':
					if val != "sign" {
						return nil, fmt.Errorf("ssh sign program: unexpected -Y action %q", val)
					}
				case 'n':
					if seenNamespace && parsed.namespace != val {
						return nil, fmt.Errorf("ssh sign program: conflicting -n namespaces %q and %q", parsed.namespace, val)
					}
					parsed.namespace = val
					seenNamespace = true
				case 'f':
					parsed.keyFile = val
				}
				j = len(arg)
			default:
				return nil, fmt.Errorf("ssh sign program: unsupported flag -%c in sign mode", c)
			}
		}
	}

	if !seenNamespace || parsed.namespace != "git" {
		return nil, fmt.Errorf("ssh sign program: disallowed namespace %q (only \"git\" is permitted)", parsed.namespace)
	}
	return &parsed, nil
}
