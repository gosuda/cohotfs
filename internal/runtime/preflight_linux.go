//go:build linux

package runtime

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// CheckHostPreflight inspects Linux host capabilities required for cohotfs
// workers and rungvx sandboxes: systemd linger, D-Bus session bus, Landlock
// LSM, kernel.yama.ptrace_scope, and AppArmor status.
func CheckHostPreflight(ctx context.Context) PreflightCheck {
	uid := os.Getuid()
	systemdAvail := dirExists("/run/systemd/system")
	linger := "unknown"
	if systemdAvail {
		linger = detectSystemdLinger(ctx, uid)
	}

	busPath := fmt.Sprintf("/run/user/%d/bus", uid)
	busExists := socketExists(busPath)

	ptraceScope := -1
	if data, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil {
		if val, ok := parsePtraceScope(string(data)); ok {
			ptraceScope = val
		}
	}

	appArmorEnabled := false
	if data, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil {
		appArmorEnabled = parseAppArmorEnabled(string(data))
	}
	appArmorProfile := ""
	if appArmorEnabled {
		for _, p := range []string{"/proc/self/attr/apparmor/current", "/proc/self/attr/current"} {
			if data, err := os.ReadFile(p); err == nil {
				appArmorProfile = strings.TrimSpace(string(data))
				break
			}
		}
	}

	return evaluateLinuxPreflight(linuxPreflightInput{
		systemdAvailable: systemdAvail,
		linger:           linger,
		dbusEnv:          os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
		userBusSocket:    busPath,
		userBusExists:    busExists,
		landlockOK:       detectLandlockAvailable(),
		ptraceScope:      ptraceScope,
		appArmorEnabled:  appArmorEnabled,
		appArmorProfile:  appArmorProfile,
	})
}

func detectSystemdLinger(ctx context.Context, uid int) string {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, "loginctl", "show-user", strconv.Itoa(uid), "--property=Linger", "--value")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err == nil {
		val := strings.ToLower(strings.TrimSpace(stdout.String()))
		if val == "yes" || val == "no" {
			return val
		}
	}

	if u, err := user.Current(); err == nil && u.Username != "" {
		lingerFile := filepath.Join("/var/lib/systemd/linger", u.Username)
		if _, err := os.Stat(lingerFile); err == nil {
			return "yes"
		} else if os.IsNotExist(err) {
			return "no"
		}
	}
	return "unknown"
}

func detectLandlockAvailable() bool {
	abi, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		unix.LANDLOCK_CREATE_RULESET_VERSION,
	)
	if errno == 0 && abi >= 1 {
		return true
	}
	if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
		return false
	}
	if data, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		return parseLSMLandlock(string(data))
	}
	return false
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func socketExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}
