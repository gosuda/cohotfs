package runtime

import (
	"fmt"
	"strconv"
	"strings"
)

// PreflightCheck reports host runtime readiness and security isolation status.
type PreflightCheck struct {
	SystemdAvailable         bool     `json:"systemd_available"`
	Linger                   string   `json:"linger"`
	DBUS_SESSION_BUS_ADDRESS string   `json:"dbus_session_bus_address"`
	SuggestedDBUSAddr        string   `json:"suggested_dbus_addr,omitempty"`
	LandlockAvailable        bool     `json:"landlock_available"`
	PtraceScope              int      `json:"ptrace_scope"`
	AppArmorEnabled          bool     `json:"apparmor_enabled"`
	Warnings                 []string `json:"warnings,omitempty"`
	Errors                   []string `json:"errors,omitempty"`
}

type linuxPreflightInput struct {
	systemdAvailable bool
	linger           string
	dbusEnv          string
	userBusSocket    string
	userBusExists    bool
	landlockOK       bool
	ptraceScope      int
	appArmorEnabled  bool
	appArmorProfile  string
}

func evaluateLinuxPreflight(in linuxPreflightInput) PreflightCheck {
	res := PreflightCheck{
		SystemdAvailable:         in.systemdAvailable,
		Linger:                   in.linger,
		DBUS_SESSION_BUS_ADDRESS: strings.TrimSpace(in.dbusEnv),
		LandlockAvailable:        in.landlockOK,
		PtraceScope:              in.ptraceScope,
		AppArmorEnabled:          in.appArmorEnabled,
	}

	if !in.systemdAvailable {
		if res.Linger == "" {
			res.Linger = "unknown"
		}
		res.Warnings = append(res.Warnings, "systemd user manager not detected; background workers will use setsid detachment")
	} else {
		switch res.Linger {
		case "yes":
		case "no":
			res.Errors = append(res.Errors, "systemd linger is disabled (Linger=no); run 'loginctl enable-linger' or pass --allow-ephemeral-session")
		default:
			res.Linger = "unknown"
			res.Warnings = append(res.Warnings, "unable to determine systemd linger state; verify 'loginctl show-user --property=Linger'")
		}

		if res.DBUS_SESSION_BUS_ADDRESS == "" {
			if in.userBusExists && in.userBusSocket != "" {
				res.SuggestedDBUSAddr = "unix:path=" + in.userBusSocket
				res.Warnings = append(res.Warnings, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS is unset; defaulting to %s", res.SuggestedDBUSAddr))
			} else if in.userBusSocket != "" {
				res.Warnings = append(res.Warnings, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS is unset and %s was not found", in.userBusSocket))
			}
		}
	}

	if !in.landlockOK {
		res.Warnings = append(res.Warnings, "Landlock LSM is unavailable (requires Linux 5.13+ with landlock enabled); rungvx host filesystem lockdown will be reduced")
	}

	if in.ptraceScope > 1 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("kernel.yama.ptrace_scope=%d (> 1) may interfere with systrap sandboxing", in.ptraceScope))
	}

	if in.appArmorEnabled {
		prof := strings.TrimSpace(in.appArmorProfile)
		if prof != "" && prof != "unconfined" && strings.Contains(prof, "(enforce)") {
			res.Warnings = append(res.Warnings, fmt.Sprintf("enforcing AppArmor profile %q is active and may restrict rungvx sandboxing", prof))
		}
	}

	return res
}

func parseLSMLandlock(raw string) bool {
	for _, entry := range strings.Split(strings.TrimSpace(raw), ",") {
		if strings.TrimSpace(entry) == "landlock" {
			return true
		}
	}
	return false
}

func parsePtraceScope(raw string) (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return -1, false
	}
	return v, true
}

func parseAppArmorEnabled(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.EqualFold(s, "Y") || s == "1"
}
