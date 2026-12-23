package plugin

import (
	"fmt"
	"os"
	"strings"
)

// ClassifyWorkerSandboxError maps a sandbox launcher/runtime error onto a
// structured diagnostic code for the admin API and operator troubleshooting.
func ClassifyWorkerSandboxError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "apparmor_restrict_unprivileged_userns"),
		strings.Contains(msg, "apparmor") && strings.Contains(msg, "user namespace"):
		return "USERNS_APPARMOR_RESTRICTED"
	case strings.Contains(msg, "user namespace"),
		strings.Contains(msg, "setting up uid map"),
		strings.Contains(msg, "unshare") && strings.Contains(msg, "eperm"),
		strings.Contains(msg, "operation not permitted"),
		strings.Contains(msg, "permission denied"):
		return "USERNS_RESTRICTED"
	case strings.Contains(msg, "no such file"),
		strings.Contains(msg, "not bundled"),
		strings.Contains(msg, "executable file not found"):
		return "BWRAP_MISSING"
	default:
		return "SANDBOX_CHECK_FAILED"
	}
}

func apparmorUsernsRestricted() bool {
	data, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

func formatWorkerSandboxError(err error, apparmorRestricted bool) error {
	if err == nil {
		return nil
	}
	diag := ClassifyWorkerSandboxError(err)
	if diag == "USERNS_APPARMOR_RESTRICTED" || (diag == "USERNS_RESTRICTED" && apparmorRestricted) {
		return fmt.Errorf("%w (host kernel has kernel.apparmor_restrict_unprivileged_userns=1 without a matching bwrap AppArmor profile; on Debian/Ubuntu run: sudo apt install bubblewrap; on Docker run: deploy/plugin-sandbox/setup-docker-sandbox.sh on the host)", err)
	}
	if diag == "USERNS_RESTRICTED" {
		return fmt.Errorf("%w (host environment blocks unprivileged user namespaces for bubblewrap; on Debian/Ubuntu install bubblewrap, or in Docker run deploy/plugin-sandbox/setup-docker-sandbox.sh on the host)", err)
	}
	return err
}
