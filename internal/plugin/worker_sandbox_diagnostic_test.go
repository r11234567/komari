package plugin

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClassifyAndFormatWorkerSandboxError(t *testing.T) {
	require.Equal(t, "", ClassifyWorkerSandboxError(nil))
	require.Equal(t, "USERNS_RESTRICTED", ClassifyWorkerSandboxError(errors.New("bwrap: setting up uid map: Permission denied")))
	require.Equal(t, "USERNS_APPARMOR_RESTRICTED", ClassifyWorkerSandboxError(errors.New("kernel.apparmor_restrict_unprivileged_userns=1")))
	require.Equal(t, "BWRAP_MISSING", ClassifyWorkerSandboxError(errors.New("stat /usr/bin/bwrap: no such file or directory")))
	require.Equal(t, "SANDBOX_CHECK_FAILED", ClassifyWorkerSandboxError(errors.New("unexpected exit code 2")))

	formatted := formatWorkerSandboxError(errors.New("bwrap: setting up uid map: Permission denied"), true)
	require.Error(t, formatted)
	require.True(t, strings.Contains(formatted.Error(), "apparmor_restrict_unprivileged_userns=1"))
	require.Equal(t, "USERNS_APPARMOR_RESTRICTED", ClassifyWorkerSandboxError(formatted))
}
