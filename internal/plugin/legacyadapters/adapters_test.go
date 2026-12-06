package legacyadapters

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSupportedPluginsAndReviewedTasks(t *testing.T) {
	require.Equal(t, []string{"cpu-steal-monitor", "ipqa-alert-report", "unlock-test"}, SupportedPlugins())
	for _, adapter := range All() {
		require.NotEmpty(t, adapter.TestedVersions)
	}
	require.Contains(t, ErrUnsupportedLegacyScript.Error(), "migrate to API v2 agentTasks")
	require.Equal(t, []string{"cpuSteal.sample", "ipqa.readArchive", "mediaUnlock.probe"}, ReviewedTasks(
		CPUCommand+"\n -show-active=false\n__IPQA_MANIFEST_BEGIN__",
	))
}

func TestMatchAdaptersAndRejectsUnknownScript(t *testing.T) {
	adapter, input, ok := Match(CPUCommand)
	require.True(t, ok)
	require.Equal(t, "cpuSteal.sample", adapter.Task.Name)
	require.Equal(t, ActionRun, input.Action)

	recoverCmd := "RUN_DIR=\"/tmp/km-unlock-run-42\"\nif [ ! -f \"$RUN_DIR/exit\" ]; then echo \"Probe did not finish; no complete log available\"; exit 1; fi\ncode=$(cat \"$RUN_DIR/exit\"); cat \"$RUN_DIR/output.log\"; exit \"$code\""
	adapter, input, ok = Match(recoverCmd)
	require.True(t, ok)
	require.Equal(t, "mediaUnlock.probe", adapter.Task.Name)
	require.Equal(t, "run-42", input.RunID)
	require.Equal(t, ActionRecover, input.Action)

	cancelCmd := "RUN_DIR=\"/tmp/km-unlock-run-42\"\n[ -d \"$RUN_DIR\" ] && [ -O \"$RUN_DIR\" ] && touch \"$RUN_DIR/cancel\""
	adapter, input, ok = Match(cancelCmd)
	require.True(t, ok)
	require.Equal(t, ActionCancel, input.Action)

	runMediaCmd := "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$HOME/.local/bin:$PATH\"\nexport TERM=dumb NO_COLOR=1\numask 077\nRUN_DIR=\"/tmp/km-unlock-run-9\"\nCONC=\"8\"\nset -- -region 0,1 -m 4 -show-active=false -conc \"$CONC\"\nexit \"$code\""
	adapter, input, ok = Match(runMediaCmd)
	require.True(t, ok)
	require.Equal(t, ActionRun, input.Action)
	require.Equal(t, "run-9", input.RunID)

	manifestCmd := legacyIPQAPrefix + "echo \"__IPQA_MANIFEST_BEGIN__\"\necho \"__IPQA_MANIFEST_END__\""
	adapter, input, ok = Match(manifestCmd)
	require.True(t, ok)
	require.Equal(t, "ipqa.readArchive", adapter.Task.Name)
	require.Contains(t, string(input.Parameters), "list")

	batchCmd := legacyIPQAPrefix + "echo \"__IPQA_BATCH_BEGIN__\"\nif [ -f \"$IPQA_DIR/data/v4/2027-01-15_080000.json\" ]; then\necho \"__IPQA_FILE_BEGIN__|v4|2027-01-15_080000.json\"\nbase64 \"$IPQA_DIR/data/v4/2027-01-15_080000.json\" 2>/dev/null || openssl base64 -in \"$IPQA_DIR/data/v4/2027-01-15_080000.json\" 2>/dev/null\necho \"__IPQA_FILE_END__\"\nfi\necho \"__IPQA_BATCH_END__\""
	adapter, input, ok = Match(batchCmd)
	require.True(t, ok)
	require.Contains(t, string(input.Parameters), "2027-01-15_080000.json")

	alertCmd := "set -u\nSTART_EPOCH=\"100\"\nEND_EPOCH=\"200\"\n\nIPQA_HOME=\"${IPQA_DIR:-$HOME/.ipqa}\"\nALERT_LOG=\"$IPQA_HOME/data/alerts.log\"\ngrep -F 'x' \"$ALERT_LOG\""
	adapter, input, ok = Match(alertCmd)
	require.True(t, ok)
	require.Contains(t, string(input.Parameters), "\"startEpoch\":\"100\"")

	_, _, ok = Match("rm -rf /tmp/arbitrary")
	require.False(t, ok)
}
