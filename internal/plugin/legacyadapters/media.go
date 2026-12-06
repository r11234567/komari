package legacyadapters

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// MediaAdapter translates the audited unlock-test shell probe contract to mediaUnlock.probe.
var MediaAdapter = Adapter{
	ID:             "unlock-test-v1",
	PluginShort:    "unlock-test",
	TestedVersions: "1.x",
	Task:           pluginjob.TaskKey{Name: "mediaUnlock.probe", Version: 1},
	Detailed:       true,
	Markers:        []string{` -show-active=false`},
	Decode:         decodeMediaTask,
	Project:        projectMediaTask,
}

var legacyMediaRunLine = regexp.MustCompile(`(?m)^RUN_DIR="/tmp/km-unlock-([a-zA-Z0-9-]{1,100})"$`)
var legacyMediaArgsLine = regexp.MustCompile(`(?m)^set -- -region ([0-9]{1,2}(?:,[0-9]{1,2}){0,11})(?: -m ([46]))? -show-active=false -conc "\$CONC"$`)
var legacyMediaConcurrency = regexp.MustCompile(`(?m)^CONC="(0|[1-9][0-9]{0,2})"$`)

func decodeMediaTask(command string) (Input, bool) {
	command = strings.TrimRight(command, " \t\n")
	lines := strings.Split(command, "\n")
	// These are compatibility signatures. Trimming indentation and ignoring
	// whole-line comments here cannot change any executed command.
	normalized := lines[:0]
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			normalized = append(normalized, line)
		}
	}
	command = strings.Join(normalized, "\n")
	runs := legacyMediaRunLine.FindAllStringSubmatch(command, 2)
	if len(runs) != 1 {
		return Input{}, false
	}
	runID := runs[0][1]
	first, tail, _ := strings.Cut(command, "\n")
	if first == runs[0][0] {
		switch tail {
		case `if [ ! -f "$RUN_DIR/exit" ]; then echo "Probe did not finish; no complete log available"; exit 1; fi
code=$(cat "$RUN_DIR/exit"); cat "$RUN_DIR/output.log"; exit "$code"`:
			return Input{RunID: runID, Action: ActionRecover}, true
		case `[ -d "$RUN_DIR" ] && [ -O "$RUN_DIR" ] && touch "$RUN_DIR/cancel"`:
			return Input{RunID: runID, Action: ActionCancel}, true
		}
	}
	args := legacyMediaArgsLine.FindAllStringSubmatch(command, 2)
	concurrency := legacyMediaConcurrency.FindAllStringSubmatch(command, 2)
	if len(args) != 1 || len(concurrency) != 1 || !strings.HasSuffix(command, "\nexit \"$code\"") {
		return Input{}, false
	}
	concurrent, _ := strconv.Atoi(concurrency[0][1])
	if concurrent > 200 || !strings.HasPrefix(command, "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$HOME/.local/bin:$PATH\"\nexport TERM=dumb NO_COLOR=1\numask 077\n"+runs[0][0]+"\n") {
		return Input{}, false
	}
	// The body is never evaluated. The only fields crossing the transport are
	// catalog groups and the IP mode. The installed probe limits concurrency.
	request := &pluginjobv1.MediaUnlockProbeRequest{}
	switch args[0][2] {
	case "4":
		request.IpMode = 4
	case "6":
		request.IpMode = 6
	}
	for _, field := range strings.Split(args[0][1], ",") {
		group, _ := strconv.ParseUint(field, 10, 32)
		request.Groups = append(request.Groups, uint32(group))
	}
	data, err := protojson.Marshal(request)
	return Input{Parameters: data, RunID: runID, Action: ActionRun}, err == nil
}

func projectMediaTask(value proto.Message) (string, bool) {
	result, ok := value.(*pluginjobv1.MediaUnlockProbeResult)
	if !ok {
		return "", false
	}
	var output strings.Builder
	var group, family uint32
	var subgroup string
	for _, entry := range result.Services {
		if group != entry.Group || family != entry.IpFamily || subgroup != entry.Subgroup {
			group, family, subgroup = entry.Group, entry.IpFamily, entry.Subgroup
			fmt.Fprintf(&output, "[ %s (IPv%d) ] ===\n", pluginjob.MediaUnlockGroupName(group), family)
			if subgroup != "" {
				fmt.Fprintf(&output, "[ %s ] ===\n", subgroup)
			}
		}
		status := "ERR"
		switch entry.Status {
		case pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE:
			status = "YES"
		case pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_UNAVAILABLE:
			status = "NO"
		case pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_RESTRICTED:
			status = "Restricted"
		case pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_BANNED:
			status = "Banned"
		}
		fmt.Fprintf(&output, "%s  %s", entry.Service, status)
		if entry.Region != "" {
			fmt.Fprintf(&output, " (Region: %s)", entry.Region)
		}
		output.WriteByte('\n')
	}
	return output.String(), true
}
