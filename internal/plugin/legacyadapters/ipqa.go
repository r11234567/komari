package legacyadapters

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// IPQAAdapter translates the audited ipqa-alert-report archive shell contract to ipqa.readArchive.
var IPQAAdapter = Adapter{
	ID:             "ipqa-alert-report-v1",
	PluginShort:    "ipqa-alert-report",
	TestedVersions: "1.x",
	Task:           pluginjob.TaskKey{Name: "ipqa.readArchive", Version: 1},
	Detailed:       true,
	Markers:        []string{"__IPQA_MANIFEST_BEGIN__", "__IPQA_STATUS__|OK", "__IPQA_BATCH_BEGIN__"},
	Decode:         decodeIPQATask,
	Project:        projectIPQATask,
}

var legacyIPQAAlertHeader = regexp.MustCompile(`^set -u\nSTART_EPOCH="([0-9]{1,12})"\nEND_EPOCH="([0-9]{1,12})"\n\nIPQA_HOME="\$\{IPQA_DIR:-\$HOME/\.ipqa\}"\nALERT_LOG="\$IPQA_HOME/data/alerts\.log"\n`)
var legacyIPQABatchEntry = regexp.MustCompile(`^if \[ -f "\$IPQA_DIR/data/v([46])/([0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6}\.json)" \]; then$`)

const legacyIPQAPrefix = `IPQA_DIR="${IPQA_DIR:-$HOME/.ipqa}"
[ ! -d "$IPQA_DIR" ] && IPQA_DIR="/root/.ipqa"
`

func decodeIPQATask(command string) (Input, bool) {
	// These fields select data from the node's dedicated export. The legacy
	// command is discarded before the validated request is queued.
	request := &pluginjobv1.IpqaArchiveRequest{}
	switch {
	case strings.HasPrefix(command, legacyIPQAPrefix+`echo "__IPQA_MANIFEST_BEGIN__"`+"\n") &&
		strings.HasSuffix(command, "\n"+`echo "__IPQA_MANIFEST_END__"`):
		request.Operation = &pluginjobv1.IpqaArchiveRequest_List{List: true}
	case strings.HasPrefix(command, legacyIPQAPrefix+`echo "__IPQA_BATCH_BEGIN__"`+"\n"):
		files, ok := decodeIPQAFiles(strings.TrimPrefix(command, legacyIPQAPrefix+`echo "__IPQA_BATCH_BEGIN__"`+"\n"))
		if !ok {
			return Input{}, false
		}
		request.Operation = &pluginjobv1.IpqaArchiveRequest_Read{Read: &pluginjobv1.IpqaArchiveSelection{Files: files}}
	default:
		window := legacyIPQAAlertHeader.FindStringSubmatch(command)
		if len(window) != 3 || !strings.HasSuffix(strings.TrimRight(command, " \t\n"), `' "$ALERT_LOG"`) {
			return Input{}, false
		}
		start, _ := strconv.ParseInt(window[1], 10, 64)
		end, _ := strconv.ParseInt(window[2], 10, 64)
		request.Operation = &pluginjobv1.IpqaArchiveRequest_Alerts{Alerts: &pluginjobv1.IpqaAlertWindow{StartEpoch: start, EndEpoch: end}}
	}
	data, err := protojson.Marshal(request)
	return Input{Parameters: data, Action: ActionRun}, err == nil
}

func decodeIPQAFiles(body string) ([]*pluginjobv1.IpqaArchiveKey, bool) {
	lines := strings.Split(body, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	if lines[len(lines)-1] != `echo "__IPQA_BATCH_END__"` || (len(lines)-1)%5 != 0 ||
		len(lines) < 6 || (len(lines)-1)/5 > pluginjob.MaxIPQAArchiveSelection {
		return nil, false
	}
	files := make([]*pluginjobv1.IpqaArchiveKey, 0, (len(lines)-1)/5)
	for i := 0; i < len(lines)-1; i += 5 {
		match := legacyIPQABatchEntry.FindStringSubmatch(lines[i])
		if len(match) != 3 {
			return nil, false
		}
		path := `"$IPQA_DIR/data/v` + match[1] + "/" + match[2] + `"`
		if lines[i+1] != `echo "__IPQA_FILE_BEGIN__|v`+match[1]+"|"+match[2]+`"` ||
			lines[i+2] != "base64 "+path+" 2>/dev/null || openssl base64 -in "+path+" 2>/dev/null" ||
			lines[i+3] != `echo "__IPQA_FILE_END__"` || lines[i+4] != "fi" {
			return nil, false
		}
		family := uint32(4)
		if match[1] == "6" {
			family = 6
		}
		files = append(files, &pluginjobv1.IpqaArchiveKey{IpFamily: family, Name: match[2]})
	}
	return files, true
}

func projectIPQATask(value proto.Message) (string, bool) {
	result, ok := value.(*pluginjobv1.IpqaArchiveResult)
	if !ok {
		return "", false
	}
	var output strings.Builder
	switch op := result.Operation.(type) {
	case *pluginjobv1.IpqaArchiveResult_Alerts:
		if !op.Alerts.LogPresent {
			return "__IPQA_STATUS__|NOT_FOUND\n", true
		}
		output.WriteString("__IPQA_STATUS__|OK\n")
		for _, alert := range op.Alerts.Alerts {
			output.WriteString(alert.Line)
			output.WriteByte('\n')
		}
	case *pluginjobv1.IpqaArchiveResult_List:
		output.WriteString("__IPQA_MANIFEST_BEGIN__\n")
		for _, entry := range op.List.Entries {
			fmt.Fprintf(&output, "__IPQA_ENTRY__|v%d|%s|%d|%d\n", entry.Key.IpFamily, entry.Key.Name, entry.Size, entry.ModifiedEpoch)
		}
		output.WriteString("__IPQA_MANIFEST_END__\n")
	case *pluginjobv1.IpqaArchiveResult_Read:
		output.WriteString("__IPQA_BATCH_BEGIN__\n")
		for _, entry := range op.Read.Entries {
			fmt.Fprintf(&output, "__IPQA_FILE_BEGIN__|v%d|%s\n%s\n__IPQA_FILE_END__\n",
				entry.Key.IpFamily, entry.Key.Name, base64.StdEncoding.EncodeToString([]byte(entry.Json)))
		}
		output.WriteString("__IPQA_BATCH_END__\n")
	default:
		return "", false
	}
	return output.String(), true
}
