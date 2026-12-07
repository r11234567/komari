package legacyadapters

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
)

// CPUCommand is the complete legacy awk command mapped to cpuSteal.sample.
const CPUCommand = `LC_ALL=C awk 'NR==1 && $1=="cpu" {total=0;for(i=2;i<=9;i++)total+=$i;printf("STEALV1 %.0f %.0f\n",total,$9);exit}' /proc/stat`

// ErrUnsupportedLegacyScript indicates a legacy shell command does not match any
// explicitly audited legacy task adapter.
var ErrUnsupportedLegacyScript = errors.New("unsupported legacy shell script: no matching versioned adapter (upgrade the plugin or migrate to API v2 agentTasks)")

// Action classifies whether a legacy command starts, recovers, or cancels a run.
type Action uint8

const (
	ActionRun Action = iota
	ActionRecover
	ActionCancel
)

// Input holds validated parameters extracted from an audited legacy script.
type Input struct {
	Parameters []byte
	RunID      string
	Action     Action
}

// Adapter translates a specific legacy plugin's fixed shell command contract
// into a typed, sandboxed komari.pluginjob.v1 task and projects the result back.
type Adapter struct {
	ID             string
	PluginShort    string
	TestedVersions string
	Task           pluginjob.TaskKey
	Detailed       bool
	Markers        []string
	Decode         func(string) (Input, bool)
	Project        func(proto.Message) (string, bool)
}

// CPUAdapter maps the fixed /proc/stat CPU steal snippet used by cpu-steal-monitor
// onto the zero-SSH policy task proc.sample@1.
var CPUAdapter = Adapter{
	ID:             "cpu-steal-v1",
	PluginShort:    "cpu-steal-monitor",
	TestedVersions: "1.x",
	Task:           pluginjob.TaskKey{Name: "proc.sample", Version: 1},
	Markers:        []string{CPUCommand},
	Decode: func(command string) (Input, bool) {
		return Input{Parameters: []byte(`{"metric":"cpu"}`), Action: ActionRun}, command == CPUCommand
	},
	Project: func(value proto.Message) (string, bool) {
		sample, _ := value.(*pluginjobv1.CpuStealSampleResult)
		if sample == nil {
			return "", false
		}
		return fmt.Sprintf("STEALV1 %d %d", sample.TotalTicks, sample.StealTicks), true
	},
}

var registry = []Adapter{
	CPUAdapter,
	MediaAdapter,
	IPQAAdapter,
}

// All returns the ordered list of explicit legacy task adapters.
func All() []Adapter {
	return append([]Adapter(nil), registry...)
}

// SupportedPlugins returns the sorted list of legacy plugin short names that
// have explicit typed-task adapters.
func SupportedPlugins() []string {
	seen := make(map[string]struct{}, len(registry))
	names := make([]string, 0, len(registry))
	for _, adapter := range registry {
		if adapter.PluginShort == "" {
			continue
		}
		if _, ok := seen[adapter.PluginShort]; ok {
			continue
		}
		seen[adapter.PluginShort] = struct{}{}
		names = append(names, adapter.PluginShort)
	}
	slices.Sort(names)
	return names
}

// Match attempts to decode an audited legacy shell command into a typed Input.
func Match(command string) (Adapter, Input, bool) {
	if len(command) > 8<<10 {
		return Adapter{}, Input{}, false
	}
	normalized := strings.ReplaceAll(command, "\r\n", "\n")
	for _, adapter := range registry {
		if input, ok := adapter.Decode(normalized); ok {
			return adapter, input, true
		}
	}
	return Adapter{}, Input{}, false
}

// ReviewedTasks scans static JavaScript source text for known legacy task markers.
func ReviewedTasks(source string) []string {
	tasks := make(map[string]struct{})
	for _, adapter := range registry {
		for _, marker := range adapter.Markers {
			if strings.Contains(source, marker) {
				tasks[adapter.Task.Name] = struct{}{}
				break
			}
		}
	}
	out := make([]string, 0, len(tasks))
	for name := range tasks {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
