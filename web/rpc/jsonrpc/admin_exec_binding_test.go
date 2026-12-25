package jsonrpc

import (
	"slices"
	"testing"

	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/pkg/rpc"
)

func TestAdminExecCredentialTokenBindsExtendedExecutionParams(t *testing.T) {
	req := &rpc.JsonRpcRequest{
		Method: "admin:exec",
		Params: map[string]any{
			"clients":          []string{"node-1"},
			"command":          "/usr/bin/env",
			"args":             []string{"-0"},
			"env":              map[string]string{"FOO": "bar"},
			"cwd":              "/tmp",
			"timeout":          int64(30),
			"max_output_bytes": uint64(4096),
			"run_as_root":      true,
		},
	}
	got, err := bindAdminExecTargets(req)
	if err != nil {
		t.Fatalf("bindAdminExecTargets failed: %v", err)
	}
	want := credentialaction.ExecutionTargets(
		[]string{"node-1"},
		"/usr/bin/env",
		[]string{"-0"},
		map[string]string{"FOO": "bar"},
		"/tmp",
		30,
		4096,
		true,
	)
	if !slices.Equal(got, want) {
		t.Fatalf("targets=%v, want %v", got, want)
	}
	bare := credentialaction.ExecutionTargets([]string{"node-1"}, "/usr/bin/env", nil, nil, "", 0, 0, false)
	if slices.Equal(got, bare) {
		t.Fatal("extended execution parameters must alter bound credential targets")
	}
}
