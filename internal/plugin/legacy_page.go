package plugin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"slices"

	"github.com/komari-monitor/komari/pkg/rpc"
)

type legacyPagePolicy struct {
	file, digest string
	methods      []string
}

var legacyAdminPages = map[string]legacyPagePolicy{
	"load-notification": {
		file: "admin.html", digest: "afecccb9d930786408cdf8a023f29d634f55052fbb0f3063bc65c1c0330ce9f8",
		methods: []string{"getState", "saveRule", "deleteRule", "importLegacy", "testRule", "getTestResult"},
	},
	"komari-traffic-pool": {
		file: "admin.html", digest: "02c356499f915763b440fe5d48e5b49ed85f38b9e2199abe8340a0184cc522b9",
		methods: []string{"getState", "saveGroups", "tickNow", "sendTest"},
	},
}

func legacyAdminPage(short, file string) (*Instance, legacyPagePolicy) {
	policy, ok := legacyAdminPages[short]
	if !ok || file != policy.file || !global.stateStore().get(short).Enabled {
		return nil, legacyPagePolicy{}
	}
	inst := global.instanceFor(short)
	if inst == nil || inst.legacyRPC == nil || inst.ctx.Err() != nil {
		return nil, legacyPagePolicy{}
	}
	return inst, policy
}

func (inst *Instance) prepareLegacyAdminPage() {
	if _, exists := legacyAdminPages[inst.info.Short]; exists && inst.legacyRPC != nil {
		inst.legacyPageToken = rand.Text()
	}
}

// LegacyAdminPageSession identifies an active, approved compatibility page.
func LegacyAdminPageSession(short, file string, document []byte) (uint64, string) {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || scriptSHA256(document) != policy.digest {
		return 0, ""
	}
	return inst.generation, inst.legacyPageToken
}

// CallLegacyAdminPage accepts only this page's approved methods and generation.
// The transport verifies the interactive administrator before calling it.
func CallLegacyAdminPage(ctx context.Context, short, file string, generation uint64, token string, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || inst.generation != generation {
		return nil, rpc.MakeError(rpc.Unavailable, "plugin page changed or is disabled", nil)
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(inst.legacyPageToken)) != 1 {
		return nil, rpc.MakeError(rpc.PermissionDenied, "invalid plugin page session", nil)
	}
	if !slices.ContainsFunc(policy.methods, func(method string) bool { return req.Method == "plugin:"+short+":"+method }) {
		return nil, rpc.MakeError(rpc.PermissionDenied, "operation unavailable on this plugin page", nil)
	}
	return global.rpcHandler(short, req.Method, generation)(ctx, req)
}
