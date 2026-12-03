package plugin

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/rpc"
	v1 "github.com/komari-monitor/komari/protocol/v1"
	agentstate "github.com/komari-monitor/komari/web/agent"
	"github.com/stretchr/testify/require"
)

func TestOriginalV1TrafficPoolBillsOnlyExplicitQuotaAndRule(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	database := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "pool-up", Token: "pool-fixture-up", TrafficLimit: 1024, TrafficLimitType: "up"},
		{UUID: "pool-max", Token: "pool-fixture-max", TrafficLimit: 1024, TrafficLimitType: "max"},
		{UUID: "pool-without-rule", Token: "pool-fixture-no-rule", TrafficLimit: 1024},
		{UUID: "pool-without-quota", Token: "pool-fixture-no-quota", TrafficLimitType: "max"},
		{UUID: "pool-hidden", Token: "pool-fixture-hidden", TrafficLimit: 1024, TrafficLimitType: "sum", Hidden: true},
		{UUID: "pool-no-sample", Token: "pool-fixture-no-sample", TrafficLimit: 1024, TrafficLimitType: "sum"},
	}
	require.NoError(t, database.Create(&nodes).Error)
	t.Cleanup(func() {
		for _, node := range nodes {
			agentstate.DeleteLatestReport(node.UUID)
			_ = database.Delete(&models.Client{}, "uuid = ?", node.UUID).Error
		}
	})
	var ids []string
	for _, node := range nodes {
		ids = append(ids, node.UUID)
		if node.UUID != "pool-no-sample" {
			agentstate.RecordReport(v1.Report{UUID: node.UUID, Network: v1.NetworkReport{TotalUp: 10, TotalDown: 20}})
		}
	}
	archive, err := InstallOrStageZip(filepath.Join(dir, legacyTrafficPoolShort+".zip"), "market fixture", legacyTrafficPoolShort, "1.0.0", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(legacyTrafficPoolShort, archive.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	call := func(method string, params any) (any, *rpc.JsonRpcError) {
		method = "plugin:" + legacyTrafficPoolShort + ":" + method
		return global.rpcHandler(legacyTrafficPoolShort, method, RuntimeGeneration(legacyTrafficPoolShort))(context.Background(), rpc.NewRequest(nil, method, params))
	}
	_, rpcErr := call("saveGroups", map[string]any{"groups": []map[string]any{{
		"id": "fixture", "name": "Accounting", "metric": "billed", "nodeIds": ids, "backfill_gb": 1,
	}}})
	require.Nil(t, rpcErr)
	_, rpcErr = call("tickNow", map[string]string{"group_id": "fixture", "aid": "fixture-tick"})
	require.Nil(t, rpcErr)
	var state struct {
		Groups []struct {
			Metric      string
			DisplayUsed int64            `json:"display_used"`
			NodeUsed    map[string]int64 `json:"node_used"`
			LastError   string           `json:"last_error"`
		}
		LastAction struct {
			ID string `json:"aid"`
			OK *bool
		} `json:"last_action"`
	}
	require.Eventually(t, func() bool {
		result, rpcErr := call("getState", nil)
		if rpcErr != nil {
			return false
		}
		encoded, err := json.Marshal(result)
		return err == nil && json.Unmarshal(encoded, &state) == nil && state.LastAction.ID == "fixture-tick" && state.LastAction.OK != nil
	}, 5*time.Second, 50*time.Millisecond)
	require.True(t, *state.LastAction.OK)
	require.Len(t, state.Groups, 1)
	require.Empty(t, state.Groups[0].LastError)
	require.Equal(t, "billed", state.Groups[0].Metric)
	require.EqualValues(t, 30, state.Groups[0].DisplayUsed)
	require.Equal(t, map[string]int64{"pool-up": 10, "pool-max": 20}, state.Groups[0].NodeUsed)
}

func TestOriginalV1TrafficPoolRawCountersAcrossResetAndMissingSamples(t *testing.T) {
	archive := readProviderFixture(t, legacyTrafficPoolShort)
	entry, err := archive.Open("script.js")
	require.NoError(t, err)
	data, err := io.ReadAll(entry)
	require.NoError(t, err)
	require.NoError(t, entry.Close())
	policy := legacyRPCPackages[legacyTrafficPoolShort]
	require.Equal(t, policy.entry, scriptSHA256(data))
	source := policy.entrySource(legacyTrafficPoolShort, data)
	const importServer = `const server = require("server");`
	require.Contains(t, source, importServer)
	source = strings.Replace(source, importServer, `
let series = [];
const server = {
  async call(method, params) {
    if (method !== "public:queryMetrics" || params.aggregation !== "last" || params.fill_empty !== false) {
      throw new Error("raw counters require latest samples");
    }
    return {series};
  },
};`, 1)
	source += `
globalThis.verify = async function () {
  const group = {name:"Raw pool", nodeIds:["a", "b"], metric:"both", reset_mode:"none", thresholds:[]};
  const point = (id, direction, value) => ({entity_id:id, metric_key:"net.total."+direction,
    points:[{time:"2025-01-01T00:00:00Z", value}]});
  const check = async (expected, ...samples) => {
    series = samples;
    await tickGroup(group, {}, {});
    if (group.used !== expected) throw new Error("expected "+expected+" bytes, received "+group.used);
  };
  await check(0, point("a", "up", 100), point("a", "down", 200), point("b", "up", 40));
  await check(25, point("a", "up", 120), point("a", "down", 205));
  await check(25, point("a", "up", null));
  await check(52, point("a", "up", 7), point("a", "down", 215), point("b", "up", 50));
  await check(55, point("a", "up", 10), point("a", "down", 215), point("b", "up", 50));
  return true;
};`
	runtime, err := jsruntime.New(source, jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir()})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.Call("verify"))
}
