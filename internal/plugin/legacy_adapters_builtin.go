package plugin

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

// This catalog wires existing releases to reusable host interfaces. Policies
// for the regular V1 runtime and V2 are independent of the catalog.
func registerLegacyAdapters(registry *legacyAdapterRegistry) {
	registry.register(legacyAdapter{
		short: "api", zip: "99147d93bff3f5123a5cb86539a023a41332c770da529d23c57bd0683eaba125", entry: "019f8e004e47d03236c3fc189894dacd64ea57d0befd9433172567af04a6d8a0",
		rpc: legacyRPCPolicy{
			reads:      []string{"common:getNodesLatestStatus", "public:getPingRecords", "public:getPublicPingTasks", "public:getPublicSettings", "public:getRecordsByUUID", "public:getVersion"},
			operations: map[string]legacyRPCOperation{"admin:listClients": legacyRequestOnly(legacyVisibleClientList)},
		},
		transformEntry: legacyEntryEdit(legacyAPIEntry), reserveRoute: isLegacyOpenAPIPath,
	})
	registry.register(legacyAdapter{
		short: legacyAvailabilityShort, zip: "7c333a361305ea61275127e0e7498eab533eae6e3ffde9b32dc77408d19d4ebf", entry: "1696221be24405ccb9e08cc09abf42f35c59ce791876a1c24e65c6a231f3f62f",
		rpc:            legacyRPCPolicy{presence: true, intrinsicReads: map[string]legacyRPCOperation{"compat:visibleAvailabilityNodes": legacyAvailabilityNodes}},
		transformEntry: legacyEntryEdit(legacyAvailabilityEntry), reserveRoute: isLegacyAvailabilityRoute,
	})
	registry.register(legacyAdapter{
		short: "cf-ddns", zip: "2fcd38b71bcccaec19a4ed4d7bb281835ee8adaf043813a4852db18b017383d1", entry: "fa80ddec3a42e48073e8ec9dc2c343146cc1153d819ed30e0ba9e2e19e899ebc",
		rpc: legacyRPCPolicy{notifications: true, redirects: denyLegacyRedirect, reads: []string{"common:getNodesLatestStatus"},
			operations: map[string]legacyRPCOperation{"common:getNodes": legacyRequestOnly(legacyDDNSNodes)}},
		transformEntry: legacyEntryEdit(legacyCFDDNSEntryEdits.Replace),
		pages: legacyPageSet(legacyPagePolicy{file: "admin.html", digest: "74537a26a9b816eb104e3bb04f3fab08637e65970df112d1a6dbff7e5b8c0e77",
			httpRoutes: []string{"GET /cf-ddns/status", "GET /cf-ddns/nodes", "GET /cf-ddns/dnspod-lines", "GET /cf-ddns/huaweicloud-lines",
				"GET /cf-ddns/records", "PUT /cf-ddns/records", "GET /cf-ddns/logs", "DELETE /cf-ddns/logs", "POST /cf-ddns/sync"}}),
	})
	registry.register(legacyAdapter{
		short: legacyCloudflareShort, zip: "7ecba07a0d8dda6d30785e02aa1fe573126dd4c089cd3021ccb1a8845fa3844b", entry: "02d241d7a41799d287ab6dff42f13e3d078483f29e903891b8715ca0dc1478d4",
		requireReviewed: errors.New("Cloudflare DDNS requires the reviewed, zone-scoped compatibility package"),
		rpc:             legacyRPCPolicy{redirects: denyLegacyRedirect, operations: map[string]legacyRPCOperation{"admin:listClients": legacyRequestOnly(legacyCloudflareClients)}},
		transformEntry:  legacyEntryEdit(legacyCloudflareEntryEdits.Replace),
		moduleLoader:    func(inst *Instance) require.SourceLoader { return inst.legacyCloudflareLoader },
		bindServer:      bindLegacyCloudflareConfig,
		pages: legacyPageSet(legacyPagePolicy{file: "web/index.html", digest: "8a16308fc4abe8ac81ecfd09c9104039be9a09f8d649db0ec59a8136c1c9ecf7",
			transform: legacyCloudflarePageEdits.Replace,
			httpRoutes: []string{"GET " + legacyCloudflarePath + "/state", "GET " + legacyCloudflarePath + "/clients",
				"POST " + legacyCloudflarePath + "/config", "POST " + legacyCloudflarePath + "/test", "POST " + legacyCloudflarePath + "/sync"}}),
		assets: map[string]legacyPageAsset{
			"icon.svg":   {digest: "9e0f11b450fe88cad38e388df4a5256e532ce40dfcd0f35bdeaf45abfdaea1a3", mime: "image/svg+xml"},
			"web/app.js": {digest: "44f1b952af35a09ae03ca93d72acfb5a28524dfe07136d46b4aaaadda2accc07", mime: "text/javascript; charset=utf-8", transform: legacyCloudflareScriptSource, public: true},
		},
	})
	registry.register(legacyAdapter{
		short: "domain-watch", zip: "e0e34b976c912335bd5bdf1ed295c9d32eb49e19762ebc866020d893979e5284", entry: "32e5fd6595fbce7dd54181fde23a362c55d383d0d8a4edc19315d8919cc26cb9",
		rpc:            legacyRPCPolicy{notifications: true, redirects: sameOriginLegacyRedirect, iframeOnly: true},
		transformEntry: legacyEntryEdit(legacyDomainWatchEntryEdits.Replace),
		pages: legacyPageSet(legacyPagePolicy{file: "admin.html", digest: "ed105db7edb6757a949194451375c5d998604b284360d08cbf9f5423d5143b8b",
			transform:  legacyDomainWatchPageEdits.Replace,
			httpRoutes: []string{"GET /api/plugin/whois", "POST /api/plugin/domainwatch/test-notify", "POST /api/plugin/domainwatch/check"}}),
	})
	registry.register(legacyAdapter{
		short: cpuStealPluginID, zip: cpuStealPackageSHA256, entry: legacyCPUScriptSHA256,
		agent: &legacyAgentAdapter{
			tasks:   []pluginjobv1.PluginTask{pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE},
			methods: []string{"common:getNodes", "public:getPublicSettings", "admin:exec", "admin:getTaskResultsByTaskId"},
			call:    cpuCompatibilityCall,
		},
	})
	registry.register(legacyAdapter{
		short: "ipqa-alert-report", zip: legacyIPQAZIP, entry: legacyIPQAEntry,
		agent: &legacyAgentAdapter{
			tasks:   []pluginjobv1.PluginTask{pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT},
			methods: []string{"common:getNodes", "public:getPublicSettings", "compat:ipqaReadSnapshot", "compat:ipqaReadResult"},
			call:    ipqaCompatibilityCall,
		},
		rpc: legacyRPCPolicy{notifications: true}, transformEntry: legacyIPQASource, reserveRoute: isLegacyIPQARoute,
	})
	registry.register(legacyAdapter{
		short: legacyUnlockShort, zip: legacyUnlockZIP, entry: legacyUnlockEntry,
		requireReviewed: ErrPluginJobPackage,
		agent: &legacyAgentAdapter{
			tasks:   []pluginjobv1.PluginTask{legacyUnlockTask},
			methods: []string{"compat:unlockNodes", "compat:unlockReadyNodes", "compat:unlockStart", "compat:unlockResult", "compat:unlockCancel"},
			call:    legacyUnlockCall,
		},
		rpc: legacyRPCPolicy{iframeOnly: true}, transformEntry: legacyUnlockEntrySource,
		moduleLoader: func(inst *Instance) require.SourceLoader { return inst.legacyUnlockLoader },
		pages: legacyPageSet(legacyPagePolicy{file: legacyUnlockPage, digest: legacyUnlockPageDigest,
			httpRoutes: []string{"GET " + legacyUnlockPath + "/snapshot", "POST " + legacyUnlockPath + "/probe"}}),
		addedPages: []models.PluginPage{{File: legacyUnlockPublicPage, Type: models.PageTypeIframe, Visibility: models.PageVisibilityPublic,
			Title: map[string]string{"zh-CN": "解锁矩阵", "en": "Unlock Matrix"}}},
	})
	registry.register(legacyAdapter{
		short: legacyUsageReportsShort, zip: "c94d48d47fbf3e4ef3f3e1b6376ac2901e69f3961b6baef0bf524db4b425c826", entry: "ea1bae0dd85e717ba130e3fb320562ed034188e91ca793261ef61527cec7aa4d",
		rpc: legacyRPCPolicy{notifications: true, reads: []string{"public:getPingMetricStats", "public:queryMetrics"},
			readScope:  legacyReportMetricScope,
			operations: map[string]legacyRPCOperation{"common:getNodes": legacyReportInventory, "common:getNodesLatestStatus": legacyReportInventory}},
		transformEntry: legacyEntryEdit(legacyUsageReportsSource), bindServer: bindLegacyReportTime,
		reserveRoute: func(method, path string) bool {
			return method == http.MethodGet && path == legacyUsageReportsPath+"/export" || method == http.MethodPost && path == legacyUsageReportsPath+"/events"
		},
		pages: legacyPageSet(legacyPagePolicy{file: legacyUsageReportsPage, digest: "37717c28c9b6a470d19c14a8f33c5353ac6dd97c072ae035cd7f595306c94ba6",
			transform: legacyUsageReportsPageEdits.Replace, embedded: legacyUsageReportsEmbeddedPage,
			httpRoutes: []string{"GET " + legacyUsageReportsPath + "/status", "GET " + legacyUsageReportsPath + "/jobs", "POST " + legacyUsageReportsPath + "/action"}}),
		addedPages: []models.PluginPage{{File: legacyUsageReportsPage, Type: models.PageTypeIframe, Visibility: models.PageVisibilityAdmin,
			Title: map[string]string{"zh-CN": "日报与周报", "en": "Daily & Weekly Reports"}}},
	})
	registry.register(legacyAdapter{
		short: legacyTrafficPoolShort, zip: "7db46fe2637819b583b8fc8f876502dc823f398711363eb31e37c978f3a99077", entry: "0921a0351ca487d636a9b080c26d09a8d7263af0554fefe66c3a659778139a51",
		rpc: legacyRPCPolicy{notifications: true, reads: []string{"common:getNodes", "public:queryMetrics"},
			operations: map[string]legacyRPCOperation{"compat:trafficPoolCycle": legacyTrafficPoolCycle}},
		transformEntry: legacyEntryEdit(legacyTrafficPoolEntry), assets: legacyRadixAssets,
		pages: legacyPageSet(legacyPagePolicy{file: "admin.html", digest: "02c356499f915763b440fe5d48e5b49ed85f38b9e2199abe8340a0184cc522b9",
			transform: legacyTrafficPoolLabels.Replace, methods: []string{"getState", "saveGroups", "tickNow", "sendTest"}}),
	})
	registry.register(legacyAdapter{
		short: "load-notification", zip: "746f067ba266b0dbf08c2b1090e3215466a2ec87d63d2558f86692de82b7be69", entry: "34ba81722b1e08da93e95910ad34a7cc144f0c15029c89d5c68a7c33eab8cefa",
		rpc: legacyRPCPolicy{notifications: true, reads: []string{"common:getNodes", "public:listMetricDefinitions", "public:queryMetrics"},
			readAliases: map[string]string{"admin:listMetricDefinitions": "public:listMetricDefinitions"},
			operations:  map[string]legacyRPCOperation{"admin:dbQuery": legacyLoadRules}},
		transformEntry: legacyEntryEdit(legacyLoadNotificationSource), assets: legacyRadixAssets,
		pages: legacyPageSet(legacyPagePolicy{file: "admin.html", digest: "afecccb9d930786408cdf8a023f29d634f55052fbb0f3063bc65c1c0330ce9f8",
			methods: []string{"getState", "saveRule", "deleteRule", "importLegacy", "testRule", "getTestResult"}}),
	})
	registry.register(legacyAdapter{
		short: "mjpeg", zip: "94b6cb3952da82ed91dfec4781332c57bb19d3937b936a725a483aa17a4180d1", entry: "18fb77044233638e70382f6bb244a2543e7a03a216211da3d61e6093f6d9e0ba",
		rpc:          legacyRPCPolicy{reads: []string{"common:getNodes", "common:getNodesLatestStatus", "common:getPublicInfo"}},
		reserveRoute: func(method, path string) bool { return method == http.MethodGet && path == legacyMJPEGPath },
	})
	registry.register(legacyAdapter{
		short: legacyForecastShort, zip: "3d7a8d1227036ddd9d6b2171abcb9576bfb1e4ba1404ad386a8d5eaeca879b04", entry: "558f152a27b738ac12fcb14a41f509cd7c81dc568e80cbaa4177d14a66f8dea7",
		rpc: legacyRPCPolicy{operations: map[string]legacyRPCOperation{"compat:forecastNodes": func(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
			return legacyForecastInventory(ctx)
		}}},
		transformEntry: legacyEntryEdit(legacyForecastSource),
		reserveRoute:   func(method, path string) bool { return method == http.MethodGet && path == legacyForecastOverview },
	})
	registry.register(legacyAdapter{
		short: "traffic-report", zip: "8c8ff265cdfcb005f5e90e9aaa58c142b17f1cc919a498b297c1286f8aa1c4d7", entry: "dbf43cb912e25fe0c12dea30b4cc1c2d077da2522dee019e3479a6c7b886873c",
		rpc:            legacyRPCPolicy{notifications: true, reads: []string{"common:getNodes", "public:queryMetrics"}},
		transformEntry: legacyEntryEdit(legacyTrafficReportSource),
	})
	registry.register(legacyAdapter{
		short: legacyRegionPlugin, zip: legacyRegionZIP, entry: legacyRegionEntry,
		requireReviewed: errors.New("region override package does not match the reviewed release"),
		configureNative: (*Instance).prepareLegacyRegionProjection,
	})
}

func legacyAPIEntry(source string) string {
	return strings.Replace(source, "traffic_limit_type: c.traffic_limit_type || 'max'", "traffic_limit_type: c.traffic_limit_type || ''", 1)
}
