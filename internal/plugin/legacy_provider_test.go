package plugin

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/stretchr/testify/require"
)

type pluginTestTransport func(*http.Request) (*http.Response, error)

func (transport pluginTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func pluginProviderFixture(req *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

func readProviderFixture(t *testing.T, short string) *zip.ReadCloser {
	t.Helper()
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	archive, err := zip.OpenReader(filepath.Join(directory, short+".zip"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = archive.Close() })
	return archive
}

func TestOriginalV1LoadNotificationRetainsAlertAcrossMissingSamples(t *testing.T) {
	const short = "load-notification"
	archive := readProviderFixture(t, short)
	entry, err := archive.Open("script.js")
	require.NoError(t, err)
	data, err := io.ReadAll(entry)
	require.NoError(t, err)
	require.NoError(t, entry.Close())
	policy := legacyRPCPackages[short]
	require.Equal(t, policy.entry, scriptSHA256(data))
	source := strings.ReplaceAll(policy.entrySource(short, data), "import_plugin_sdk.server", "fixtureServer")
	const marker = `  (0, import_plugin_sdk.definePlugin)({`
	require.Contains(t, source, marker)
	source = strings.Replace(source, marker, `  let sample = 92;
  const delivered = [];
  const callbacks = {};
  const fixtureServer = {
    async getConfig() { return {}; },
    registerRPC(method, callback) { callbacks[method] = callback; },
    cron() {},
    async call(method, params) {
      if (method === "common:getNodes") return { visible: { uuid: "visible", name: "Test Node" } };
      if (method === "admin:listMetricDefinitions") return [{ name: "cpu.usage", type: "gauge", unit: "%" }];
      if (method === "admin:dbQuery") return {
        columns: ["id", "name", "clients", "metric", "threshold", "ratio", "interval", "last_notified"],
        rows: [[42, "Migrated rule", ["visible"], "cpu", 80, 0.8, 5, ""]], row_count: 1,
      };
      if (method === "public:queryMetrics") return { series: sample === null ? [] : [{ entity_id: "visible", points: [{ count: 3, value: sample }] }] };
      if (method === "admin:sendNotification") { delivered.push(params.event); return null; }
      throw Error("unexpected test RPC " + method);
    },
  };
  globalThis.verify = async function () {
    await globalThis.load();
    const prefix = "plugin:load-notification:";
    const result = callbacks[prefix+"importLegacy"]();
    if (result.imported !== 1 || callbacks[prefix+"importLegacy"]().skipped !== 1) throw Error("legacy import did not deduplicate");
    const rule = state.rules[0];
    const test = await queryRule(rule, await loadNodes(), new Date());
    if (test.triggeredNodes[0] !== "visible") throw Error("rule test did not trigger");
    await evaluateDueRules();
    if (delivered.length !== 1 || rule.lastState !== "triggered") throw Error("alert did not trigger");
    rule.lastRunAt = undefined;
    await evaluateDueRules();
    if (delivered.length !== 1) throw Error("alert repeated during cooldown");
    sample = null;
    rule.lastRunAt = undefined;
    await evaluateDueRules();
    if (delivered.length !== 1 || rule.lastState !== "triggered") throw Error("loss of samples triggered recovery");
    sample = 5;
    rule.lastRunAt = undefined;
    await evaluateDueRules();
    if (delivered.length !== 2 || rule.lastState !== "normal" || delivered[1].emoji !== "✅") throw Error("confirmed recovery did not notify");
    return true;
  };
`+marker, 1)
	runtime, err := jsruntime.New(source, jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir(), Timeout: 5 * time.Second})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.Call("verify"))
}

func TestOriginalV1CFDDNSWritesOnlyMatchingRecordsOnThreeProviders(t *testing.T) {
	const short = "cf-ddns"
	archive := readProviderFixture(t, short)
	entry, err := archive.Open("script.js")
	require.NoError(t, err)
	data, err := io.ReadAll(entry)
	require.NoError(t, err)
	require.NoError(t, entry.Close())
	policy := legacyRPCPackages[short]
	require.Equal(t, policy.entry, scriptSHA256(data))
	source := policy.entrySource(short, data)
	const marker = `  (0, import_plugin_sdk.definePlugin)({`
	require.Contains(t, source, marker)
	source = strings.Replace(source, marker, `  globalThis.verify = async function () {
    const cf = await syncCloudflareRecord("fixture-cf-token", { zone_id: "zone-fixture", record_name: "node.example.com", record_type: "A", ttl: 120 }, "1.1.1.1");
    const qq = await syncDNSPodRecord({ secretId: "fixture-dnspod-id", secretKey: "fixture-dnspod-secret" }, { domain: "example.com", subdomain: "node", type: "A", line: "default", recordId: 42, ttl: 600 }, "1.1.1.1", new Set());
    const hw = await syncHuaweiRecord({ accessKey: "fixture-huawei-id", secretKey: "fixture-huawei-secret" }, { domain: "example.com", name: "node.example.com", type: "A", line: "default_view", recordsetId: "record-fixture", ttl: 300 }, "1.1.1.1", new Set());
    let rejected = false;
    try { await syncCloudflareRecord("fixture-cf-token", { zone_id: "zone-fixture", record_name: "duplicate.example.com", record_type: "A" }, "1.1.1.1"); }
    catch (_) { rejected = true; }
    return cf === "update" && qq.action === "update" && hw.action === "update" && rejected;
  };
`+marker, 1)
	const recordID = "aabbccddeeff00112233445566778899"
	var cfWrites, dnsWrites, hwWrites atomic.Int64
	client := policy.httpClient(short, 4*time.Second)
	client.Transport = pluginTestTransport(func(req *http.Request) (*http.Response, error) {
		reply := func(body string) (*http.Response, error) { return pluginProviderFixture(req, 200, body), nil }
		var body map[string]any
		if req.Body != nil {
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
		}
		auth := req.Header.Get("Authorization")
		switch req.URL.Host {
		case "api.cloudflare.com":
			if auth != "Bearer fixture-cf-token" {
				break
			}
			const base = "/client/v4/zones/zone-fixture/dns_records"
			if req.Method == "GET" && req.URL.Path == base {
				if req.URL.Query().Get("name") == "duplicate.example.com" {
					return reply(`{"success":true,"result":[{"id":"` + recordID + `","name":"duplicate.example.com","type":"A"},{"id":"ffffffffffffffffffffffffffffffff","name":"duplicate.example.com","type":"A"}]}`)
				}
				return reply(`{"success":true,"result":[{"id":"ffffffffffffffffffffffffffffffff","name":"other.example.com","type":"A"},{"id":"` + recordID + `","name":"node.example.com","type":"A","content":"1.1.1.1","proxied":false,"ttl":60}]}`)
			}
			if req.Method == "PUT" && req.URL.Path == base+"/"+recordID && body["name"] == "node.example.com" && body["ttl"] == float64(120) {
				cfWrites.Add(1)
				return reply(`{"success":true,"result":{"id":"` + recordID + `"}}`)
			}
		case "dnspod.tencentcloudapi.com":
			if req.Method != "POST" || req.URL.Path != "/" || !strings.HasPrefix(auth, "TC3-HMAC-SHA256 Credential=fixture-dnspod-id/") || body["RecordId"] != float64(42) || body["Domain"] != "example.com" {
				break
			}
			switch req.Header.Get("X-TC-Action") {
			case "DescribeRecord":
				return reply(`{"Response":{"RecordInfo":{"Id":42,"SubDomain":"node","RecordType":"A","RecordLine":"default","Value":"1.1.1.2","TTL":600}}}`)
			case "ModifyRecordFields":
				fields, _ := json.Marshal(body["FieldList"])
				if string(fields) == `[{"Key":"value","Value":"1.1.1.1"}]` {
					dnsWrites.Add(1)
					return reply(`{"Response":{"RequestId":"fixture"}}`)
				}
			}
		case "dns.cn-north-4.myhuaweicloud.com":
			if !strings.HasPrefix(auth, "SDK-HMAC-SHA256 Access=fixture-huawei-id,") {
				break
			}
			switch req.Method + " " + req.URL.Path {
			case "GET /v2/zones":
				return reply(`{"zones":[{"id":"zone-fixture","name":"example.com."}]}`)
			case "GET /v2.1/zones/zone-fixture/recordsets/record-fixture":
				return reply(`{"id":"record-fixture","name":"node.example.com.","type":"A","line":"default_view","records":["1.1.1.2"],"ttl":300,"status":"ACTIVE"}`)
			case "PUT /v2.1/zones/zone-fixture/recordsets/record-fixture":
				records, _ := json.Marshal(body["records"])
				if body["name"] == "node.example.com." && string(records) == `["1.1.1.1"]` {
					hwWrites.Add(1)
					return reply(`{"id":"record-fixture"}`)
				}
			}
		}
		return nil, fmt.Errorf("unexpected DDNS operation: %s %s%s", req.Method, req.URL.Host, req.URL.Path)
	})
	runtime, err := jsruntime.New(source, jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir(), HTTPClient: client, Timeout: 5 * time.Second})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.Call("verify"))
	require.EqualValues(t, 1, cfWrites.Load())
	require.EqualValues(t, 1, dnsWrites.Load())
	require.EqualValues(t, 1, hwWrites.Load())
}

func TestOriginalV1CloudflareProviderFencesZoneAndRecord(t *testing.T) {
	archive := readProviderFixture(t, legacyCloudflareShort)
	base := t.TempDir()
	for name, digest := range legacyCloudflareModuleDigests {
		module, err := archive.Open(name)
		require.NoError(t, err)
		data, err := io.ReadAll(module)
		_ = module.Close()
		require.NoError(t, err)
		require.Equal(t, digest, scriptSHA256(data))
		path := filepath.Join(base, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		require.NoError(t, os.WriteFile(path, data, 0600))
	}
	const zone = "0123456789abcdef0123456789abcdef"
	const matching = "1234567890abcdef1234567890abcdef"
	const other = "abcdef0123456789abcdef0123456789"
	const token = "synthetic-cloudflare-zone-token"
	const domain = "node.example.com"
	const marker = "komari-ddns:fixture-rule:fixture-node"
	var writes atomic.Int64
	client := legacyRPCPackages[legacyCloudflareShort]
	httpClient := client.httpClient(legacyCloudflareShort, 3*time.Second)
	httpClient.Transport = pluginTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "api.cloudflare.com" || req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("X-Auth-Key") != "" {
			return nil, fmt.Errorf("unexpected Cloudflare provider credentials or destination")
		}
		root := "/client/v4/zones/" + zone
		switch req.Method + " " + req.URL.Path {
		case "GET " + root:
			return pluginProviderFixture(req, 200, `{"success":true,"result":{"id":"`+zone+`","status":"active","name":"example.com"}}`), nil
		case "GET " + root + "/dns_records":
			if req.URL.Query().Get("name") != domain {
				return nil, fmt.Errorf("unexpected name in Cloudflare DNS query")
			}
			return pluginProviderFixture(req, 200, `{"success":true,"result":[
				{"name":"other.example.com","id":"`+other+`","type":"A","comment":"`+marker+`"},
				{"name":"`+domain+`","id":"`+matching+`","type":"A","content":"1.0.0.1","comment":"`+marker+`"}
			]}`), nil
		case "PATCH " + root + "/dns_records/" + matching:
			data, err := io.ReadAll(req.Body)
			if err != nil || !strings.Contains(string(data), `"name":"`+domain+`"`) || !strings.Contains(string(data), `"content":"1.1.1.1"`) {
				return nil, fmt.Errorf("unexpected Cloudflare DNS update")
			}
			writes.Add(1)
			return pluginProviderFixture(req, 200, `{"success":true,"result":{"id":"`+matching+`"}}`), nil
		}
		return nil, fmt.Errorf("unexpected Cloudflare provider operation")
	})
	inst := &Instance{dir: base}
	runtime, err := jsruntime.New(`
		const { createCloudflare } = require("./lib/cloudflare");
		async function verify() {
			const provider = createCloudflare({ email: "`+zone+`", key: "`+token+`" }, fetch, Date.now);
			try { await provider.zoneFor("example.net"); return false; }
			catch (err) { if (err.status !== 422) return false; }
			const zone = await provider.zoneFor("`+domain+`");
			const rule = { domain: "`+domain+`", id: "fixture-rule", type: "A", proxied: false };
			const records = await provider.records(zone, rule);
			if (records.length !== 1) return false;
			const result = await provider.sync(zone, rule, "fixture-node", "1.1.1.1", records);
			return result.action === "updated" && result.recordId === "`+matching+`";
		}
	`, jsruntime.Options{NodeJS: true, BaseDir: base, HTTPClient: httpClient, RequireLoader: inst.legacyCloudflareLoader, Timeout: 3 * time.Second})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.Call("verify"))
	require.EqualValues(t, 1, writes.Load())
}

func TestOriginalV1DomainWatchRDAPUsesBootstrapAndRejectsRedirect(t *testing.T) {
	archive := readProviderFixture(t, "domain-watch")
	entry, err := archive.Open("script.js")
	require.NoError(t, err)
	data, err := io.ReadAll(entry)
	_ = entry.Close()
	require.NoError(t, err)
	policy := legacyRPCPackages["domain-watch"]
	require.Equal(t, policy.entry, scriptSHA256(data))
	const marker = `  (0, import_plugin_sdk.definePlugin)({`
	require.Contains(t, string(data), marker)
	source := strings.ReplaceAll(policy.entrySource("domain-watch", data), "import_plugin_sdk.server", "fixtureServer")
	require.Contains(t, source, marker)
	source = strings.Replace(source, marker, `  const fixtureServer = {
        async getConfig() { return {domains: "example.com\nexample.com", remind_days: 7}; },
        async call(method, params) {
          if (method !== "admin:sendNotification" || !params.event.message.includes("example.com")) throw Error("unexpected notification");
        },
    };
    globalThis.verify = async function () {
		const first = await safeQuery("example.com");
		const second = await safeQuery("example.com");
		const redirected = await safeQuery("redirect.com");
		if (!first.ok || !second.ok || redirected.ok) throw new Error(JSON.stringify({ first, second, redirected }));
		return true;
	};
	globalThis.remindFirst = async function () {
		const pending = dailyCheck();
		if (dailyCheck() !== pending) throw Error("overlapping checks can dispatch duplicate alerts");
		const result = await pending;
		if (!result.ok || result.checked !== 1 || result.reminded.length !== 1) throw Error(JSON.stringify(result));
		return true;
	};
	globalThis.remindAgain = async function () {
		const result = await dailyCheck();
		if (!result.ok || result.checked !== 1 || result.reminded.length !== 0 || result.skipped.length !== 1) throw Error(JSON.stringify(result));
		return true;
	};
	`, 1)
	source = source[:strings.Index(source, "\n    async load()")] + "\n})();"
	var bootstrapCalls atomic.Int64
	var redirectedCalls atomic.Int64
	expires := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	client := policy.httpClient("domain-watch", 3*time.Second)
	client.Transport = pluginTestTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://data.iana.org/rdap/dns.json":
			bootstrapCalls.Add(1)
			return pluginProviderFixture(req, 200, `{"services":[[["com"],["https://rdap.example.test/"]]]}`), nil
		case "https://rdap.example.test/domain/example.com":
			return pluginProviderFixture(req, 200, `{"objectClassName":"domain","ldhName":"example.com","events":[{"eventAction":"expiration","eventDate":"`+expires+`"}]}`), nil
		case "https://rdap.example.test/domain/redirect.com":
			redirect := pluginProviderFixture(req, 302, "")
			redirect.Header.Set("Location", "https://different.example.test/domain/redirect.com")
			return redirect, nil
		default:
			redirectedCalls.Add(1)
			return nil, fmt.Errorf("unexpected RDAP provider URL")
		}
	})
	options := jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir(), HTTPClient: client, Timeout: 3 * time.Second}
	run := func(methods ...string) {
		t.Helper()
		runtime, err := jsruntime.New(source, options)
		require.NoError(t, err)
		defer runtime.Close()
		for _, method := range methods {
			require.NoError(t, runtime.Call(method))
		}
	}
	run("verify", "remindFirst", "remindAgain")
	require.EqualValues(t, 1, bootstrapCalls.Load())
	require.Zero(t, redirectedCalls.Load())
	require.FileExists(t, filepath.Join(options.StorageDir, "reminders.json"))
	run("remindAgain")
}
