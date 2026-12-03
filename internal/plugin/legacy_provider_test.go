package plugin

import (
	"archive/zip"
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
	// Use the package's query and cache functions with controlled RDAP endpoints.
	source := strings.Replace(string(data), marker, `  globalThis.verify = async function () {
		const first = await safeQuery("example.com");
		const second = await safeQuery("example.com");
		const redirected = await safeQuery("redirect.com");
		if (!first.ok || !second.ok || redirected.ok) throw new Error(JSON.stringify({ first, second, redirected }));
		return true;
	};
	`, 1)
	source = source[:strings.Index(source, "\n    async load()")] + "\n})();"
	var bootstrapCalls atomic.Int64
	var redirectedCalls atomic.Int64
	client := policy.httpClient("domain-watch", 3*time.Second)
	client.Transport = pluginTestTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://data.iana.org/rdap/dns.json":
			bootstrapCalls.Add(1)
			return pluginProviderFixture(req, 200, `{"services":[[["com"],["https://rdap.example.test/"]]]}`), nil
		case "https://rdap.example.test/domain/example.com":
			return pluginProviderFixture(req, 200, `{"objectClassName":"domain","ldhName":"example.com","events":[{"eventAction":"expiration","eventDate":"2027-01-01T00:00:00Z"}]}`), nil
		case "https://rdap.example.test/domain/redirect.com":
			redirect := pluginProviderFixture(req, 302, "")
			redirect.Header.Set("Location", "https://different.example.test/domain/redirect.com")
			return redirect, nil
		default:
			redirectedCalls.Add(1)
			return nil, fmt.Errorf("unexpected RDAP provider URL")
		}
	})
	runtime, err := jsruntime.New(source, jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir(), HTTPClient: client, Timeout: 3 * time.Second})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.Call("verify"))
	require.EqualValues(t, 1, bootstrapCalls.Load())
	require.Zero(t, redirectedCalls.Load())
}
