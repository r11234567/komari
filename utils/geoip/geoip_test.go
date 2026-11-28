package geoip_test

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/komari-monitor/komari/utils/geoip"
)

// Keep the external smoke test available without making ordinary CI depend on
// the upstream database, free API quotas, or live IP-to-country assignments.
func TestLiveGeoIP(t *testing.T) {
	if os.Getenv("KOMARI_TEST_LIVE_GEOIP") != "1" {
		t.Skip("set KOMARI_TEST_LIVE_GEOIP=1 to exercise external providers")
	}
	original := geoip.GeoIpFilePath
	t.Cleanup(func() { geoip.GeoIpFilePath = original })
	geoip.GeoIpFilePath = filepath.Join(t.TempDir(), "GeoLite2-Country.mmdb")

	for name, open := range map[string]func() (geoip.GeoIPService, error){
		"mmdb":   func() (geoip.GeoIPService, error) { return geoip.NewMaxMindGeoIPService() },
		"ip-api": func() (geoip.GeoIPService, error) { return geoip.NewIPAPIService() },
		"geojs":  func() (geoip.GeoIPService, error) { return geoip.NewGeoJSService() },
		"ipinfo": func() (geoip.GeoIPService, error) { return geoip.NewIPInfoService() },
	} {
		t.Run(name, func(t *testing.T) {
			provider, err := open()
			if err != nil {
				t.Fatalf("initialize %s: %v", name, err)
			}
			t.Cleanup(func() {
				if err := provider.Close(); err != nil {
					t.Error(err)
				}
			})
			for _, addr := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
				if record, err := provider.GetGeoInfo(net.ParseIP(addr)); err != nil || record == nil || record.ISOCode == "" {
					t.Errorf("lookup %s: %+v, %v", addr, record, err)
				}
			}
		})
	}
}

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHTTPProvidersDecodeIPv4AndIPv6(t *testing.T) {
	for _, tc := range []struct {
		host    string
		path    string
		payload string
		name    string
		build   func(*http.Client) geoip.GeoIPService
	}{
		{"ip-api.com", "/json/{ip}", `{"status":"success","country":"United States","countryCode":"US"}`, "United States", func(c *http.Client) geoip.GeoIPService { return &geoip.IPAPIService{Client: c} }},
		{"get.geojs.io", "/v1/ip/geo/{ip}.json", `{"country":"United States","country_code":"US"}`, "United States", func(c *http.Client) geoip.GeoIPService { return &geoip.GeoJSService{Client: c} }},
		{"ipinfo.io", "/{ip}/json", `{"country":"US"}`, "US", func(c *http.Client) geoip.GeoIPService { return &geoip.IPInfoService{Client: c} }},
	} {
		t.Run(tc.host, func(t *testing.T) {
			for _, address := range []string{"192.0.2.10", "2001:db8::10"} {
				client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != tc.host || req.URL.Path != strings.ReplaceAll(tc.path, "{ip}", address) {
						t.Errorf("unexpected lookup URL: %s", req.URL)
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.payload))}, nil
				})}
				record, err := tc.build(client).GetGeoInfo(net.ParseIP(address))
				if err != nil || record == nil || record.ISOCode != "US" || record.Name != tc.name {
					t.Errorf("lookup %s: %+v, %v", address, record, err)
				}
			}
		})
	}
}

func TestUnicodeEmoji(t *testing.T) {
	if emoji := geoip.GetRegionUnicodeEmoji("CN"); emoji != "🇨🇳" {
		t.Errorf("unexpected country flag: %s", emoji)
	}
}
