package geoip

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestUpdateDatabaseFailureDoesNotDeadlockOrOverwrite(t *testing.T) {
	origURL := GeoIpUrl
	origClientFactory := newGeoIPHTTPClient
	t.Cleanup(func() {
		GeoIpUrl = origURL
		newGeoIPHTTPClient = origClientFactory
	})

	dbPath := filepath.Join(t.TempDir(), "GeoLite2-Country.mmdb")
	sentinel := []byte("existing-sentinel-db")
	if err := os.WriteFile(dbPath, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	svc := &MaxMindGeoIPService{dbFilePath: dbPath}

	// Default client must block loopback addresses via outboundpolicy.DialPublic.
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-an-mmdb"))
	}))
	defer loopback.Close()
	GeoIpUrl = loopback.URL
	if err := svc.UpdateDatabase(); err == nil {
		t.Fatal("expected loopback GeoIP update to be blocked by outboundpolicy")
	}

	// HTTP error, corrupt payload, and oversized payload must fail cleanly without deadlocking.
	for _, tc := range []struct {
		name string
		resp *http.Response
	}{
		{
			name: "http-500",
			resp: &http.Response{StatusCode: http.StatusInternalServerError, Status: "500 Internal Server Error", Body: io.NopCloser(strings.NewReader("boom"))},
		},
		{
			name: "corrupt-mmdb",
			resp: &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader("corrupt-data"))},
		},
		{
			name: "oversized-mmdb",
			resp: &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(io.LimitReader(zeroReader{}, maxGeoIPDBBytes+10))},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newGeoIPHTTPClient = func() *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return tc.resp, nil
				})}
			}
			GeoIpUrl = "https://geoip.example/GeoLite2-Country.mmdb"
			if err := svc.UpdateDatabase(); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
			// Lock must remain acquirable (no deadlock regression).
			svc.mu.Lock()
			svc.mu.Unlock()
			got, err := os.ReadFile(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, sentinel) {
				t.Fatalf("%s: existing database file was modified", tc.name)
			}
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}
