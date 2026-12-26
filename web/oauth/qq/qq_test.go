package qq

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConsumeStateIsAtomicUnderConcurrency(t *testing.T) {
	provider := &QQ{}
	if err := provider.Init(); err != nil {
		t.Fatal(err)
	}
	defer provider.Destroy()

	const state = "concurrent-state-token"
	if !provider.stateStore.Issue(state) {
		t.Fatal("failed to issue state")
	}

	const workers = 16
	var winners atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			if provider.consumeState(state) {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := winners.Load(); got != 1 {
		t.Fatalf("consumeState winners = %d, want exactly 1", got)
	}
	if provider.consumeState(state) {
		t.Fatal("reused state unexpectedly succeeded")
	}
}

func TestQQEnforcesHTTPSAggregationURLAndConfiguredLoginType(t *testing.T) {
	// Reject non-HTTPS AggregationURL on Init.
	insecure := &QQ{Addition: Addition{AggregationURL: "http://agg.example.com", LoginType: "qq"}}
	if err := insecure.Init(); err == nil {
		t.Fatal("expected Init to reject http:// AggregationURL")
	}
	// Accept empty AggregationURL on Init (unconfigured default).
	empty := &QQ{}
	if err := empty.Init(); err != nil {
		t.Fatalf("expected Init to allow empty AggregationURL, got %v", err)
	}
	_ = empty.Destroy()

	var seenTypes []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTypes = append(seenTypes, r.URL.Query().Get("type"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"social_uid":"qq-user-123"}`))
	}))
	defer srv.Close()

	provider := &QQ{
		Addition: Addition{
			AggregationURL: srv.URL,
			AppId:          "100",
			AppKey:         "secret",
			LoginType:      "qq",
		},
	}
	if err := provider.Init(); err != nil {
		t.Fatal(err)
	}
	defer provider.Destroy()
	provider.httpClient = srv.Client()

	// Tampered query["type"] must be rejected and still consume state.
	if !provider.stateStore.Issue("state-tamper") {
		t.Fatal("failed to issue state-tamper")
	}
	if _, err := provider.OnCallback(nil, "state-tamper", map[string]string{"code": "abc", "type": "wx"}, "https://panel.example/api/oauth_callback"); err == nil || !strings.Contains(err.Error(), "login type mismatch") {
		t.Fatalf("expected login type mismatch error, got %v", err)
	}
	if provider.consumeState("state-tamper") {
		t.Fatal("tampered callback state should already be consumed")
	}

	// Valid callback without query["type"] (or matching "qq") uses configured login type over HTTPS.
	if !provider.stateStore.Issue("state-ok") {
		t.Fatal("failed to issue state-ok")
	}
	res, err := provider.OnCallback(nil, "state-ok", map[string]string{"code": "abc"}, "https://panel.example/api/oauth_callback")
	if err != nil {
		t.Fatalf("valid HTTPS callback failed: %v", err)
	}
	if res.UserId != "qq-user-123" {
		t.Fatalf("UserId = %q, want qq-user-123", res.UserId)
	}
	if len(seenTypes) != 1 || seenTypes[0] != "qq" {
		t.Fatalf("upstream login types = %v, want [qq]", seenTypes)
	}
}
