package webhook

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/utils/messageSender"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestWebhookUsesOutboundPolicyAndBoundsErrorResponse(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "settings.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	config.SetDb(db)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/error" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, strings.Repeat("a", 8192)+"tail")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	sender := &WebhookSender{}
	note := messageSender.Notification{}
	settings := map[string]any{"url": server.URL, "method": "POST"}
	if err := sender.Send(context.Background(), note, settings); err == nil || hits.Load() != 0 {
		t.Fatalf("default policy admitted loopback: %v, %d requests", err, hits.Load())
	}
	if err := config.Set(config.SSRFProtectionEnabledKey, false); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), note, settings); err != nil || hits.Load() != 1 {
		t.Fatalf("explicit private webhook failed: %v, %d requests", err, hits.Load())
	}
	settings["url"] = server.URL + "/error"
	if err := sender.Send(context.Background(), note, settings); err == nil || len(err.Error()) > 4200 || !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected error response: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sender.Send(ctx, note, settings); !errors.Is(err, context.Canceled) || hits.Load() != 2 {
		t.Fatalf("canceled request reached the webhook: %v, %d requests", err, hits.Load())
	}
	if err := config.Set(config.SSRFProtectionEnabledKey, true); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), note, settings); err == nil || hits.Load() != 2 {
		t.Fatalf("protected request reused a private connection: %v, %d requests", err, hits.Load())
	}
}

func TestCreateGETRequestQueryEscapesTemplateValues(t *testing.T) {
	sender := &WebhookSender{}
	req, err := sender.createGETRequest(Addition{
		URL: "https://example.com/hook?title={{title}}&msg={{message}}",
	}, "a&b=1#frag%20c d", "t&1#2")
	if err != nil {
		t.Fatalf("createGETRequest: %v", err)
	}
	q := req.URL.Query()
	if got := q.Get("title"); got != "t&1#2" {
		t.Fatalf("title query param = %q, want %q", got, "t&1#2")
	}
	if got := q.Get("msg"); got != "a&b=1#frag%20c d" {
		t.Fatalf("msg query param = %q, want %q", got, "a&b=1#frag%20c d")
	}
	if req.URL.Fragment != "" {
		t.Fatalf("unexpected fragment leak: %q", req.URL.Fragment)
	}
}

func TestSendRejectsMalformedHeadersJSON(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	sender := &WebhookSender{}
	err := sender.Send(context.Background(), messageSender.Notification{
		Title:   "test",
		Message: "hello",
	}, map[string]any{
		"url":     server.URL,
		"method":  "GET",
		"headers": "{not-valid-json",
	})
	if err == nil || !strings.Contains(err.Error(), "headers") {
		t.Fatalf("expected invalid headers JSON error, got %v", err)
	}
	if called {
		t.Fatal("webhook request must not be sent when headers JSON is invalid")
	}
}

func TestCreatePOSTRequestFormURLEncodesTemplateValues(t *testing.T) {
	sender := &WebhookSender{}
	msg := "node=a&role=admin%20+1#frag line1\nline2"
	title := "alert&title=1%20test"

	for _, ct := range []string{
		"application/x-www-form-urlencoded",
		"Application/X-WWW-Form-Urlencoded; charset=utf-8",
	} {
		req, err := sender.createPOSTRequest(Addition{
			URL:         "https://example.com/hook",
			ContentType: ct,
			Body:        "title={{title}}&message={{message}}",
		}, msg, title)
		if err != nil {
			t.Fatalf("createPOSTRequest(%q): %v", ct, err)
		}
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		values, err := url.ParseQuery(string(raw))
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", string(raw), err)
		}
		if len(values) != 2 {
			t.Fatalf("form field injection for %q: got keys %v", ct, values)
		}
		if got := values.Get("title"); got != title {
			t.Fatalf("title = %q, want %q", got, title)
		}
		if got := values.Get("message"); got != msg {
			t.Fatalf("message = %q, want %q", got, msg)
		}
	}
}

func TestSendPOSTFormURLEncodingViaCustomHeader(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "settings.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	config.SetDb(db)
	if err := config.Set(config.SSRFProtectionEnabledKey, false); err != nil {
		t.Fatal(err)
	}

	var gotBody string
	var gotCT string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	sender := &WebhookSender{}
	err = sender.Send(context.Background(), messageSender.Notification{
		Title:   "t&extra=1",
		Message: "m&injected=true%2F",
	}, map[string]any{
		"url":          server.URL,
		"method":       "POST",
		"content_type": "text/plain",
		"headers":      `{"content-type":"application/x-www-form-urlencoded; charset=utf-8"}`,
		"body":         "title={{title}}&message={{message}}",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !strings.Contains(strings.ToLower(gotCT), "application/x-www-form-urlencoded") {
		t.Fatalf("Content-Type = %q", gotCT)
	}
	values, err := url.ParseQuery(gotBody)
	if err != nil {
		t.Fatalf("ParseQuery(%q): %v", gotBody, err)
	}
	if len(values) != 2 || values.Get("title") != "t&extra=1" || values.Get("message") != "m&injected=true%2F" {
		t.Fatalf("unexpected form body %q -> %v", gotBody, values)
	}
}

func TestSendPOSTConflictingCaseContentTypeHeadersDeterministic(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "settings.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	config.SetDb(db)
	if err := config.Set(config.SSRFProtectionEnabledKey, false); err != nil {
		t.Fatal(err)
	}

	var gotBody string
	var gotCT string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	sender := &WebhookSender{}
	note := messageSender.Notification{
		Title:   "t\n1",
		Message: "a&b=1\nline2",
	}

	cases := []struct {
		name     string
		headers  string
		wantCT   string
		wantForm bool
		wantBody string
	}{
		{
			name:     "form-last-wins",
			headers:  `{"content-type":"application/json","Content-Type":"application/x-www-form-urlencoded"}`,
			wantCT:   "application/x-www-form-urlencoded",
			wantForm: true,
		},
		{
			name:     "json-last-wins",
			headers:  `{"Content-Type":"application/x-www-form-urlencoded","content-type":"application/json"}`,
			wantCT:   "application/json",
			wantBody: `{"title":"t\u000A1","message":"a&b=1\u000Aline2"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 50 {
				bodyTmpl := `{"title":"{{title}}","message":"{{message}}"}`
				if tc.wantForm {
					bodyTmpl = `title={{title}}&message={{message}}`
				}
				err := sender.Send(context.Background(), note, map[string]any{
					"url":     server.URL,
					"method":  "POST",
					"headers": tc.headers,
					"body":    bodyTmpl,
				})
				if err != nil {
					t.Fatalf("iter %d Send: %v", i, err)
				}
				if gotCT != tc.wantCT {
					t.Fatalf("iter %d Content-Type = %q, want %q", i, gotCT, tc.wantCT)
				}
				if tc.wantForm {
					if !strings.Contains(gotBody, "%0A") || strings.Contains(gotBody, `\u000A`) {
						t.Fatalf("iter %d form body not URL-escaped: %q", i, gotBody)
					}
					vals, err := url.ParseQuery(gotBody)
					if err != nil || vals.Get("title") != note.Title || vals.Get("message") != note.Message {
						t.Fatalf("iter %d parsed form mismatch: %q -> %v (%v)", i, gotBody, vals, err)
					}
				} else if gotBody != tc.wantBody {
					t.Fatalf("iter %d json body = %q, want %q", i, gotBody, tc.wantBody)
				}
			}
		})
	}
}
