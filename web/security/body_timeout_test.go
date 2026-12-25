package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsLongLivedOrLargeUploadPath(t *testing.T) {
	exempt := []string{
		"/komari.browser.v1.BrowserService/WatchAgentStatus",
		"/api/admin/upload/chunk",
		"/api/install/restore",
		"/api/admin/backup/import",
		"/api/agent-pq/stream",
		"/api/admin/client/u1/file/upload",
		"/api/clients/u1/file/download",
	}
	for _, p := range exempt {
		if !isLongLivedOrLargeUploadPath(p) {
			t.Errorf("expected path %q to be exempt from short body deadline", p)
		}
	}
	bounded := []string{
		"/api/login",
		"/api/client/report",
		"/api/admin/client/u1/edit",
		"/api/admin/settings",
	}
	for _, p := range bounded {
		if isLongLivedOrLargeUploadPath(p) {
			t.Errorf("expected path %q to receive short body deadline", p)
		}
	}
}

func TestSlowBodyDeadlineHandlerClearsDeadline(t *testing.T) {
	called := false
	h := SlowBodyDeadlineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}), 5*time.Second)

	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusOK {
		t.Fatalf("called=%v code=%d", called, rec.Code)
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadlines  []time.Time
	writeDeadlines []time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.readDeadlines = append(d.readDeadlines, t)
	return nil
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.writeDeadlines = append(d.writeDeadlines, t)
	return nil
}

func TestSlowBodyDeadlineHandlerExemptsImportAndSetsWriteDeadline(t *testing.T) {
	exempt := []string{
		"/api/admin/theme/import",
		"/api/admin/theme/upload",
		"/api/admin/theme/update",
		"/api/admin/theme/market/install",
		"/api/admin/plugin/install",
		"/api/admin/plugin/market/install",
		"/api/admin/update/mmdb",
		"/api/admin/update/favicon",
		"/api/admin/download/backup",
		"/api/admin/history-exports/abc/download",
		"/api/admin/debug/pprof/profile",
		"/api/preview/client/u1/file/download",
		"/api/clients/transfer/123",
		"/api/mjpeg_live",
	}
	for _, p := range exempt {
		if !isLongLivedOrLargeUploadPath(p) {
			t.Errorf("expected path %q to be exempt", p)
		}
	}

	h := SlowBodyDeadlineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), 15*time.Second)

	// Exempt path must not have read or write deadlines applied.
	exemptRec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(exemptRec, httptest.NewRequest(http.MethodPost, "/api/admin/theme/import", nil))
	if len(exemptRec.readDeadlines) != 0 || len(exemptRec.writeDeadlines) != 0 {
		t.Fatalf("exempt route got deadlines: read=%v write=%v", exemptRec.readDeadlines, exemptRec.writeDeadlines)
	}

	// Non-exempt HTTP/1.x path must set and clear both read and write deadlines.
	loginRec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/login", nil))
	if len(loginRec.readDeadlines) != 2 || loginRec.readDeadlines[0].IsZero() || !loginRec.readDeadlines[1].IsZero() {
		t.Fatalf("unexpected read deadlines: %v", loginRec.readDeadlines)
	}
	if len(loginRec.writeDeadlines) != 2 || loginRec.writeDeadlines[0].IsZero() || !loginRec.writeDeadlines[1].IsZero() {
		t.Fatalf("unexpected write deadlines: %v", loginRec.writeDeadlines)
	}
}
