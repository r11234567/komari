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
