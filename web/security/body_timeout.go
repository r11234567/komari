package security

import (
	"net/http"
	"strings"
	"time"
)

func isLongLivedOrLargeUploadPath(path string) bool {
	if strings.HasPrefix(path, "/komari.") ||
		strings.HasPrefix(path, "/api/agent-pq/") ||
		strings.HasPrefix(path, "/api/admin/upload") ||
		strings.HasPrefix(path, "/api/admin/download/") ||
		strings.HasPrefix(path, "/api/admin/backup") ||
		strings.HasPrefix(path, "/api/admin/theme/upload") ||
		strings.HasPrefix(path, "/api/admin/theme/import") ||
		strings.HasPrefix(path, "/api/admin/theme/update") ||
		strings.HasPrefix(path, "/api/admin/theme/market/install") ||
		strings.HasPrefix(path, "/api/admin/plugin/install") ||
		strings.HasPrefix(path, "/api/admin/plugin/market/install") ||
		strings.HasPrefix(path, "/api/admin/update/mmdb") ||
		strings.HasPrefix(path, "/api/admin/update/favicon") ||
		strings.HasPrefix(path, "/api/admin/return-route/rules/update") ||
		strings.HasPrefix(path, "/api/admin/history-exports/") ||
		strings.HasPrefix(path, "/api/admin/debug/pprof/") ||
		strings.HasPrefix(path, "/api/install/restore") ||
		strings.HasPrefix(path, "/api/preview/client/") ||
		strings.HasPrefix(path, "/api/clients/transfer/") ||
		strings.HasPrefix(path, "/api/mjpeg_live") {
		return true
	}
	if (strings.HasPrefix(path, "/api/admin/") || strings.HasPrefix(path, "/api/clients/")) &&
		strings.Contains(path, "/file") {
		return true
	}
	return false
}

// SlowBodyDeadlineHandler bounds HTTP/1.x request-body reads and response
// writes after headers have arrived, preventing slow-body/slow-loris clients
// from pinning goroutines indefinitely while leaving HTTP/2 streams, upgrades,
// large uploads/downloads, and streaming endpoints untouched.
func SlowBodyDeadlineHandler(next http.Handler, bodyTimeout time.Duration) http.Handler {
	if bodyTimeout <= 0 {
		return next
	}
	writeTimeout := max(30*time.Second, bodyTimeout*2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor >= 2 || r.Header.Get("Upgrade") != "" || isLongLivedOrLargeUploadPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer func() {
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Time{})
		}()
		next.ServeHTTP(w, r)
	})
}
