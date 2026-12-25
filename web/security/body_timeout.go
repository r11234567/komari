package security

import (
	"net/http"
	"strings"
	"time"
)

func isLongLivedOrLargeUploadPath(path string) bool {
	if strings.HasPrefix(path, "/komari.") ||
		strings.HasPrefix(path, "/api/admin/upload") ||
		strings.HasPrefix(path, "/api/install/restore") ||
		strings.HasPrefix(path, "/api/admin/backup") ||
		strings.HasPrefix(path, "/api/agent-pq/") {
		return true
	}
	if (strings.HasPrefix(path, "/api/admin/") || strings.HasPrefix(path, "/api/clients/")) &&
		strings.Contains(path, "/file") {
		return true
	}
	return false
}

// SlowBodyDeadlineHandler bounds HTTP/1.x request-body reads after headers have
// arrived, preventing slow-body clients from pinning goroutines indefinitely
// while leaving HTTP/2 streams, upgrades, and large uploads untouched.
func SlowBodyDeadlineHandler(next http.Handler, bodyTimeout time.Duration) http.Handler {
	if bodyTimeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor >= 2 || r.Header.Get("Upgrade") != "" || isLongLivedOrLargeUploadPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
		defer func() {
			_ = rc.SetReadDeadline(time.Time{})
		}()
		next.ServeHTTP(w, r)
	})
}
