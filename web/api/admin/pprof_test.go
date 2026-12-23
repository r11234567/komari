package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPprofEndpointsEnabledByDefaultWithOptOut(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterPprofRoutes(r.Group("/api/admin"))

	for _, envVal := range []string{"", "true"} {
		t.Setenv("KOMARI_PPROF_ENABLED", envVal)
		for _, path := range []string{"/api/admin/pprof/summary", "/api/admin/pprof/goroutine?format=text"} {
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("KOMARI_PPROF_ENABLED=%q %s status = %d, want 200: %s", envVal, path, rec.Code, rec.Body.String())
			}
		}
	}

	for _, envVal := range []string{"false", "0"} {
		t.Setenv("KOMARI_PPROF_ENABLED", envVal)
		for _, path := range []string{"/api/admin/pprof/summary", "/api/admin/pprof/goroutine?format=text"} {
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("KOMARI_PPROF_ENABLED=%q %s status = %d, want 403", envVal, path, rec.Code)
			}
		}
	}
}
