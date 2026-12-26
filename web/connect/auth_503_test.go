package connectapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openClosedTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "closed.db")
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
	return db
}

func TestBridgeReturns503OnClosedDatabaseForTokenAndDPoP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	enrollment.InvalidateAllAuthCaches()
	t.Cleanup(enrollment.InvalidateAllAuthCaches)

	closed := openClosedTestDB(t)
	restore := dbcore.SetDBInstanceForTest(closed)
	t.Cleanup(restore)

	// 1. Token lookup storage failure -> 503 + Retry-After (never 401).
	r := gin.New()
	r.Any("/komari.metrics.v1.MetricsService/SubmitMetrics", bridge(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil))
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/komari.metrics.v1.MetricsService/SubmitMetrics", nil)
	req.Header.Set("Authorization", "Bearer ka_storage_error_test")
	req.Host = "panel.example"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "2", rec.Header().Get("Retry-After"))

	// 2. verifyDPoP -> ResolveAgentProofKey storage failure -> 503 + Retry-After (never 401).
	r2 := gin.New()
	r2.Use(func(c *gin.Context) {
		api.SetPrincipal(c, rpc.NewAgentPrincipal("agent-db-down"))
		c.Next()
	})
	r2.Any("/komari.metrics.v1.MetricsService/SubmitMetrics", bridge(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil))
	req2 := httptest.NewRequest(http.MethodPost, "https://panel.example/komari.metrics.v1.MetricsService/SubmitMetrics", nil)
	req2.Host = "panel.example"
	rec2 := httptest.NewRecorder()
	r2.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusServiceUnavailable, rec2.Code)
	require.Equal(t, "2", rec2.Header().Get("Retry-After"))
}
