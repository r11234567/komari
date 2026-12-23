package install

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	appconfig "github.com/komari-monitor/komari/pkg/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupInstallRouter(t *testing.T) (*gin.Engine, *gorm.DB, *Controller) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+filepath.ToSlash(filepath.Join(t.TempDir(), "install.db"))+"?mode=rwc"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open install database: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &appconfig.ConfigItem{}); err != nil {
		t.Fatalf("migrate install database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get install sql database: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	appconfig.SetDb(db)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	controller := NewController(db)
	controller.Activate()
	controller.Register(r)
	return r, db, controller
}

func performJSON(r http.Handler, method, path string, body any, token ...string) *httptest.ResponseRecorder {
	encoded, _ := json.Marshal(body)
	request := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	request.Header.Set("Content-Type", "application/json")
	if len(token) > 0 && token[0] != "" {
		request.Header.Set(TokenHeader, token[0])
	}
	response := httptest.NewRecorder()
	r.ServeHTTP(response, request)
	return response
}

func TestInstallRejectsInvalidInputWithoutCreatingAccount(t *testing.T) {
	r, db, controller := setupInstallRouter(t)
	response := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username: "admin", Password: "short", Sitename: "Komari",
	}, controller.Token())
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid install status = %d, want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("invalid install created users: count=%d err=%v", count, err)
	}
}

func TestInstallRejectsWeakPasswordWithoutCreatingAccount(t *testing.T) {
	r, db, controller := setupInstallRouter(t)
	response := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username: "admin", Password: "lowercaseonly1", Sitename: "Komari", MetricDSN: "./data/metrics.db",
	}, controller.Token())
	if response.Code != http.StatusBadRequest {
		t.Fatalf("weak password status = %d, want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("weak password created users: count=%d err=%v", count, err)
	}
}

func TestInstallCompletesAndPersistsSettings(t *testing.T) {
	r, db, controller := setupInstallRouter(t)
	metricDSN := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "metrics.db")) + "?mode=rwc"
	response := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username:    "owner",
		Password:    "Correct-horse-battery-staple1",
		Sitename:    "My Komari",
		Description: "Private monitoring",
		MetricDSN:   metricDSN,
	}, controller.Token())
	if response.Code != http.StatusOK {
		t.Fatalf("complete install status = %d: %s", response.Code, response.Body.String())
	}
	var user models.User
	if err := db.First(&user, "username = ?", "owner").Error; err != nil {
		t.Fatalf("find installed admin: %v", err)
	}
	want := map[string]any{
		appconfig.SitenameKey:         "My Komari",
		appconfig.DescriptionKey:      "Private monitoring",
		metricstore.MetricDBDriverKey: "sqlite",
		metricstore.MetricDBDSNKey:    metricDSN,
	}
	got, err := appconfig.GetAll()
	if err != nil {
		t.Fatalf("read all install settings: %v", err)
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("setting %s = %#v, want %#v", key, got[key], value)
		}
	}

	repeat := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username: "other", Password: "Another-password1", Sitename: "Other", MetricDSN: "./data/metrics.db",
	}, controller.Token())
	if repeat.Code != http.StatusConflict {
		t.Fatalf("repeat install status = %d, want %d", repeat.Code, http.StatusConflict)
	}
}

func TestInstallRejectsUnknownDSN(t *testing.T) {
	r, db, controller := setupInstallRouter(t)
	response := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username: "admin", Password: "Strong-password1", Sitename: "Komari",
		MetricDSN: "not-a-recognized-dsn",
	}, controller.Token())
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown DSN status = %d, want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed DSN created users: count=%d err=%v", count, err)
	}
}

func TestCompletedInstallationRoutesCannotRunAgain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterCompleted(r)

	statusRequest := httptest.NewRequest(http.MethodGet, APIPath+"/status", nil)
	statusResponse := httptest.NewRecorder()
	r.ServeHTTP(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK {
		t.Fatalf("completed status = %d: %s", statusResponse.Code, statusResponse.Body.String())
	}
	var statusPayload struct {
		Status string `json:"status"`
		Data   Status `json:"data"`
	}
	if err := json.Unmarshal(statusResponse.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode completed status: %v", err)
	}
	if statusPayload.Status != "success" || statusPayload.Data.State != "completed" || statusPayload.Data.Required {
		t.Fatalf("unexpected completed status: %+v", statusPayload)
	}

	for _, endpoint := range []string{"/complete", "/restore"} {
		request := httptest.NewRequest(http.MethodPost, APIPath+endpoint, nil)
		response := httptest.NewRecorder()
		r.ServeHTTP(response, request)
		if response.Code != http.StatusConflict {
			t.Fatalf("repeat request %s status = %d, want %d: %s", endpoint, response.Code, http.StatusConflict, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), "installation is already completed") {
			t.Fatalf("repeat request %s returned unexpected body: %s", endpoint, response.Body.String())
		}
	}
}

func TestInstallDefaultsToNoTokenWhenEnvUnset(t *testing.T) {
	t.Setenv(TokenEnvKey, "")
	r, db, controller := setupInstallRouter(t)
	if controller.Token() != "" {
		t.Fatalf("token = %q, want empty when %s is unset", controller.Token(), TokenEnvKey)
	}
	statusResp := httptest.NewRecorder()
	r.ServeHTTP(statusResp, httptest.NewRequest(http.MethodGet, APIPath+"/status", nil))
	if statusResp.Code != http.StatusOK || !strings.Contains(statusResp.Body.String(), `"token_required":false`) {
		t.Fatalf("status response = %d %s, want 200 with token_required:false", statusResp.Code, statusResp.Body.String())
	}
	metricDSN := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "metrics.db")) + "?mode=rwc"
	resp := performJSON(r, http.MethodPost, APIPath+"/complete", completeRequest{
		Username: "owner", Password: "Correct-horse-battery-staple1", Sitename: "My Komari", MetricDSN: metricDSN,
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("complete without token status = %d: %s", resp.Code, resp.Body.String())
	}
	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("expected 1 admin user, got count=%d err=%v", count, err)
	}
}

func TestInstallRequiresValidTokenAndSupportsEnvOverride(t *testing.T) {
	t.Setenv(TokenEnvKey, "custom-bootstrap-token-123456")
	r, db, controller := setupInstallRouter(t)
	if controller.Token() != "custom-bootstrap-token-123456" {
		t.Fatalf("token = %q, want env override", controller.Token())
	}

	statusResp := httptest.NewRecorder()
	r.ServeHTTP(statusResp, httptest.NewRequest(http.MethodGet, APIPath+"/status", nil))
	if statusResp.Code != http.StatusOK || !strings.Contains(statusResp.Body.String(), `"token_required":true`) {
		t.Fatalf("status response = %d %s, want 200 with token_required:true", statusResp.Code, statusResp.Body.String())
	}

	for _, endpoint := range []string{"/complete", "/restore"} {
		for _, tok := range []string{"", "wrong-token"} {
			resp := performJSON(r, http.MethodPost, APIPath+endpoint, completeRequest{
				Username: "admin", Password: "Strong-password1", Sitename: "Komari", MetricDSN: "./data/metrics.db",
			}, tok)
			if resp.Code != http.StatusUnauthorized {
				t.Fatalf("%s with token=%q status = %d, want 401: %s", endpoint, tok, resp.Code, resp.Body.String())
			}
		}
	}

	var count int64
	if err := db.Model(&models.User{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("unauthorized install requests created users: count=%d err=%v", count, err)
	}
}

func TestInstallRejectsWeakEnvTokenAndRateLimitsFailures(t *testing.T) {
	t.Setenv(TokenEnvKey, "1234")
	r, _, controller := setupInstallRouter(t)
	if controller.Token() == "1234" || len(controller.Token()) != 64 {
		t.Fatalf("weak env token was accepted or not replaced: len=%d", len(controller.Token()))
	}

	for i := 0; i < maxFailedTokenAttempts; i++ {
		encoded, _ := json.Marshal(completeRequest{
			Username: "admin", Password: "Strong-password1", Sitename: "Komari", MetricDSN: "./data/metrics.db",
		})
		req := httptest.NewRequest(http.MethodPost, APIPath+"/complete", bytes.NewReader(encoded))
		req.RemoteAddr = "198.51.100.42:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(TokenHeader, "wrong-token")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}

	// Sixth attempt from the same IP is locked out even with the valid token.
	encoded, _ := json.Marshal(completeRequest{
		Username: "admin", Password: "short", Sitename: "Komari", MetricDSN: "./data/metrics.db",
	})
	req := httptest.NewRequest(http.MethodPost, APIPath+"/complete", bytes.NewReader(encoded))
	req.RemoteAddr = "198.51.100.42:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(TokenHeader, controller.Token())
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked out attempt status = %d, want 429: %s", rec.Code, rec.Body.String())
	}
}
