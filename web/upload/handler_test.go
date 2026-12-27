package upload

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestArchiveEndpointsRequireInteractiveSession(t *testing.T) {
	for _, principal := range []*rpc.Principal{nil, rpc.NewAnonymousPrincipal(), rpc.NewAgentPrincipal("node"), rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{}), rpc.NewUserPrincipal("user-without-session")} {
		h := NewHandler(NewStore(t.TempDir()), nil)
		for _, handler := range []gin.HandlerFunc{h.Init, h.Chunk, h.Merge, h.Cancel} {
			r := gin.New()
			r.POST("/upload", func(c *gin.Context) { api.SetPrincipal(c, principal); handler(c) })
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/upload", nil))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("principal %v: %d", principal, rec.Code)
			}
		}
	}
}

func TestCancelUnknownUploadReturnsNotFound(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(restore)

	const userUUID = "upload-cancel-user"
	const sessionToken = "upload-cancel-session"
	if err := db.Create(&models.User{UUID: userUUID, Username: "upload-admin", Passwd: "unused"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Session{
		UUID:    userUUID,
		Session: accounts.SessionIDForCookie(sessionToken),
		Expires: time.Now().UTC().Add(time.Hour),
	}).Error; err != nil {
		t.Fatal(err)
	}

	h := NewHandler(NewStore(t.TempDir()), nil)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/upload/cancel", func(c *gin.Context) {
		api.SetPrincipal(c, rpc.NewUserPrincipal(userUUID))
		h.Cancel(c)
	})
	req := httptest.NewRequest(http.MethodPost, "/upload/cancel", bytes.NewReader([]byte(`{"upload_id":"does-not-exist"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: sessionToken})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cancel unknown upload status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
}
