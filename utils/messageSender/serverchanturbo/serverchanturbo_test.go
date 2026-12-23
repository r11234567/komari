package serverchanturbo

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/komari-monitor/komari/pkg/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestServerChanTurboUsesOutboundPolicyAndBoundsErrorResponse(t *testing.T) {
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
		switch r.URL.Path {
		case "/error-huge":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, strings.Repeat("a", 70<<10))
		case "/error-long":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, strings.Repeat("b", 4096))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)

	sender := &ServerChanTurboSender{Addition: Addition{APIURL: server.URL}}
	if err := sender.SendTextMessage("msg", "title"); err == nil || hits.Load() != 0 {
		t.Fatalf("default policy admitted loopback: err=%v hits=%d", err, hits.Load())
	}
	if err := config.Set(config.SSRFProtectionEnabledKey, false); err != nil {
		t.Fatal(err)
	}
	if err := sender.SendTextMessage("msg", "title"); err != nil || hits.Load() != 1 {
		t.Fatalf("explicit private endpoint failed: err=%v hits=%d", err, hits.Load())
	}
	sender.APIURL = server.URL + "/error-long"
	if err := sender.SendTextMessage("msg", "title"); err == nil || len(err.Error()) > 1200 || !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected long error response: %v", err)
	}
	sender.APIURL = server.URL + "/error-huge"
	if err := sender.SendTextMessage("msg", "title"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected huge error response: %v", err)
	}
}
