package telegram

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari/pkg/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSendTextMessageContextEscapesHTML(t *testing.T) {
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

	var gotText string
	var gotParseMode string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		gotText = r.FormValue("text")
		gotParseMode = r.FormValue("parse_mode")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	sender := &TelegramSender{
		Addition: Addition{
			Endpoint: server.URL + "/bot",
			BotToken: "token",
			ChatID:   "123",
		},
	}
	err = sender.SendTextMessageContext(context.Background(), `msg <script>&"'>`, `title <b>&"'>`)
	if err != nil {
		t.Fatalf("SendTextMessageContext: %v", err)
	}
	if gotParseMode != "HTML" {
		t.Fatalf("parse_mode = %q, want HTML", gotParseMode)
	}
	want := "<b>title &lt;b&gt;&amp;&#34;&#39;&gt;</b>\nmsg &lt;script&gt;&amp;&#34;&#39;&gt;"
	if gotText != want {
		t.Fatalf("text = %q, want %q", gotText, want)
	}
}
