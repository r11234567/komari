package cloudflared_test

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/utils/cloudflared"
	"github.com/komari-monitor/komari/utils/secureconfig"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestStatusDoesNotExposeToken(t *testing.T) {
	const token = "test-cloudflare-token"
	t.Setenv("KOMARI_CLOUDFLARED_TOKEN", token)

	status := cloudflared.Status()
	if !status.EnvTokenPresent {
		t.Fatalf("expected environment token to be detected")
	}

	payload, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("failed to marshal status: %v", err)
	}

	if strings.Contains(string(payload), token) {
		t.Fatalf("expected status payload not to contain the raw token")
	}
}

func TestStoredTokenDecryptionFailureDoesNotFallbackToCiphertext(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cloudflared-test.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite failed: %v", err)
	}
	if err := db.AutoMigrate(&config.ConfigItem{}); err != nil {
		t.Fatalf("automigrate failed: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql.DB failed: %v", err)
	}
	restore := dbcore.SetDBInstanceForTest(db)
	config.SetDb(db)
	t.Cleanup(func() {
		config.InvalidateCache()
		restore()
		_ = sqlDB.Close()
	})

	t.Setenv("KOMARI_CLOUDFLARED_TOKEN", "")
	t.Setenv("KOMARI_SECRET_KEY", "test-secret-key-alpha-123456")

	// 1. Valid round-trip SaveToken -> LoadToken -> Status().
	const secretToken = "eyJhIjoiYWNjLTEiLCJ0IjoidHVuLTEiLCJzIjoic2VjLTEifQ=="
	if err := cloudflared.SaveToken(secretToken); err != nil {
		t.Fatalf("SaveToken failed: %v", err)
	}
	got, err := cloudflared.LoadToken()
	if err != nil {
		t.Fatalf("LoadToken failed: %v", err)
	}
	if got != secretToken {
		t.Fatalf("LoadToken = %q, want %q", got, secretToken)
	}
	if !cloudflared.Status().TokenStored {
		t.Fatal("expected Status().TokenStored to be true for valid encrypted token")
	}

	// 2. Rotating secret key must fail closed rather than returning ciphertext.
	encrypted, err := config.GetAs[string](config.CloudflareTunnelTokenKey, "")
	if err != nil || encrypted == "" {
		t.Fatalf("expected stored ciphertext, got %q err=%v", encrypted, err)
	}
	t.Setenv("KOMARI_SECRET_KEY", "test-secret-key-beta-987654")
	if got, err := cloudflared.LoadToken(); err == nil || got != "" {
		t.Fatalf("expected decryption error after key rotation, got token=%q err=%v", got, err)
	}
	status := cloudflared.Status()
	if status.TokenStored {
		t.Fatal("expected TokenStored=false when stored token cannot be decrypted")
	}
	if status.ErrorMessage == "" || strings.Contains(status.ErrorMessage, encrypted) {
		t.Fatalf("unexpected ErrorMessage after decryption failure: %q", status.ErrorMessage)
	}

	// 3. Corrupted non-JSON ciphertext must also fail closed.
	corrupt := base64.StdEncoding.EncodeToString([]byte("corrupt-ciphertext-payload-123456"))
	if err := config.Set(config.CloudflareTunnelTokenKey, corrupt); err != nil {
		t.Fatal(err)
	}
	if got, err := cloudflared.LoadToken(); err == nil || got != "" {
		t.Fatalf("expected error for corrupt ciphertext, got token=%q err=%v", got, err)
	}

	// 4. Legacy plaintext Cloudflare JSON base64 token remains compatible.
	legacyPlain := base64.StdEncoding.EncodeToString([]byte(`{"a":"acct","t":"tunnel","s":"secret"}`))
	if err := config.Set(config.CloudflareTunnelTokenKey, legacyPlain); err != nil {
		t.Fatal(err)
	}
	if _, err := secureconfig.DecryptString(legacyPlain); err == nil {
		t.Fatal("expected legacy plaintext token not to decrypt under AES-GCM")
	}
	gotLegacy, err := cloudflared.LoadToken()
	if err != nil || gotLegacy != legacyPlain {
		t.Fatalf("expected legacy plaintext token compatibility, got token=%q err=%v", gotLegacy, err)
	}
}
