package jsonrpc

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/oauth"
	"github.com/komari-monitor/komari/web/signonauth"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestMaskSecretString(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"", ""},
		{"abc", "●●●"},
		{"1234567890", "●●●●●●●●●●"},
		{"secret_token_123", strings.Repeat("●", 16)},
	}

	for _, tc := range tests {
		got := maskSecretString(tc.input)
		if got != tc.expected {
			t.Errorf("maskSecretString(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestIsMaskedSecret(t *testing.T) {
	if isMaskedSecret("") {
		t.Errorf("isMaskedSecret(\"\") should be false")
	}
	if !isMaskedSecret("●●●●●") {
		t.Errorf("isMaskedSecret(\"●●●●●\") should be true")
	}
	if !isMaskedSecret("*****") {
		t.Errorf("isMaskedSecret(\"*****\") should be true")
	}
	if isMaskedSecret("●●●abc") {
		t.Errorf("isMaskedSecret(\"●●●abc\") should be false")
	}
	if isMaskedSecret("my_secret_token") {
		t.Errorf("isMaskedSecret(\"my_secret_token\") should be false")
	}
}

func TestMaskAdditionSecrets(t *testing.T) {
	secretFields := map[string]bool{
		"bot_token": true,
	}
	input := `{"bot_token":"123456:ABC","chat_id":"987654"}`
	masked := maskAdditionSecrets("telegram", input, secretFields)

	var data map[string]any
	if err := json.Unmarshal([]byte(masked), &data); err != nil {
		t.Fatalf("failed to unmarshal masked json: %v", err)
	}

	if data["chat_id"] != "987654" {
		t.Errorf("chat_id should not be masked, got %v", data["chat_id"])
	}
	expectedDots := strings.Repeat("●", len("123456:ABC"))
	if data["bot_token"] != expectedDots {
		t.Errorf("bot_token masked = %v, want %v", data["bot_token"], expectedDots)
	}
}

func TestRestoreAdditionSecrets(t *testing.T) {
	secretFields := map[string]bool{
		"bot_token": true,
	}
	oldJSON := `{"bot_token":"super-secret-123","chat_id":"111"}`

	// Case 1: Frontend sends masked dots back unchanged (e.g. user only changed chat_id)
	incomingMasked := `{"bot_token":"●●●●●●●●●●●●●●●●","chat_id":"222"}`
	restored := restoreAdditionSecrets(incomingMasked, oldJSON, secretFields)

	var data map[string]any
	if err := json.Unmarshal([]byte(restored), &data); err != nil {
		t.Fatalf("failed to unmarshal restored json: %v", err)
	}
	if data["bot_token"] != "super-secret-123" {
		t.Errorf("bot_token should have been restored to super-secret-123, got %v", data["bot_token"])
	}
	if data["chat_id"] != "222" {
		t.Errorf("chat_id should be updated to 222, got %v", data["chat_id"])
	}

	// Case 2: Frontend sends a brand new secret
	incomingNew := `{"bot_token":"brand-new-secret","chat_id":"222"}`
	restoredNew := restoreAdditionSecrets(incomingNew, oldJSON, secretFields)

	var dataNew map[string]any
	if err := json.Unmarshal([]byte(restoredNew), &dataNew); err != nil {
		t.Fatalf("failed to unmarshal restored json: %v", err)
	}
	if dataNew["bot_token"] != "brand-new-secret" {
		t.Errorf("bot_token should be brand-new-secret, got %v", dataNew["bot_token"])
	}
}

func TestAdminSetOidcValidatesBeforePersisting(t *testing.T) {
	oauth.All()
	db, err := gorm.Open(sqlite.Open("file:admin_set_oidc_test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&config.ConfigItem{}, &models.OidcProvider{}, &models.User{}, &models.Session{}); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	restore := dbcore.SetDBInstanceForTest(db)
	config.SetDb(db)
	t.Cleanup(func() {
		_ = oauth.Shutdown()
		restore()
		if prev := dbcore.GetDBInstance(); prev != nil {
			config.SetDb(prev)
		} else {
			config.InvalidateCache()
		}
		_ = sqlDB.Close()
	})

	if err := config.Set(config.OAuthProviderKey, "qq"); err != nil {
		t.Fatal(err)
	}
	validJSON := `{"app_id":"1001","app_key":"secret","aggregation_url":"https://valid.qq-agg.example","login_type":"qq"}`
	if err := database.SaveOidcConfig(&models.OidcProvider{Name: "qq", Addition: validJSON}); err != nil {
		t.Fatal(err)
	}
	if err := oauth.LoadProvider("qq", validJSON); err != nil {
		t.Fatal(err)
	}
	const userUUID = "oidc-admin-test"
	const sessionTok = "oidc-session-test"
	if err := db.Create(&models.User{UUID: userUUID, Username: userUUID, Passwd: "unused", TwoFactor: "JBSWY3DPEHPK3PXP"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Session{UUID: userUUID, Session: accounts.SessionIDForCookie(sessionTok), Expires: time.Now().UTC().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	principal := rpc.NewUserPrincipal(userUUID)
	grantToken, err := signonauth.Create(principal, sessionTok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := signonauth.WithToken(rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal: principal, UserUUID: userUUID, SessionToken: sessionTok,
	}), grantToken)
	badReq := rpc.NewRequest(1, "admin:setOidcProvider", map[string]any{
		"name":     "qq",
		"addition": `{"app_id":"1001","app_key":"secret","aggregation_url":"http://insecure.qq-agg.example","login_type":"qq"}`,
	})
	_, rpcErr := adminSetOidc(ctx, badReq)
	if rpcErr == nil || rpcErr.Code != rpc.InvalidParams {
		t.Fatalf("expected InvalidParams error for insecure QQ URL, got %+v", rpcErr)
	}
	stored, err := database.GetOidcConfigByName("qq")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Addition != validJSON {
		t.Fatalf("DB was polluted with invalid config: got %s, want %s", stored.Addition, validJSON)
	}
}
