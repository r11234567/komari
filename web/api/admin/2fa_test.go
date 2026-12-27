package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/security"
	"github.com/pquerna/otp/totp"
)

func TestEnable2FAValidatesCodeFirstAndChecksRegisteredFactors(t *testing.T) {
	db := dbcore.GetDBInstance()
	if db == nil {
		t.Skip("database unavailable")
	}

	user, err := accounts.CreateAccount("2fa-user-"+uuid.NewString()[:8], "Strong-Password-123")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = accounts.DeleteAccountByUsername(user.Username)
		db.Where("user_uuid = ?", user.UUID).Delete(&models.UserPasskey{})
	})

	// Enroll a passkey without TOTP so TwoFactor == "" while HasSecondFactor == true.
	if err := db.Omit("User").Create(&models.UserPasskey{
		CredentialHash: uuid.NewString(),
		CredentialID:   "cred-" + uuid.NewString()[:8],
		UserUUID:       user.UUID,
		RPID:           "panel.example.test",
		Name:           "Primary Key",
		PublicKey:      "pk",
	}).Error; err != nil {
		t.Fatal(err)
	}

	newKey, err := totp.Generate(totp.GenerateOpts{Issuer: "Komari", AccountName: user.Username})
	if err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/admin/2fa/enable", func(c *gin.Context) {
		c.Set("uuid", user.UUID)
		Enable2FA(c)
	})

	challengeID, err := storePending2FAChallenge(user.UUID, newKey.Secret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deletePending2FAChallenge(challengeID) })

	// Raw secret cookie (legacy format) must be rejected with 400.
	rawSecretReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"000000"}`)))
	rawSecretReq.Header.Set("Content-Type", "application/json")
	rawSecretReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: newKey.Secret()})
	rawSecretRec := httptest.NewRecorder()
	r.ServeHTTP(rawSecretRec, rawSecretReq)
	if rawSecretRec.Code != http.StatusBadRequest {
		t.Fatalf("raw secret cookie status = %d, want 400", rawSecretRec.Code)
	}

	// Challenge owned by another user must be rejected with 400.
	otherChallenge, err := storePending2FAChallenge("other-user-uuid", newKey.Secret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deletePending2FAChallenge(otherChallenge) })
	otherUserReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"000000"}`)))
	otherUserReq.Header.Set("Content-Type", "application/json")
	otherUserReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: otherChallenge})
	otherUserRec := httptest.NewRecorder()
	r.ServeHTTP(otherUserRec, otherUserReq)
	if otherUserRec.Code != http.StatusBadRequest {
		t.Fatalf("cross-user challenge status = %d, want 400", otherUserRec.Code)
	}

	// Query parameter code must be rejected with 400.
	validCode, err := totp.GenerateCode(newKey.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	queryReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable?code="+validCode, nil)
	queryReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
	queryRec := httptest.NewRecorder()
	r.ServeHTTP(queryRec, queryReq)
	if queryRec.Code != http.StatusBadRequest {
		t.Fatalf("query code status = %d, want 400", queryRec.Code)
	}

	// An invalid TOTP code must fail 400 BEFORE checking/consuming step-up.
	badReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"000000"}`)))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
	badRec := httptest.NewRecorder()
	r.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid TOTP code status = %d, want 400", badRec.Code)
	}

	// Valid TOTP code for a user who already has a Passkey must require step-up (401).
	noStepUpReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"`+validCode+`"}`)))
	noStepUpReq.Header.Set("Content-Type", "application/json")
	noStepUpReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
	noStepUpRec := httptest.NewRecorder()
	r.ServeHTTP(noStepUpRec, noStepUpReq)
	if noStepUpRec.Code != http.StatusUnauthorized {
		t.Fatalf("passkey user enabling TOTP without step-up = %d, want 401", noStepUpRec.Code)
	}
}

func TestRotate2FARequiresStrictFreshAndInvalidatesAfterFiveFailures(t *testing.T) {
	db := dbcore.GetDBInstance()
	if db == nil {
		t.Skip("database unavailable")
	}
	user, session, ctx := sudoAdminFixture(t)
	if exp := credentialaction.GrantSudo(ctx); exp.IsZero() {
		t.Fatal("expected GrantSudo to return expiry")
	}

	oldUser, err := accounts.GetUserByUUID(user)
	if err != nil {
		t.Fatal(err)
	}
	oldCode, err := totp.GenerateCode(oldUser.TwoFactor, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := totp.Generate(totp.GenerateOpts{Issuer: "Komari", AccountName: oldUser.Username})
	if err != nil {
		t.Fatal(err)
	}
	newCode, err := totp.GenerateCode(newKey.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("uuid", user)
		c.Set("principal", rpc.NewUserPrincipal(user))
		c.Next()
	})
	r.POST("/api/admin/2fa/generate", Generate2FA)
	r.POST("/api/admin/2fa/enable", Enable2FA)

	// Active sudo alone must NOT allow rotating/generating 2FA.
	genSudoReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/generate", nil)
	genSudoReq.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
	genSudoRec := httptest.NewRecorder()
	r.ServeHTTP(genSudoRec, genSudoReq)
	if genSudoRec.Code != http.StatusUnauthorized {
		t.Fatalf("generate with only sudo = %d, want 401 (body=%s)", genSudoRec.Code, genSudoRec.Body.String())
	}

	challengeID, err := storePending2FAChallenge(user, newKey.Secret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deletePending2FAChallenge(challengeID) })

	// Active sudo alone must NOT allow overwriting existing TOTP via /enable.
	enSudoReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"`+newCode+`"}`)))
	enSudoReq.Header.Set("Content-Type", "application/json")
	enSudoReq.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
	enSudoReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
	enSudoRec := httptest.NewRecorder()
	r.ServeHTTP(enSudoRec, enSudoReq)
	if enSudoRec.Code != http.StatusUnauthorized {
		t.Fatalf("enable with only sudo = %d, want 401 (body=%s)", enSudoRec.Code, enSudoRec.Body.String())
	}

	// 5 invalid new TOTP attempts invalidate the challenge and clear the cookie.
	for i := 0; i < maxPending2FAAttempts; i++ {
		badReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"000000"}`)))
		badReq.Header.Set("Content-Type", "application/json")
		badReq.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
		badReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
		badRec := httptest.NewRecorder()
		r.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d status = %d, want 400", i+1, badRec.Code)
		}
		if i == maxPending2FAAttempts-1 {
			var cleared bool
			for _, cookie := range badRec.Result().Cookies() {
				if cookie.Name == security.TwoFactorSecretCookieName && cookie.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Fatal("expected 2FA challenge cookie to be cleared after 5th failed attempt")
			}
		}
	}

	// 6th attempt with the valid new code + valid fresh old code must fail because challenge is invalidated.
	afterRevokeReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"`+newCode+`"}`)))
	afterRevokeReq.Header.Set("Content-Type", "application/json")
	afterRevokeReq.Header.Set("X-2FA-Code", oldCode)
	afterRevokeReq.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
	afterRevokeReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: challengeID})
	afterRevokeRec := httptest.NewRecorder()
	r.ServeHTTP(afterRevokeRec, afterRevokeReq)
	if afterRevokeRec.Code != http.StatusBadRequest {
		t.Fatalf("valid code after challenge revocation = %d, want 400", afterRevokeRec.Code)
	}

	// Fresh challenge + valid old X-2FA-Code + valid new body code succeeds.
	freshChallenge, err := storePending2FAChallenge(user, newKey.Secret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deletePending2FAChallenge(freshChallenge) })
	okReq := httptest.NewRequest(http.MethodPost, "/api/admin/2fa/enable", bytes.NewReader([]byte(`{"code":"`+newCode+`"}`)))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-2FA-Code", oldCode)
	okReq.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
	okReq.AddCookie(&http.Cookie{Name: security.TwoFactorSecretCookieName, Value: freshChallenge})
	okRec := httptest.NewRecorder()
	r.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("rotate 2FA with fresh old code + new body code = %d, want 200 (body=%s)", okRec.Code, okRec.Body.String())
	}
}
