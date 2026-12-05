package passkeycredential

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/config"
)

func resetNativeTestState() {
	loginPool.mu.Lock()
	loginPool.records = make(map[string]ceremony)
	loginPool.mu.Unlock()
	registerPool.mu.Lock()
	registerPool.records = make(map[string]ceremony)
	registerPool.mu.Unlock()
	for _, admission := range []*loginAdmission{discoverableLogin, accountFirstLogin, completeLogin} {
		admission.rate.mu.Lock()
		clear(admission.rate.buckets)
		admission.rate.mu.Unlock()
	}
	InvalidateAccountFirstEnvelopeCache()
}

func signedAssertionFor(t *testing.T, private *ecdsa.PrivateKey, id []byte, owner, rpID, origin, challenge string, counter uint32, flags byte) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, counter)
	clientHash := sha256.Sum256(client)
	message := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := json.Marshal(map[string]any{
		"id":    enc(id),
		"rawId": enc(id),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(client),
			"authenticatorData": enc(authData),
			"signature":         enc(signature),
			"userHandle":        enc([]byte(owner)),
		},
		"clientExtensionResults": map[string]any{},
	})
	return proof
}

func signedAttestationFor(t *testing.T, id, publicCOSE []byte, rpID, origin, challenge string, counter uint32, flags byte, transports []string) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags|0x40) // attested credential data included
	authData = binary.BigEndian.AppendUint32(authData, counter)
	authData = append(authData, make([]byte, 16)...) // zero AAGUID
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(id)))
	authData = append(authData, id...)
	authData = append(authData, publicCOSE...)
	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":    enc(id),
		"rawId": enc(id),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(client),
			"attestationObject": enc(attObj),
			"transports":        transports,
		},
		"clientExtensionResults": map[string]any{},
	})
	return raw
}

func TestNativePolicyMultiOriginPanelSlotAndFailSoftSnapshot(t *testing.T) {
	resetNativeTestState()
	user, err := accounts.CreateAccount("policy-"+uuid.NewString(), "Synthetic-password-123")
	if err != nil {
		t.Fatal(err)
	}
	_, pub := syntheticPublicKey(t)
	enc := base64.RawURLEncoding.EncodeToString
	credID := []byte("policy-cred-" + uuid.NewString())
	if err := dbcore.GetDBInstance().Omit("User").Create(&models.UserPasskey{
		CredentialHash: idDigest(credID),
		CredentialID:   enc(credID),
		UserUUID:       user.UUID,
		RPID:           "example.test",
		Name:           "Primary key",
		PublicKey:      enc(pub),
		DeviceType:     "multiDevice",
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Partial / invalid native env must NOT error out Read() (which would lock out backup TOTP/OTP).
	t.Setenv("KOMARI_PASSKEY_RP_ID", "example.test")
	t.Setenv("KOMARI_PASSKEY_ORIGIN", "http://insecure.example.test")
	t.Setenv("KOMARI_PASSKEY_PANEL_ORIGIN", "")
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "")

	snap, err := Read(t.Context(), user.UUID)
	if err != nil {
		t.Fatalf("misconfigured native env must fail soft in Read(), got err: %v", err)
	}
	if snap.Running {
		t.Fatal("misconfigured native snapshot must have Running=false")
	}
	if len(snap.Records) != 1 {
		t.Fatalf("misconfigured native snapshot must preserve enrolled Records to prevent 2FA downgrade, got %d", len(snap.Records))
	}
	ctx := WithRequestOrigin(t.Context(), "panel.example.test", true)
	if AvailableAtOrigin(ctx) {
		t.Fatal("AvailableAtOrigin must be false when env is misconfigured")
	}
	if _, _, err := BeginLogin(ctx, "", "198.51.100.1"); !errors.Is(err, credential.ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on misconfigured BeginLogin, got %v", err)
	}
	avail, err := (Provider{}).Available(ctx, credential.Binding{UserID: user.UUID})
	if err != nil || avail {
		t.Fatalf("Provider.Available on misconfigured env = (%v, %v), want (false, nil)", avail, err)
	}

	// Multi-origin + P3 panel origin slot + case-insensitive Host matching.
	t.Setenv("KOMARI_PASSKEY_ORIGIN", "https://admin.example.test, https://backup.example.test")
	t.Setenv("KOMARI_PASSKEY_PANEL_ORIGIN", "https://panel.example.test")
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	upperPanelCtx := WithRequestOrigin(t.Context(), "PANEL.EXAMPLE.TEST", true)
	if !AvailableAtOrigin(upperPanelCtx) {
		t.Fatal("AvailableAtOrigin should accept KOMARI_PASSKEY_PANEL_ORIGIN with uppercase host")
	}
	if AvailableAtOrigin(WithRequestOrigin(t.Context(), "evil.example.test", true)) {
		t.Fatal("AvailableAtOrigin accepted unlisted origin")
	}
	// User only has a multiDevice credential while allow_synced=false -> Provider.Available must be false.
	avail, err = (Provider{}).Available(upperPanelCtx, credential.Binding{UserID: user.UUID})
	if err != nil || avail {
		t.Fatalf("Provider.Available must filter multiDevice when allow_synced=false, got (%v, %v)", avail, err)
	}
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "true")
	avail, err = (Provider{}).Available(upperPanelCtx, credential.Binding{UserID: user.UUID})
	if err != nil || !avail {
		t.Fatalf("Provider.Available must succeed when allow_synced=true, got (%v, %v)", avail, err)
	}
}

func TestNativeAccountFirstLoginUniformitySecurityAndRateLimits(t *testing.T) {
	resetNativeTestState()
	t.Setenv("KOMARI_PASSKEY_RP_ID", "panel.example.test")
	t.Setenv("KOMARI_PASSKEY_ORIGIN", "https://panel.example.test")
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	ctx := WithRequestOrigin(t.Context(), "panel.example.test", true)
	userA, err := accounts.CreateAccount("acct-a-"+uuid.NewString(), "Synthetic-password-123")
	if err != nil {
		t.Fatal(err)
	}
	userB, err := accounts.CreateAccount("acct-b-"+uuid.NewString(), "Synthetic-password-123")
	if err != nil {
		t.Fatal(err)
	}
	privA, pubA := syntheticPublicKey(t)
	privB, pubB := syntheticPublicKey(t)
	idA := make([]byte, 32)
	idB := make([]byte, 32)
	_, _ = rand.Read(idA)
	_, _ = rand.Read(idB)
	enc := base64.RawURLEncoding.EncodeToString

	db := dbcore.GetDBInstance()
	for _, item := range []struct {
		u   models.User
		id  []byte
		pub []byte
	}{
		{userA, idA, pubA},
		{userB, idB, pubB},
	} {
		if err := db.Omit("User").Create(&models.UserPasskey{
			CredentialHash: idDigest(item.id),
			CredentialID:   enc(item.id),
			UserUUID:       item.u.UUID,
			RPID:           "panel.example.test",
			Name:           "Key",
			PublicKey:      enc(item.pub),
			Transports:     []string{"internal", "hybrid"},
			DeviceType:     "singleDevice",
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Omit("User").Create(&models.PasskeyCounter{
			UserUUID:  item.u.UUID,
			KeyDigest: keyDigest(item.id, item.pub),
			Counter:   0,
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Compare known vs unknown account-first BeginLogin descriptor shape (no transports oracle).
	knownOpt, knownTok, err := BeginLogin(ctx, userA.Username, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	unknownOpt, unknownTok, err := BeginLogin(ctx, "nonexistent-"+uuid.NewString(), "203.0.113.11")
	if err != nil {
		t.Fatal(err)
	}
	knownReq := knownOpt.(*protocol.CredentialAssertion).Response
	unknownReq := unknownOpt.(*protocol.CredentialAssertion).Response
	if len(knownReq.AllowedCredentials) != 1 || len(unknownReq.AllowedCredentials) != 1 {
		t.Fatalf("expected 1 allowed credential for both known and unknown, got %d vs %d", len(knownReq.AllowedCredentials), len(unknownReq.AllowedCredentials))
	}
	if len(knownReq.AllowedCredentials[0].Transport) != 0 || len(unknownReq.AllowedCredentials[0].Transport) != 0 {
		t.Fatalf("anonymous account-first login must not leak transports: known=%v unknown=%v", knownReq.AllowedCredentials[0].Transport, unknownReq.AllowedCredentials[0].Transport)
	}
	if len(knownReq.AllowedCredentials[0].CredentialID) != len(unknownReq.AllowedCredentials[0].CredentialID) {
		t.Fatalf("unexpected credential ID lengths: known=%d unknown=%d", len(knownReq.AllowedCredentials[0].CredentialID), len(unknownReq.AllowedCredentials[0].CredentialID))
	}

	// Wrong account assertion against knownTok must fail.
	wrongProof := signedAssertionFor(t, privB, idB, userB.UUID, "panel.example.test", "https://panel.example.test", knownReq.Challenge.String(), 1, 0x05)
	if _, err := CompleteLogin(ctx, knownTok, wrongProof); err == nil {
		t.Fatal("wrong-account assertion succeeded")
	}
	// Unknown account ceremony cannot be verified by real credential.
	unknownProof := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", unknownReq.Challenge.String(), 1, 0x05)
	if _, err := CompleteLogin(ctx, unknownTok, unknownProof); err == nil {
		t.Fatal("unknown-account ceremony accepted real credential")
	}

	// Missing UV flag (0x01 = UP only, no UV) must fail.
	uvOpt, uvTok, err := BeginLogin(ctx, userA.Username, "203.0.113.12")
	if err != nil {
		t.Fatal(err)
	}
	noUVProof := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", uvOpt.(*protocol.CredentialAssertion).Response.Challenge.String(), 1, 0x01)
	if _, err := CompleteLogin(ctx, uvTok, noUVProof); err == nil {
		t.Fatal("assertion without UV flag succeeded")
	}

	// Policy change mid-ceremony must invalidate pending ceremony.
	polOpt, polTok, err := BeginLogin(ctx, userA.Username, "203.0.113.13")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "true")
	polProof := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", polOpt.(*protocol.CredentialAssertion).Response.Challenge.String(), 1, 0x05)
	if _, err := CompleteLogin(ctx, polTok, polProof); err == nil {
		t.Fatal("policy change did not invalidate pending ceremony")
	}
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	// Zero-counter login succeeds, then incrementing counter succeeds, then concurrent same-ceremony race has only 1 winner.
	zeroOpt, zeroTok, err := BeginLogin(ctx, userA.Username, "203.0.113.14")
	if err != nil {
		t.Fatal(err)
	}
	zeroProof := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", zeroOpt.(*protocol.CredentialAssertion).Response.Challenge.String(), 0, 0x05)
	if uid, err := CompleteLogin(ctx, zeroTok, zeroProof); err != nil || uid != userA.UUID {
		t.Fatalf("zero-counter account-first login failed: %v", err)
	}

	// Concurrent CompleteLogin race against two parallel ceremonies with the same counter (5): only one CAS wins!
	opt1, tok1, err := BeginLogin(ctx, userA.Username, "203.0.113.15")
	if err != nil {
		t.Fatal(err)
	}
	opt2, tok2, err := BeginLogin(ctx, userA.Username, "203.0.113.16")
	if err != nil {
		t.Fatal(err)
	}
	proof1 := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", opt1.(*protocol.CredentialAssertion).Response.Challenge.String(), 5, 0x05)
	proof2 := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test", opt2.(*protocol.CredentialAssertion).Response.Challenge.String(), 5, 0x05)

	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, pair := range []struct {
		tok   string
		proof []byte
	}{{tok1, proof1}, {tok2, proof2}} {
		wg.Add(1)
		go func(tok string, proof []byte) {
			defer wg.Done()
			_, err := CompleteLogin(ctx, tok, proof)
			results <- err
		}(pair.tok, pair.proof)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 counter CAS winner in concurrent login race, got %d", wins)
	}

	// BeginLoginWithPrior replaces prior ceremony so >8 retries from same IP do not hit active-slot limit.
	priorTok := ""
	for i := 0; i < 10; i++ {
		_, tok, err := BeginLoginWithPrior(ctx, "", "203.0.113.20", priorTok)
		if err != nil {
			t.Fatalf("retry %d with prior token replacement failed: %v", i, err)
		}
		priorTok = tok
	}

	// Filling the discoverable flow leaves account-first login and registration available.
	resetNativeTestState()
	for i := 0; i < maxLoginPendingPerFlow; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i/maxPendingPerSource+1)
		if _, _, err := BeginLogin(ctx, "", ip); err != nil {
			t.Fatalf("filling login pool at %d failed: %v", i, err)
		}
	}
	if _, _, err := BeginLogin(ctx, "", "198.51.100.250"); !errors.Is(err, credential.ErrLimit) {
		t.Fatalf("expected login pool full ErrLimit, got %v", err)
	}
	accountOptions, accountToken, err := BeginLogin(ctx, userA.Username, "198.51.100.250")
	if err != nil {
		t.Fatalf("account-first login with a full discoverable pool: %v", err)
	}
	if accountOptions == nil || accountToken == "" {
		t.Fatal("account-first login returned no challenge")
	}
	// Consume the source's account-first begin budget while preserving the
	// original challenge. It must still be possible to finish that login.
	for i := 0; i < loginIPBudgetLimit; i++ {
		accountFirstLogin.rate.reserve("198.51.100.250", "")
	}
	proof := signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test",
		accountOptions.(*protocol.CredentialAssertion).Response.Challenge.String(), 6, 0x05)
	if uid, err := CompleteLoginWithIP(ctx, "198.51.100.250", accountToken, proof); err != nil || uid != userA.UUID {
		t.Fatalf("finish with begin budgets saturated: uid=%q err=%v", uid, err)
	}
	regOpt, regTok, err := BeginRegistration(ctx, credential.Binding{UserID: userA.UUID, SessionDigest: "s", SecurityVersion: "v"}, "Backup Key", false)
	if err != nil || regTok == "" || regOpt == nil {
		t.Fatalf("registration was starved by full login pool: %v", err)
	}

	// Account-first requests have an independent in-flight limit.
	resetNativeTestState()
	var accountWork []func()
	for range cap(accountFirstLogin.slots) {
		release, err := accountFirstLogin.acquire()
		if err != nil {
			t.Fatal(err)
		}
		accountWork = append(accountWork, release)
	}
	defer func() {
		for _, release := range accountWork {
			release()
		}
	}()
	if _, _, err := BeginLogin(ctx, userA.Username, "198.51.100.240"); !errors.Is(err, credential.ErrLimit) {
		t.Fatalf("expected bounded account-first concurrency, got %v", err)
	}
	opt, token, err := BeginLogin(ctx, "", "198.51.100.240")
	if err != nil {
		t.Fatalf("discoverable login while account-first is busy: %v", err)
	}
	proof = signedAssertionFor(t, privA, idA, userA.UUID, "panel.example.test", "https://panel.example.test",
		opt.(*protocol.CredentialAssertion).Response.Challenge.String(), 7, 0x05)
	if uid, err := CompleteLoginWithIP(ctx, "198.51.100.240", token, proof); err != nil || uid != userA.UUID {
		t.Fatalf("discoverable login could not finish under load: uid=%q err=%v", uid, err)
	}
	for _, release := range accountWork {
		release()
	}
	accountWork = nil

	// Always-on rate limiting blocks Begin+Complete probe loop from one IP.
	resetNativeTestState()
	hitLimit := false
	for i := 0; i < loginIPBudgetLimit+5; i++ {
		_, tok, err := BeginLogin(ctx, "probe-target", "192.0.2.99")
		if errors.Is(err, credential.ErrLimit) {
			hitLimit = true
			break
		}
		if err != nil {
			t.Fatalf("unexpected error before rate limit at %d: %v", i, err)
		}
		_, _ = CompleteLoginWithIP(ctx, "192.0.2.99", tok, []byte(`{}`))
	}
	if !hitLimit {
		t.Fatal("always-on rate limiter did not block Begin+Complete probing loop")
	}
}

func TestNativeRegistrationDeleteRevocationAndImportConstraints(t *testing.T) {
	resetNativeTestState()
	t.Setenv("KOMARI_PASSKEY_RP_ID", "panel.example.test")
	t.Setenv("KOMARI_PASSKEY_ORIGIN", "https://panel.example.test")
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	ctx := WithRequestOrigin(t.Context(), "panel.example.test", true)
	user, err := accounts.CreateAccount("reg-"+uuid.NewString(), "Synthetic-password-123")
	if err != nil {
		t.Fatal(err)
	}
	binding := credential.Binding{UserID: user.UUID, SessionDigest: "sess-1", SecurityVersion: "ver-1"}

	// Registration exposes username (not raw UUID) in WebAuthn display fields.
	rawOpt, regTok, err := BeginRegistration(ctx, binding, "YubiKey 5", false)
	if err != nil {
		t.Fatal(err)
	}
	creation := rawOpt.(*protocol.CredentialCreation).Response
	if creation.User.Name != user.Username || creation.User.DisplayName != user.Username {
		t.Fatalf("WebAuthn user display = (%q, %q), want %q", creation.User.Name, creation.User.DisplayName, user.Username)
	}

	_, pub1 := syntheticPublicKey(t)
	credID1 := []byte("reg-cred-1-" + uuid.NewString())
	att1 := signedAttestationFor(t, credID1, pub1, "panel.example.test", "https://panel.example.test", creation.Challenge.String(), 1, 0x05, []string{"usb"})
	row1, err := CompleteRegistration(ctx, binding, user, regTok, att1)
	if err != nil {
		t.Fatalf("CompleteRegistration failed: %v", err)
	}
	if row1.Name != "YubiKey 5" || row1.DeviceType != "singleDevice" {
		t.Fatalf("unexpected registered row: %+v", row1)
	}

	// Reload user because RotateCredentialVersion rotated credential_version.
	user, err = accounts.GetUserByUUID(user.UUID)
	if err != nil {
		t.Fatal(err)
	}

	// Deleting last passkey when password login is disabled and OAuth is off must fail even if TOTP is configured!
	if err := accounts.Enable2Fa(user.UUID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	user, err = accounts.GetUserByUUID(user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	_ = config.Set(config.DisablePasswordLoginKey, true)
	_ = config.Set(config.OAuthEnabledKey, false)
	defer func() {
		_ = config.Set(config.DisablePasswordLoginKey, false)
		_ = config.Set(config.OAuthEnabledKey, false)
	}()
	if err := Delete(ctx, user, row1.CredentialID, true); !errors.Is(err, accounts.ErrLastCredential) {
		t.Fatalf("expected ErrLastCredential when password login disabled and OAuth off, got %v", err)
	}

	// Re-enabling password login allows deleting passkey when TOTP is present, and records revocation tombstone.
	_ = config.Set(config.DisablePasswordLoginKey, false)
	if err := Delete(ctx, user, row1.CredentialID, false); err != nil {
		t.Fatalf("expected Delete to succeed with password+TOTP backup, got %v", err)
	}
	var revCount int64
	if err := dbcore.GetDBInstance().Model(&models.PasskeyRevocation{}).Where("credential_hash = ?", row1.CredentialHash).Count(&revCount).Error; err != nil || revCount != 1 {
		t.Fatalf("expected PasskeyRevocation tombstone, count=%d err=%v", revCount, err)
	}

	// Import must reject previously revoked credential as conflict.
	enc := base64.RawURLEncoding.EncodeToString
	revokedPayload, _ := json.Marshal(map[string]any{
		"version": 1,
		"credentials": []Record{{
			UserUUID:   user.UUID,
			ID:         enc(credID1),
			PublicKey:  enc(pub1),
			DeviceType: "singleDevice",
			Counter:    2,
		}},
	})
	// Clear PasskeyImport marker if previous test set it so we exercise record validation.
	_ = dbcore.GetDBInstance().Where("source = ?", pluginID).Delete(&models.PasskeyImport{}).Error
	report, err := Import(ctx, dbcore.GetDBInstance(), bytes.NewReader(revokedPayload), false)
	if err != nil || report.Conflicts != 1 || report.Eligible != 0 {
		t.Fatalf("expected revoked credential to be flagged as conflict, report=%+v err=%v", report, err)
	}

	// Import enforces per-user 64-passkey cap.
	var bulk []Record
	for i := 0; i < 65; i++ {
		_, pub := syntheticPublicKey(t)
		cid := []byte(fmt.Sprintf("bulk-cap-%d-%s", i, uuid.NewString()))
		bulk = append(bulk, Record{
			UserUUID:   user.UUID,
			ID:         enc(cid),
			PublicKey:  enc(pub),
			DeviceType: "singleDevice",
		})
	}
	bulkPayload, _ := json.Marshal(map[string]any{"version": 1, "credentials": bulk})
	capReport, err := Import(ctx, dbcore.GetDBInstance(), bytes.NewReader(bulkPayload), false)
	if err != nil || capReport.Eligible != 64 || capReport.Conflicts != 1 {
		t.Fatalf("expected 64 eligible + 1 conflict for per-user cap, got %+v err=%v", capReport, err)
	}
}

func signedLegacyNonDiscoverableAssertionFor(t *testing.T, private *ecdsa.PrivateKey, id []byte, rpID, origin, challenge string, counter uint32, flags byte) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, counter)
	clientHash := sha256.Sum256(client)
	message := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := json.Marshal(map[string]any{
		"id":    enc(id),
		"rawId": enc(id),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(client),
			"authenticatorData": enc(authData),
			"signature":         enc(signature),
			// Legacy non-discoverable credentials omit userHandle.
		},
		"clientExtensionResults": map[string]any{},
	})
	return proof
}

func descriptorLengthMultiset(descs []protocol.CredentialDescriptor) []int {
	lengths := make([]int, len(descs))
	for i, d := range descs {
		lengths[i] = len(d.CredentialID)
	}
	sort.Ints(lengths)
	return lengths
}

func descriptorIDStrings(descs []protocol.CredentialDescriptor) []string {
	ids := make([]string, len(descs))
	for i, d := range descs {
		ids[i] = base64.RawURLEncoding.EncodeToString(d.CredentialID)
	}
	return ids
}

func TestNativeAccountFirstLoginPrivacyEnvelopeAndLegacyNonDiscoverable(t *testing.T) {
	resetNativeTestState()
	const rpID = "privacy-envelope.example.test"
	const origin = "https://" + rpID
	t.Setenv("KOMARI_PASSKEY_RP_ID", rpID)
	t.Setenv("KOMARI_PASSKEY_ORIGIN", origin)
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	ctx := WithRequestOrigin(t.Context(), rpID, true)
	db := dbcore.GetDBInstance()
	enc := base64.RawURLEncoding.EncodeToString

	createUser := func(prefix string) models.User {
		u, err := accounts.CreateAccount(prefix+"-"+uuid.NewString(), "Synthetic-password-123")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			db.Where("user_uuid = ?", u.UUID).Delete(&models.UserPasskey{})
			db.Where("user_uuid = ?", u.UUID).Delete(&models.PasskeyCounter{})
			db.Where("uuid = ?", u.UUID).Delete(&models.User{})
		})
		return u
	}

	enrollKey := func(u models.User, idLen int, deviceType string, transports []string) (*ecdsa.PrivateKey, []byte) {
		priv, pub := syntheticPublicKey(t)
		id := make([]byte, idLen)
		if _, err := rand.Read(id); err != nil {
			t.Fatal(err)
		}
		if err := db.Omit("User").Create(&models.UserPasskey{
			CredentialHash: idDigest(id),
			CredentialID:   enc(id),
			UserUUID:       u.UUID,
			RPID:           rpID,
			Name:           fmt.Sprintf("Key-%d", idLen),
			PublicKey:      enc(pub),
			Transports:     transports,
			DeviceType:     deviceType,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Omit("User").Create(&models.PasskeyCounter{
			UserUUID:  u.UUID,
			KeyDigest: keyDigest(id, pub),
			Counter:   0,
		}).Error; err != nil {
			t.Fatal(err)
		}
		return priv, id
	}

	multiUser := createUser("priv-multi")
	tripleUser := createUser("priv-triple")
	singleUser := createUser("priv-single")
	syncedOnlyUser := createUser("priv-synced-only")
	zeroUser := createUser("priv-zero")
	nonexistentA := "priv-missing-a-" + uuid.NewString()
	nonexistentB := "priv-missing-b-" + uuid.NewString()

	// Multi-key user with two non-32-byte eligible keys (20B, 64B) plus one ineligible synced key (48B).
	multiPriv20, multiID20 := enrollKey(multiUser, 20, "singleDevice", []string{"usb"})
	multiPriv64, multiID64 := enrollKey(multiUser, 64, "singleDevice", []string{"nfc", "usb"})
	_, _ = enrollKey(multiUser, 48, "multiDevice", []string{"internal", "hybrid"})

	// Triple-key user with 16B + two 32B keys.
	_, _ = enrollKey(tripleUser, 16, "singleDevice", []string{"usb"})
	_, _ = enrollKey(tripleUser, 32, "singleDevice", []string{"internal"})
	_, _ = enrollKey(tripleUser, 32, "singleDevice", []string{"ble"})

	// Single-key user with 64B key.
	singlePriv64, singleID64 := enrollKey(singleUser, 64, "singleDevice", []string{"usb"})

	// Existing account with only an ineligible multiDevice key (80B) while allow_synced=false.
	_, _ = enrollKey(syncedOnlyUser, 80, "multiDevice", []string{"hybrid"})

	// Expected envelope while allow_synced=false: {16:1, 20:1, 32:2, 64:1} -> [16, 20, 32, 32, 64].
	wantLengths := []int{16, 20, 32, 32, 64}
	targets := []struct {
		label    string
		username string
		mustHave [][]byte
	}{
		{"multi-key", multiUser.Username, [][]byte{multiID20, multiID64}},
		{"triple-key", tripleUser.Username, nil},
		{"single-key-64b", singleUser.Username, [][]byte{singleID64}},
		{"synced-only-ineligible", syncedOnlyUser.Username, nil},
		{"zero-passkeys", zeroUser.Username, nil},
		{"nonexistent-a", nonexistentA, nil},
		{"nonexistent-b", nonexistentB, nil},
	}

	firstIDs := make(map[string][]string, len(targets))
	tokens := make(map[string]string, len(targets))
	challenges := make(map[string]string, len(targets))

	for i, target := range targets {
		ip := fmt.Sprintf("203.0.113.%d", 40+i)
		opt, tok, err := BeginLogin(ctx, target.username, ip)
		if err != nil {
			t.Fatalf("%s BeginLogin failed: %v", target.label, err)
		}
		req := opt.(*protocol.CredentialAssertion).Response
		gotLengths := descriptorLengthMultiset(req.AllowedCredentials)
		if !slices.Equal(gotLengths, wantLengths) {
			t.Fatalf("%s allowCredentials length multiset = %v, want %v", target.label, gotLengths, wantLengths)
		}
		for j, desc := range req.AllowedCredentials {
			if desc.Type != protocol.PublicKeyCredentialType {
				t.Fatalf("%s descriptor %d type = %q, want public-key", target.label, j, desc.Type)
			}
			if len(desc.Transport) != 0 {
				t.Fatalf("%s descriptor %d leaked transports: %v", target.label, j, desc.Transport)
			}
		}
		ids := descriptorIDStrings(req.AllowedCredentials)
		firstIDs[target.label] = ids
		tokens[target.label] = tok
		challenges[target.label] = req.Challenge.String()

		for _, mustID := range target.mustHave {
			if !slices.Contains(ids, enc(mustID)) {
				t.Fatalf("%s allowCredentials missing real credential ID (len %d)", target.label, len(mustID))
			}
		}
	}

	// Repeat BeginLogin for known, zero-passkey, and nonexistent targets: order & IDs must be stable.
	for i, label := range []string{"multi-key", "zero-passkeys", "nonexistent-a"} {
		var username string
		for _, target := range targets {
			if target.label == label {
				username = target.username
				break
			}
		}
		opt2, _, err := BeginLogin(ctx, username, fmt.Sprintf("203.0.113.%d", 80+i))
		if err != nil {
			t.Fatalf("%s repeat BeginLogin failed: %v", label, err)
		}
		gotIDs2 := descriptorIDStrings(opt2.(*protocol.CredentialAssertion).Response.AllowedCredentials)
		if !slices.Equal(gotIDs2, firstIDs[label]) {
			t.Fatalf("%s repeat BeginLogin changed allowCredentials order/IDs: %v vs %v", label, gotIDs2, firstIDs[label])
		}
	}

	// Distinct unknown usernames must not share decoy IDs.
	for _, idA := range firstIDs["nonexistent-a"] {
		if slices.Contains(firstIDs["nonexistent-b"], idA) {
			t.Fatalf("distinct unknown usernames shared a decoy credential ID: %s", idA)
		}
	}

	// Disable password login and verify legacy non-discoverable credentials (no userHandle) still complete login.
	if err := config.Set(config.DisablePasswordLoginKey, true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = config.Set(config.DisablePasswordLoginKey, false)
	}()

	// 1. Multi-key user signs with 20-byte legacy non-discoverable key.
	proof20 := signedLegacyNonDiscoverableAssertionFor(t, multiPriv20, multiID20, rpID, origin, challenges["multi-key"], 1, 0x05)
	if uid, err := CompleteLogin(ctx, tokens["multi-key"], proof20); err != nil || uid != multiUser.UUID {
		t.Fatalf("multi-key 20B legacy non-discoverable login with password disabled failed: uid=%q err=%v", uid, err)
	}

	// 2. Multi-key user signs with 64-byte legacy non-discoverable key on a fresh ceremony.
	opt64, tok64, err := BeginLogin(ctx, multiUser.Username, "203.0.113.91")
	if err != nil {
		t.Fatal(err)
	}
	chal64 := opt64.(*protocol.CredentialAssertion).Response.Challenge.String()
	proof64 := signedLegacyNonDiscoverableAssertionFor(t, multiPriv64, multiID64, rpID, origin, chal64, 1, 0x05)
	if uid, err := CompleteLogin(ctx, tok64, proof64); err != nil || uid != multiUser.UUID {
		t.Fatalf("multi-key 64B legacy non-discoverable login with password disabled failed: uid=%q err=%v", uid, err)
	}

	// 3. Single-key user (padded with 4 decoys) signs with its 64-byte legacy non-discoverable key.
	singleProof := signedLegacyNonDiscoverableAssertionFor(t, singlePriv64, singleID64, rpID, origin, challenges["single-key-64b"], 1, 0x05)
	if uid, err := CompleteLogin(ctx, tokens["single-key-64b"], singleProof); err != nil || uid != singleUser.UUID {
		t.Fatalf("single-key 64B legacy non-discoverable login with password disabled failed: uid=%q err=%v", uid, err)
	}

	// 4. Zero-key, synced-only-ineligible, and nonexistent ceremonies reject real credentials.
	for _, label := range []string{"synced-only-ineligible", "zero-passkeys", "nonexistent-a"} {
		badProof := signedLegacyNonDiscoverableAssertionFor(t, singlePriv64, singleID64, rpID, origin, challenges[label], 2, 0x05)
		if _, err := CompleteLogin(ctx, tokens[label], badProof); !errors.Is(err, credential.ErrVerificationFailed) {
			t.Fatalf("%s ceremony accepted real credential: err=%v", label, err)
		}
	}

	// 5. Cross-account assertion on padded ceremony is still rejected.
	optCross, tokCross, err := BeginLogin(ctx, multiUser.Username, "203.0.113.92")
	if err != nil {
		t.Fatal(err)
	}
	crossProof := signedLegacyNonDiscoverableAssertionFor(t, singlePriv64, singleID64, rpID, origin, optCross.(*protocol.CredentialAssertion).Response.Challenge.String(), 2, 0x05)
	if _, err := CompleteLogin(ctx, tokCross, crossProof); !errors.Is(err, credential.ErrVerificationFailed) {
		t.Fatalf("cross-account legacy assertion succeeded: err=%v", err)
	}

	// 6. When allow_synced=true, synced keys enter the envelope uniformly for every username.
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "true")
	wantSyncedLengths := []int{16, 20, 32, 32, 48, 64, 80}
	for i, username := range []string{multiUser.Username, zeroUser.Username, nonexistentA} {
		optSynced, _, err := BeginLogin(ctx, username, fmt.Sprintf("203.0.113.%d", 100+i))
		if err != nil {
			t.Fatalf("allow_synced=true BeginLogin(%q) failed: %v", username, err)
		}
		got := descriptorLengthMultiset(optSynced.(*protocol.CredentialAssertion).Response.AllowedCredentials)
		if !slices.Equal(got, wantSyncedLengths) {
			t.Fatalf("allow_synced=true BeginLogin(%q) length multiset = %v, want %v", username, got, wantSyncedLengths)
		}
	}
}

func TestNativeAccountFirstEnvelopeOver64CacheMultiOriginAndRestartStability(t *testing.T) {
	resetNativeTestState()
	const rpID = "over64-rp.example.test"
	const adminHost = "admin.over64-rp.example.test"
	const panelHost = "panel.over64-rp.example.test"
	const adminOrigin = "https://" + adminHost
	const panelOrigin = "https://" + panelHost

	t.Setenv("KOMARI_PASSKEY_RP_ID", rpID)
	t.Setenv("KOMARI_PASSKEY_ORIGIN", adminOrigin+","+panelOrigin)
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")

	adminCtx := WithRequestOrigin(t.Context(), adminHost, true)
	panelCtx := WithRequestOrigin(t.Context(), panelHost, true)
	db := dbcore.GetDBInstance()
	enc := base64.RawURLEncoding.EncodeToString

	createUser := func(prefix string) models.User {
		u, err := accounts.CreateAccount(prefix+"-"+uuid.NewString(), "Synthetic-password-123")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			db.Where("user_uuid = ?", u.UUID).Delete(&models.UserPasskey{})
			db.Where("user_uuid = ?", u.UUID).Delete(&models.PasskeyCounter{})
			db.Where("uuid = ?", u.UUID).Delete(&models.User{})
		})
		return u
	}

	priv, pub := syntheticPublicKey(t)
	enrollKeyOfLen := func(u models.User, idLen int) []byte {
		id := make([]byte, idLen)
		if _, err := rand.Read(id); err != nil {
			t.Fatal(err)
		}
		if err := db.Omit("User").Create(&models.UserPasskey{
			CredentialHash: idDigest(id),
			CredentialID:   enc(id),
			UserUUID:       u.UUID,
			RPID:           rpID,
			Name:           fmt.Sprintf("Key-%d", idLen),
			PublicKey:      enc(pub),
			DeviceType:     "singleDevice",
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Omit("User").Create(&models.PasskeyCounter{
			UserUUID:  u.UUID,
			KeyDigest: keyDigest(id, pub),
			Counter:   0,
		}).Error; err != nil {
			t.Fatal(err)
		}
		return id
	}

	userA := createUser("over64-a")
	userB := createUser("over64-b")
	zeroUser := createUser("over64-zero")
	missingUser := "over64-missing-" + uuid.NewString()

	// Each user stays within the 64-passkey per-account limit, while the RP-wide
	// length envelope sums to 40 (20B) + 10 (32B) + 40 (64B) = 90 > 64.
	var keyA20 []byte
	for i := 0; i < 40; i++ {
		id := enrollKeyOfLen(userA, 20)
		if i == 0 {
			keyA20 = id
		}
	}
	for i := 0; i < 10; i++ {
		_ = enrollKeyOfLen(userA, 32)
	}
	var keyB64 []byte
	for i := 0; i < 40; i++ {
		id := enrollKeyOfLen(userB, 64)
		if i == 0 {
			keyB64 = id
		}
	}

	wantLengths := make([]int, 0, 90)
	for i := 0; i < 40; i++ {
		wantLengths = append(wantLengths, 20)
	}
	for i := 0; i < 10; i++ {
		wantLengths = append(wantLengths, 32)
	}
	for i := 0; i < 40; i++ {
		wantLengths = append(wantLengths, 64)
	}

	loadsBefore := envelopeCacheLoads()

	// 1. All accounts (userA, userB, zeroUser, missingUser) receive the full 90-item
	// length multiset without truncation at 64.
	for i, username := range []string{userA.Username, userB.Username, zeroUser.Username, missingUser} {
		opt, tok, err := BeginLogin(adminCtx, username, fmt.Sprintf("198.51.100.%d", 10+i))
		if err != nil {
			t.Fatalf("BeginLogin(%q) failed: %v", username, err)
		}
		req := opt.(*protocol.CredentialAssertion).Response
		gotLengths := descriptorLengthMultiset(req.AllowedCredentials)
		if len(gotLengths) != 90 || !slices.Equal(gotLengths, wantLengths) {
			t.Fatalf("BeginLogin(%q) length multiset len=%d, want 90 matching envelope", username, len(gotLengths))
		}
		if username == userA.Username {
			proofA := signedLegacyNonDiscoverableAssertionFor(t, priv, keyA20, rpID, adminOrigin, req.Challenge.String(), 1, 0x05)
			if uid, err := CompleteLogin(adminCtx, tok, proofA); err != nil || uid != userA.UUID {
				t.Fatalf("userA CompleteLogin on 90-item envelope failed: uid=%q err=%v", uid, err)
			}
		}
		if username == userB.Username {
			proofB := signedLegacyNonDiscoverableAssertionFor(t, priv, keyB64, rpID, adminOrigin, req.Challenge.String(), 1, 0x05)
			if uid, err := CompleteLogin(adminCtx, tok, proofB); err != nil || uid != userB.UUID {
				t.Fatalf("userB CompleteLogin on 90-item envelope failed: uid=%q err=%v", uid, err)
			}
		}
	}

	// 2. Envelope cache served all 4 logins (and a synced-policy toggle) from a single DB load.
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "true")
	if _, _, err := BeginLogin(adminCtx, missingUser, "198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_PASSKEY_ALLOW_SYNCED", "false")
	loadsAfterSteady := envelopeCacheLoads()
	if loadsAfterSteady != loadsBefore+1 {
		t.Fatalf("expected exactly 1 envelope DB load across 5 BeginLogin calls, got %d -> %d", loadsBefore, loadsAfterSteady)
	}

	// 3. Same-RP cross-origin stability & simulated process-restart stability:
	// Both real+decoy (userA) and all-decoy (missingUser) descriptor IDs and order
	// must be identical across adminOrigin and panelOrigin, and after clearing
	// in-memory caches to simulate a server restart.
	optAdminA, _, err := BeginLogin(adminCtx, userA.Username, "198.51.100.30")
	if err != nil {
		t.Fatal(err)
	}
	optPanelA, _, err := BeginLogin(panelCtx, userA.Username, "198.51.100.31")
	if err != nil {
		t.Fatal(err)
	}
	idsAdminA := descriptorIDStrings(optAdminA.(*protocol.CredentialAssertion).Response.AllowedCredentials)
	idsPanelA := descriptorIDStrings(optPanelA.(*protocol.CredentialAssertion).Response.AllowedCredentials)
	if !slices.Equal(idsAdminA, idsPanelA) {
		t.Fatal("real+decoy allowCredentials differed across allowed origins of the same RP")
	}

	optAdminMissing, _, err := BeginLogin(adminCtx, missingUser, "198.51.100.32")
	if err != nil {
		t.Fatal(err)
	}
	optPanelMissing, _, err := BeginLogin(panelCtx, missingUser, "198.51.100.33")
	if err != nil {
		t.Fatal(err)
	}
	idsAdminMissing := descriptorIDStrings(optAdminMissing.(*protocol.CredentialAssertion).Response.AllowedCredentials)
	idsPanelMissing := descriptorIDStrings(optPanelMissing.(*protocol.CredentialAssertion).Response.AllowedCredentials)
	if !slices.Equal(idsAdminMissing, idsPanelMissing) {
		t.Fatal("decoy allowCredentials differed across allowed origins of the same RP")
	}

	// Simulate process restart: wipe in-memory mask key cache and envelope cache, keeping DB.
	resetAccountMaskMemoryCache()
	InvalidateAccountFirstEnvelopeCache()

	optRestartA, _, err := BeginLogin(panelCtx, userA.Username, "198.51.100.34")
	if err != nil {
		t.Fatal(err)
	}
	optRestartMissing, _, err := BeginLogin(panelCtx, missingUser, "198.51.100.35")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(descriptorIDStrings(optRestartA.(*protocol.CredentialAssertion).Response.AllowedCredentials), idsAdminA) {
		t.Fatal("real+decoy allowCredentials changed across simulated process restart")
	}
	if !slices.Equal(descriptorIDStrings(optRestartMissing.(*protocol.CredentialAssertion).Response.AllowedCredentials), idsAdminMissing) {
		t.Fatal("decoy allowCredentials changed across simulated process restart")
	}

	// 4. Mutating user_passkeys automatically invalidates the envelope cache via GORM hook.
	loadsBeforeMutation := envelopeCacheLoads()
	_ = enrollKeyOfLen(userB, 48)
	optAfterMutation, _, err := BeginLogin(adminCtx, missingUser, "198.51.100.36")
	if err != nil {
		t.Fatal(err)
	}
	if envelopeCacheLoads() != loadsBeforeMutation+1 {
		t.Fatalf("expected credential mutation to trigger 1 cache reload, got %d -> %d", loadsBeforeMutation, envelopeCacheLoads())
	}
	if got := len(optAfterMutation.(*protocol.CredentialAssertion).Response.AllowedCredentials); got != 91 {
		t.Fatalf("expected 91 descriptors after adding 48B key, got %d", got)
	}
}

func TestAccountFirstEnvelopeEnforcesCountAndByteBudgets(t *testing.T) {
	perUser := make(map[string]map[int]int)
	for bucket := 0; bucket < 20; bucket++ {
		userKey := fmt.Sprintf("user-%d", bucket)
		perUser[userKey] = map[int]int{
			32 + bucket*16: 64,
		}
	}
	slots := buildSortedEnvelopeSlots(perUser)
	totalDesc := 0
	totalBytes := 0
	for _, s := range slots {
		totalDesc += s.count
		totalBytes += s.count * s.length
	}
	if totalDesc > maxAccountFirstEnvelopeDescriptors {
		t.Fatalf("expected envelope descriptor count <= %d, got %d", maxAccountFirstEnvelopeDescriptors, totalDesc)
	}
	if totalBytes > maxAccountFirstEnvelopeBytes {
		t.Fatalf("expected envelope byte budget <= %d, got %d", maxAccountFirstEnvelopeBytes, totalBytes)
	}
}
