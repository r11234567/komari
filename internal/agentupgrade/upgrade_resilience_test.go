package agentupgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/config"
	"github.com/r11234567/komari-proto/signatures"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func openTestConfigDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "agent-upgrade.db")
	gdb, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatalf("open test sqlite: %v", err)
	}
	config.SetDb(gdb)
	resetStatusStoreForTest()
	t.Cleanup(func() {
		resetStatusStoreForTest()
		if sqlDB, err := gdb.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return gdb
}

func TestStatusMonotonicityAndCompletedAbsorbing(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	agentID := "agent-mono-test"
	nonce := "nonce-mono-1"

	makeReport := func(phase, msg string) UpgradeStatusReport {
		r := UpgradeStatusReport{
			AgentID:       agentID,
			Nonce:         nonce,
			TargetVersion: "v2.5.0",
			Phase:         phase,
			Message:       msg,
			ReportedAt:    now.Format(time.RFC3339),
			Algorithm:     "Ed25519",
		}
		payload, err := StatusSigningBytes(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		return r
	}

	resolveKey := func(string) ([]byte, int32, error) {
		return pub, int32(signatures.Ed25519), nil
	}
	expectNonce := func(string) (string, string, bool) {
		return nonce, "v2.5.0", true
	}

	clearAgentStatus(agentID)
	t.Cleanup(func() { clearAgentStatus(agentID) })
	recordScheduledNonce(agentID, nonce, "v2.5.0", now.Add(time.Hour))

	if err := VerifyAndRecordStatus(makeReport("completed", "done"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("record completed: %v", err)
	}
	// Stale/replayed non-terminal or failed reports must not regress completed.
	if err := VerifyAndRecordStatus(makeReport("downloading", "late"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore late downloading: %v", err)
	}
	if err := VerifyAndRecordStatus(makeReport("failed", "late fail"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore late failed: %v", err)
	}
	got, ok := ListStatuses()[agentID]
	if !ok || got.Phase != "completed" {
		t.Fatalf("expected completed terminal phase to remain intact, got ok=%v phase=%q", ok, got.Phase)
	}

	// Non-terminal must not overwrite failed for the same nonce either.
	nonce2 := "nonce-mono-2"
	nonce = nonce2
	recordScheduledNonce(agentID, nonce2, "v2.5.0", now.Add(time.Hour))
	if err := VerifyAndRecordStatus(makeReport("failed", "boom"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	if err := VerifyAndRecordStatus(makeReport("applying", "stale"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore stale applying: %v", err)
	}
	if got := ListStatuses()[agentID]; got.Phase != "failed" {
		t.Fatalf("expected failed phase to stay intact against non-terminal regression, got %q", got.Phase)
	}
}

func TestCancelKeepStatusForNoncePreservesNewerIntent(t *testing.T) {
	openTestConfigDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	agentID := "agent-au01"
	intents := map[string]SignedUpgradeIntent{
		agentID: {
			AgentID:       agentID,
			TargetVersion: "v2.6.0",
			Nonce:         "nonce-new",
			IssuedAt:      now.Format(time.RFC3339),
			ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
		},
	}
	storeMu.Lock()
	if err := saveIntentsLocked(intents); err != nil {
		storeMu.Unlock()
		t.Fatal(err)
	}
	storeMu.Unlock()

	// Stale nonce must NOT clear the newly scheduled intent.
	if err := CancelKeepStatusForNonce(agentID, "nonce-old"); err != nil {
		t.Fatal(err)
	}
	got, err := Get(agentID)
	if err != nil || got == nil || got.Nonce != "nonce-new" {
		t.Fatalf("stale nonce cleared newer intent: got=%+v err=%v", got, err)
	}

	// Matching nonce clears the intent.
	if err := CancelKeepStatusForNonce(agentID, "nonce-new"); err != nil {
		t.Fatal(err)
	}
	got, err = Get(agentID)
	if err != nil || got != nil {
		t.Fatalf("matching nonce did not clear intent: got=%+v err=%v", got, err)
	}
}

func TestStatusPersistenceSurvivesRestartAndBlocksRegression(t *testing.T) {
	openTestConfigDB(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	agentID := "agent-au02"
	nonce := "nonce-au02-1"

	makeReport := func(phase, version, msg string) UpgradeStatusReport {
		r := UpgradeStatusReport{
			AgentID:       agentID,
			Nonce:         nonce,
			TargetVersion: version,
			Phase:         phase,
			Message:       msg,
			ReportedAt:    now.Format(time.RFC3339),
			Algorithm:     "Ed25519",
		}
		payload, err := StatusSigningBytes(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		return r
	}
	resolveKey := func(string) ([]byte, int32, error) { return pub, int32(signatures.Ed25519), nil }
	expectIntent := func(string) (string, string, bool) { return nonce, "v2.6.0", true }

	if err := VerifyAndRecordStatus(makeReport("failed", "v2.6.0", "health check failed"), now, resolveKey, expectIntent); err != nil {
		t.Fatalf("record failed status: %v", err)
	}

	// Simulate panel restart by wiping all in-memory status state.
	resetStatusStoreForTest()

	got, ok := ListStatuses()[agentID]
	if !ok || got.Phase != "failed" || got.Nonce != nonce {
		t.Fatalf("expected failed status restored from SQLite, got ok=%v status=%+v", ok, got)
	}

	// Subsequent non-terminal report for the same nonce must NOT overwrite persisted failed status.
	if err := VerifyAndRecordStatus(makeReport("downloading", "v2.6.0", "replayed"), now, resolveKey, expectIntent); err != nil {
		t.Fatalf("ignore replayed downloading after restart: %v", err)
	}
	if got := ListStatuses()[agentID]; got.Phase != "failed" {
		t.Fatalf("persisted failed phase regressed to %q after restart", got.Phase)
	}
}

func TestVerifyAndRecordStatusRejectsTargetVersionMismatch(t *testing.T) {
	openTestConfigDB(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	agentID := "agent-au03"
	nonce := "nonce-au03-1"

	makeReport := func(version, phase string) UpgradeStatusReport {
		r := UpgradeStatusReport{
			AgentID:       agentID,
			Nonce:         nonce,
			TargetVersion: version,
			Phase:         phase,
			Message:       "status",
			ReportedAt:    now.Format(time.RFC3339),
			Algorithm:     "Ed25519",
		}
		payload, err := StatusSigningBytes(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		return r
	}
	resolveKey := func(string) ([]byte, int32, error) { return pub, int32(signatures.Ed25519), nil }
	expectIntent := func(string) (string, string, bool) { return nonce, "v2.6.0", true }

	if err := VerifyAndRecordStatus(makeReport("v9.9.9-fake", "completed"), now, resolveKey, expectIntent); err == nil {
		t.Fatal("expected forged target_version to be rejected")
	}
	if _, exists := ListStatuses()[agentID]; exists {
		t.Fatal("forged target_version must not be stored")
	}

	// Leading-"v" normalized equivalent must be accepted.
	if err := VerifyAndRecordStatus(makeReport("2.6.0", "completed"), now, resolveKey, expectIntent); err != nil {
		t.Fatalf("expected normalized target_version match to succeed: %v", err)
	}
	if got := ListStatuses()[agentID]; got.Phase != "completed" {
		t.Fatalf("expected completed phase, got %+v", got)
	}
}

func TestCorruptUpgradeConfigsQuarantineAndSelfHeal(t *testing.T) {
	openTestConfigDB(t)
	if err := config.Set(ConfigKey, "{corrupt-intents"); err != nil {
		t.Fatal(err)
	}
	if err := config.Set(StatusConfigKey, "{corrupt-statuses"); err != nil {
		t.Fatal(err)
	}

	active, err := ListActive(nil)
	if err != nil || len(active) != 0 {
		t.Fatalf("expected ListActive to self-heal corrupt JSON, got len=%d err=%v", len(active), err)
	}
	if backup, err := config.GetAs[string](CorruptIntentsBackupKey, ""); err != nil || backup != "{corrupt-intents" {
		t.Fatalf("expected corrupt intents backup, got %q (err=%v)", backup, err)
	}
	if raw, err := config.GetAs[string](ConfigKey, ""); err != nil || strings.TrimSpace(raw) != "{}" {
		t.Fatalf("expected intents reset to empty object, got %q (err=%v)", raw, err)
	}
	if got, err := Get("any"); err != nil || got != nil {
		t.Fatalf("expected Get to succeed after self-heal, got %+v err=%v", got, err)
	}
	if err := Cancel("any"); err != nil {
		t.Fatalf("expected Cancel to succeed after self-heal, got %v", err)
	}

	// Status store self-healing.
	resetStatusStoreForTest()
	if statuses := ListStatuses(); len(statuses) != 0 {
		t.Fatalf("expected empty statuses after self-heal, got %+v", statuses)
	}
	if backup, err := config.GetAs[string](CorruptStatusesBackupKey, ""); err != nil || backup != "{corrupt-statuses" {
		t.Fatalf("expected corrupt statuses backup, got %q (err=%v)", backup, err)
	}
	var parsed map[string]any
	rawStatuses, err := config.GetAs[string](StatusConfigKey, "")
	if err != nil || json.Unmarshal([]byte(rawStatuses), &parsed) != nil || len(parsed) != 0 {
		t.Fatalf("expected statuses reset to empty JSON object, got %q (err=%v)", rawStatuses, err)
	}
}

func TestCorruptRawSQLiteConfigsQuarantineAndSelfHeal(t *testing.T) {
	gdb := openTestConfigDB(t)

	cases := []struct {
		name           string
		rawIntents     string
		rawStatuses    string
	}{
		{
			name:        "raw malformed json",
			rawIntents:  "{corrupt_intents_json",
			rawStatuses: "{corrupt_statuses_json",
		},
		{
			name:        "non-string json object",
			rawIntents:  `{"wrong":"type"}`,
			rawStatuses: `{"wrong":"type"}`,
		},
		{
			name:        "non-string json array",
			rawIntents:  `[1,2,3]`,
			rawStatuses: `[1,2,3]`,
		},
		{
			name:        "non-string json number",
			rawIntents:  `123`,
			rawStatuses: `123`,
		},
		{
			name:        "bare empty string column",
			rawIntents:  ``,
			rawStatuses: ``,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gdb.Exec("INSERT OR REPLACE INTO configs (key, value) VALUES (?, ?)", ConfigKey, tc.rawIntents).Error; err != nil {
				t.Fatalf("write raw intents: %v", err)
			}
			if err := gdb.Exec("INSERT OR REPLACE INTO configs (key, value) VALUES (?, ?)", StatusConfigKey, tc.rawStatuses).Error; err != nil {
				t.Fatalf("write raw statuses: %v", err)
			}
			// Simulate cold restart by clearing both config cache and status store.
			config.InvalidateCache()
			resetStatusStoreForTest()

			active, err := ListActive(nil)
			if err != nil || len(active) != 0 {
				t.Fatalf("expected ListActive to self-heal raw %q, got len=%d err=%v", tc.rawIntents, len(active), err)
			}
			if backup, err := config.GetAs[string](CorruptIntentsBackupKey, ""); err != nil || backup != tc.rawIntents {
				t.Fatalf("expected corrupt intents backup %q, got %q (err=%v)", tc.rawIntents, backup, err)
			}
			config.InvalidateCache()
			if raw, err := config.GetAs[string](ConfigKey, ""); err != nil || strings.TrimSpace(raw) != "{}" {
				t.Fatalf("expected intents reset to empty object after reload, got %q (err=%v)", raw, err)
			}
			if got, err := Get("any"); err != nil || got != nil {
				t.Fatalf("expected Get to succeed after self-heal, got %+v err=%v", got, err)
			}
			if err := Cancel("any"); err != nil {
				t.Fatalf("expected Cancel to succeed after self-heal, got %v", err)
			}

			// Status store self-healing after cold restart.
			resetStatusStoreForTest()
			if statuses := ListStatuses(); len(statuses) != 0 {
				t.Fatalf("expected empty statuses after self-heal, got %+v", statuses)
			}
			statusStore.mu.Lock()
			loaded := statusStore.loaded
			statusStore.mu.Unlock()
			if !loaded {
				t.Fatal("expected statusStore.loaded to be true after outer-JSON self-heal")
			}
			if backup, err := config.GetAs[string](CorruptStatusesBackupKey, ""); err != nil || backup != tc.rawStatuses {
				t.Fatalf("expected corrupt statuses backup %q, got %q (err=%v)", tc.rawStatuses, backup, err)
			}
			config.InvalidateCache()
			resetStatusStoreForTest()
			var parsed map[string]any
			rawStatuses, err := config.GetAs[string](StatusConfigKey, "")
			if err != nil || json.Unmarshal([]byte(rawStatuses), &parsed) != nil || len(parsed) != 0 {
				t.Fatalf("expected statuses reset to empty JSON object after reload, got %q (err=%v)", rawStatuses, err)
			}
		})
	}

	// Non-JSON DB errors must still propagate instead of being swallowed or wiping data.
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("get sql.DB: %v", err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close sql.DB: %v", err)
	}
	config.InvalidateCache()
	if _, err := ListActive(nil); err == nil {
		t.Fatal("expected ListActive to return error when SQLite DB is closed")
	}
}

func TestValidateTargetForNode(t *testing.T) {
	cases := []struct {
		name    string
		node    NodeInfo
		target  string
		wantErr bool
	}{
		{"valid linux semver upgrade", NodeInfo{UUID: "n1", OS: "Ubuntu 24.04", Version: "2.5.0"}, "v2.6.0", false},
		{"reject windows", NodeInfo{UUID: "n2", OS: "Microsoft Windows Server 2022", Version: "2.5.0"}, "2.6.0", true},
		{"reject macos", NodeInfo{UUID: "n3", OS: "macOS 15", Version: "2.5.0"}, "2.6.0", true},
		{"reject docker", NodeInfo{UUID: "n4", OS: "Debian 12", Virtualization: "docker", Version: "2.5.0"}, "2.6.0", true},
		{"reject podman", NodeInfo{UUID: "n5", OS: "Alpine", Virtualization: "podman", Version: "2.5.0"}, "2.6.0", true},
		{"reject containerd", NodeInfo{UUID: "n6", OS: "Debian 12", Virtualization: "containerd", Version: "2.5.0"}, "2.6.0", true},
		{"reject legacy 1.2.100", NodeInfo{UUID: "n7", OS: "Debian 12", Version: "1.2.100"}, "2.6.0", true},
		{"reject same version", NodeInfo{UUID: "n8", OS: "Debian 12", Version: "v2.6.0"}, "2.6.0", true},
		{"reject semver downgrade", NodeInfo{UUID: "n9", OS: "Debian 12", Version: "2.6.0"}, "1.2.101", true},
		{"allow snapshot to newer snapshot", NodeInfo{UUID: "n10", OS: "Debian 12", Version: "Snapshot-2612230953"}, "Snapshot-2612251200", false},
		{"reject snapshot downgrade", NodeInfo{UUID: "n11", OS: "Debian 12", Version: "Snapshot-2612251200"}, "Snapshot-2612230953", true},
		{"reject stable to snapshot", NodeInfo{UUID: "n12", OS: "Debian 12", Version: "2.6.0"}, "Snapshot-2612251200", true},
		{"allow snapshot to supported semver", NodeInfo{UUID: "n13", OS: "Debian 12", Version: "Snapshot-2612251200"}, "1.2.101", false},
		{"reject snapshot to legacy 1.2.100", NodeInfo{UUID: "n13a", OS: "Debian 12", Version: "Snapshot-2612251200"}, "1.2.100", true},
		{"reject snapshot to legacy v1.2.98", NodeInfo{UUID: "n13b", OS: "Debian 12", Version: "Snapshot-2612251200"}, "v1.2.98", true},
		{"reject unknown current to legacy 1.2.100", NodeInfo{UUID: "n13c", OS: "Debian 12"}, "1.2.100", true},
		{"reject invalid tag", NodeInfo{UUID: "n14", OS: "Debian 12", Version: "2.5.0"}, "latest", true},
		{"reject arbitrary non-semver tag", NodeInfo{UUID: "n15", OS: "Debian 12", Version: "2.5.0"}, "custom-branch", true},
		{"reject prerelease downgrade", NodeInfo{UUID: "n16", OS: "Debian 12", Version: "2.6.0"}, "2.6.0-rc.1", true},
		{"allow prerelease to stable", NodeInfo{UUID: "n17", OS: "Debian 12", Version: "2.6.0-rc.1"}, "2.6.0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTargetForNode(tc.node, tc.target)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}
