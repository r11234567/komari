package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/agentupgrade"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/web/agent"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestReportAgentUpgradeStatusBodySizeLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Real ML-DSA-65 signature is 3,309 raw bytes -> 4,412 base64 bytes, pushing the JSON
	// payload past 4 KiB (~4.7–5.2 KB). Ensure it passes the body limit and JSON parsing gate.
	pqSig := base64.StdEncoding.EncodeToString(make([]byte, 3309))
	report := agentupgrade.UpgradeStatusReport{
		AgentID:       "00000000-0000-0000-0000-000000000001",
		Nonce:         "0123456789abcdef0123456789abcdef",
		TargetVersion: "1.2.101",
		Phase:         "downloading",
		Message:       strings.Repeat("x", 200),
		ReportedAt:    time.Now().UTC().Format(time.RFC3339),
		Algorithm:     "ML-DSA-65",
		Signature:     pqSig,
	}
	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= 4<<10 {
		t.Fatalf("expected ML-DSA-65 payload > 4 KiB, got %d bytes", len(payload))
	}

	post := func(body []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/api/agent-upgrade/status", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		ReportAgentUpgradeStatus(c)
		return w
	}

	w := post(payload)
	if w.Code == http.StatusBadRequest || strings.Contains(w.Body.String(), "invalid upgrade status payload") {
		t.Fatalf("ML-DSA-65 sized payload (%d bytes) should not hit size cap; got HTTP %d: %s", len(payload), w.Code, w.Body.String())
	}

	oversized := bytes.Repeat([]byte("a"), maxUpgradeStatusBodyBytes+1)
	wOver := post(oversized)
	if wOver.Code != http.StatusBadRequest || !strings.Contains(wOver.Body.String(), "invalid upgrade status payload") {
		t.Fatalf("oversized payload (%d bytes) should return HTTP 400 invalid upgrade status payload; got HTTP %d: %s", len(oversized), wOver.Code, wOver.Body.String())
	}
}

func TestScheduleAgentUpgradesValidationRejectsBadRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/api/admin/agent-upgrades", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		ScheduleAgentUpgrades(c)
		return w
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"invalid target latest", `{"agent_ids":["a1"],"target_version":"latest"}`},
		{"non-semver target", `{"agent_ids":["a1"],"target_version":"not-a-tag"}`},
		{"reject allow_downgrade true", `{"agent_ids":["a1"],"target_version":"v2.6.0","allow_downgrade":true}`},
		{"reject legacy target 1.2.100", `{"agent_ids":["a1"],"target_version":"1.2.100"}`},
		{"empty agent_ids", `{"agent_ids":[],"target_version":"v2.6.0"}`},
		{"blank agent_id element", `{"agent_ids":["   "],"target_version":"v2.6.0"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected HTTP 400 for %s, got HTTP %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestScheduleAgentUpgradesDoesNotRequireStrictFresh2FA(t *testing.T) {
	if credentialaction.IsStrictFreshResource("rest:POST:/api/admin/agent-upgrades") {
		t.Fatal("POST /api/admin/agent-upgrades must not require strict-fresh 2FA")
	}
}

func TestScheduleAgentUpgradesEnforcesNodeReadiness(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := dbcore.GetDBInstance()
	id := uuid.NewString()
	client := models.Client{
		UUID:           id,
		Token:          id,
		Name:           "readiness-test-node",
		OS:             "Debian GNU/Linux 12",
		Virtualization: "kvm",
		Version:        "1.2.101",
	}
	cred := models.AgentCredential{
		Client:         id,
		AgentPublicKey: "test-pub-key",
		AgentKeyID:     "test-key-id",
		KeyAlgorithm:   1,
	}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&cred).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		agent.SetPresence(id, 1, false)
		agent.SetConnectInstallation(id, 999, nil)
		_ = agentupgrade.Cancel(id)
		_ = db.Delete(&cred).Error
		_ = db.Delete(&client).Error
	})

	post := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		body := `{"agent_ids":["` + id + `"],"target_version":"1.2.105"}`
		req := httptest.NewRequest(http.MethodPost, "/api/admin/agent-upgrades", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		ScheduleAgentUpgrades(c)
		return w
	}

	// Offline node must be rejected with HTTP 400 and explicit reason.
	agent.SetPresence(id, 1, false)
	w := post()
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "offline") {
		t.Fatalf("expected HTTP 400 offline, got %d: %s", w.Code, w.Body.String())
	}

	// Online node with missing_timer must be rejected.
	agent.SetPresence(id, 1, true)
	agent.SetConnectInstallation(id, 1, &reportv1.InstallationObservation{
		StartupId:       "boot-1",
		ObservedAt:      timestamppb.Now(),
		ServiceName:     "komari-agent",
		ServiceManifest: "/etc/komari/services/komari-agent.json",
		PanelUpgrade: &reportv1.PanelUpgradeReadiness{
			Ready:           false,
			Reason:          "missing_timer",
			HostToolPresent: true,
			TrustConfigured: true,
			TimerInstalled:  false,
			TimerActive:     false,
		},
	})
	w = post()
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "missing_timer") {
		t.Fatalf("expected HTTP 400 missing_timer, got %d: %s", w.Code, w.Body.String())
	}

	// Online node with missing_trust must be rejected.
	agent.SetConnectInstallation(id, 2, &reportv1.InstallationObservation{
		StartupId:       "boot-1",
		ObservedAt:      timestamppb.Now(),
		ServiceName:     "komari-agent",
		ServiceManifest: "/etc/komari/services/komari-agent.json",
		PanelUpgrade: &reportv1.PanelUpgradeReadiness{
			Ready:           false,
			Reason:          "missing_trust",
			HostToolPresent: true,
			TrustConfigured: false,
		},
	})
	w = post()
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "missing_trust") {
		t.Fatalf("expected HTTP 400 missing_trust, got %d: %s", w.Code, w.Body.String())
	}

	// Online node with ready=true passes readiness gate and schedules intent.
	agent.SetConnectInstallation(id, 3, &reportv1.InstallationObservation{
		StartupId:       "boot-1",
		ObservedAt:      timestamppb.Now(),
		ServiceName:     "komari-agent",
		ServiceManifest: "/etc/komari/services/komari-agent.json",
		PanelUpgrade: &reportv1.PanelUpgradeReadiness{
			Ready:           true,
			Reason:          "ok",
			HostToolPresent: true,
			TrustConfigured: true,
			TimerInstalled:  true,
			TimerActive:     true,
		},
	})
	w = post()
	if w.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 for ready node, got %d: %s", w.Code, w.Body.String())
	}
}
