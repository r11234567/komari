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
	"github.com/komari-monitor/komari/internal/agentupgrade"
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
