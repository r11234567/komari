package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/pkg/bindticket"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
)

func TestBindPreauthRegenerateRevokesOldAndSessionOnlyStatusRevoke(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.example")
	const adminUUID = "preauth-admin-test-uuid"
	const sessionVal = "preauth-console-session"
	t.Cleanup(func() { enrollment.RevokePreauthByAdmin(adminUUID) })

	r := gin.New()
	r.Use(func(c *gin.Context) {
		api.SetPrincipal(c, rpc.NewUserPrincipal(adminUUID))
		c.Next()
	})
	g := r.Group("/api/admin")
	g.GET("/bind/preauth", GetBindPreauthStatus)
	g.POST("/bind/preauth", CreateBindPreauth)
	g.DELETE("/bind/preauth", RevokeBindPreauth)

	// POST without Bind Ticket must fail with 401.
	noTicketRec := httptest.NewRecorder()
	r.ServeHTTP(noTicketRec, httptest.NewRequest(http.MethodPost, "/api/admin/bind/preauth", nil))
	if noTicketRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST without bind ticket = %d, want 401", noTicketRec.Code)
	}

	// Mint a valid Bind Ticket bound to the admin session.
	key := bindticket.SessionKey(accounts.SessionDigestKey(), sessionVal)
	ticket, _, err := bindticket.IssueWithDurationAndEpoch(adminUUID, key, bindticket.TicketDuration, dbcore.CurrentSecurityEpoch())
	if err != nil {
		t.Fatalf("IssueWithDurationAndEpoch failed: %v", err)
	}

	issueToken := func() string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/admin/bind/preauth", nil)
		req.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: sessionVal})
		req.AddCookie(&http.Cookie{Name: security.BindTicketCookieName, Value: ticket})
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/admin/bind/preauth = %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Status string `json:"status"`
			Data   struct {
				Token         string `json:"token"`
				MaxUses       int    `json:"max_uses"`
				RemainingUses int    `json:"remaining_uses"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal response failed: %v", err)
		}
		if body.Status != "success" || body.Data.Token == "" || body.Data.MaxUses != enrollment.MaxPreauthUses {
			t.Fatalf("unexpected create response: %+v", body)
		}
		return body.Data.Token
	}

	firstToken := issueToken()
	secondToken := issueToken()

	epoch := dbcore.CurrentSecurityEpoch()
	if _, ok := enrollment.ConsumePreauth(firstToken, epoch); ok {
		t.Fatal("expected regenerating preauth token to invalidate the first token")
	}
	if _, ok := enrollment.ConsumePreauth(secondToken, epoch); !ok {
		t.Fatal("expected newly generated preauth token to be usable")
	}
	enrollment.RecordPreauthNode(secondToken, "agent-1", "node-alpha")

	// GET status works with admin session alone (NO Bind Ticket cookie).
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/admin/bind/preauth", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET without bind ticket = %d: %s", getRec.Code, getRec.Body.String())
	}
	var statusBody struct {
		Status string `json:"status"`
		Data   struct {
			Active        bool                             `json:"active"`
			UsedCount     int                              `json:"used_count"`
			RemainingUses int                              `json:"remaining_uses"`
			MaxUses       int                              `json:"max_uses"`
			EnrolledNodes []enrollment.PreauthEnrolledNode `json:"enrolled_nodes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("unmarshal status response failed: %v", err)
	}
	if !statusBody.Data.Active || statusBody.Data.UsedCount != 1 || statusBody.Data.RemainingUses != enrollment.MaxPreauthUses-1 {
		t.Fatalf("unexpected status data: %+v", statusBody.Data)
	}
	if len(statusBody.Data.EnrolledNodes) != 1 || statusBody.Data.EnrolledNodes[0].Name != "node-alpha" {
		t.Fatalf("unexpected enrolled nodes: %+v", statusBody.Data.EnrolledNodes)
	}

	// DELETE works with admin session alone (NO Bind Ticket cookie) and invalidates secondToken.
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/api/admin/bind/preauth", nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE without bind ticket = %d: %s", delRec.Code, delRec.Body.String())
	}
	if _, ok := enrollment.ConsumePreauth(secondToken, epoch); ok {
		t.Fatal("expected revoked token to fail ConsumePreauth")
	}

	// GET after revocation reports active=false.
	afterRec := httptest.NewRecorder()
	r.ServeHTTP(afterRec, httptest.NewRequest(http.MethodGet, "/api/admin/bind/preauth", nil))
	if afterRec.Code != http.StatusOK {
		t.Fatalf("GET after revoke = %d: %s", afterRec.Code, afterRec.Body.String())
	}
	var afterBody struct {
		Data struct {
			Active bool `json:"active"`
		} `json:"data"`
	}
	if err := json.Unmarshal(afterRec.Body.Bytes(), &afterBody); err != nil {
		t.Fatalf("unmarshal after response failed: %v", err)
	}
	if afterBody.Data.Active {
		t.Fatal("expected active=false after revocation")
	}
}
