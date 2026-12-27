package admin

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/credentialgateway"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
)

func sudoAdminFixture(t *testing.T) (string, string, context.Context) {
	t.Helper()
	db := dbcore.GetDBInstance()
	if db == nil {
		t.Skip("database unavailable")
	}
	user := uuid.NewString()
	session := "synthetic-sudo-" + uuid.NewString()
	if err := db.Create(&models.User{
		UUID:      user,
		Username:  "sudo-" + user[:8],
		Passwd:    "synthetic-unused",
		TwoFactor: "JBSWY3DPEHPK3PXP",
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Session{
		UUID:    user,
		Session: accounts.SessionIDForCookie(session),
		Expires: time.Now().UTC().Add(time.Hour),
	}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		credentialgateway.Default.RevokeUser(user)
		db.Where("uuid = ?", user).Delete(&models.Session{})
		db.Where("uuid = ?", user).Delete(&models.User{})
	})
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal:    rpc.NewUserPrincipal(user),
		UserUUID:     user,
		SessionToken: session,
	})
	return user, session, ctx
}

func makeAdminGinContext(method, path, user, session string, body string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
	c.Request = req
	c.Set("uuid", user)
	c.Set("principal", rpc.NewUserPrincipal(user))
	return c, w
}

func TestHTTPSActionsHonorSudoWithoutHeader(t *testing.T) {
	user, session, ctx := sudoAdminFixture(t)

	// Without active sudo, headerless requests must be rejected.
	c1, _ := makeAdminGinContext(http.MethodPost, "/api/admin/settings/https/reload", user, session, "")
	if err := verifyHTTPSAction(c1); err == nil {
		t.Fatal("expected verifyHTTPSAction to reject headerless request without sudo")
	}

	if exp := credentialaction.GrantSudo(ctx); exp.IsZero() {
		t.Fatal("expected GrantSudo to return expiry")
	}

	// Reload path.
	c2, _ := makeAdminGinContext(http.MethodPost, "/api/admin/settings/https/reload", user, session, "")
	if err := verifyHTTPSAction(c2); err != nil {
		t.Fatalf("expected https reload to honor active sudo without header, got %v", err)
	}
	if !c2.GetBool("sensitive_sudo_verified") {
		t.Fatal("expected sensitive_sudo_verified flag on https reload")
	}

	// Edit path with scoped resource override.
	c3, _ := makeAdminGinContext(http.MethodPost, "/api/admin/settings/https", user, session, `{}`)
	c3.Set("credential_action_resource", credentialaction.ScopedResource("https:edit", "true", ":35938"))
	if err := verifyHTTPSAction(c3); err != nil {
		t.Fatalf("expected https edit to honor active sudo without header, got %v", err)
	}
	if !c3.GetBool("sensitive_sudo_verified") {
		t.Fatal("expected sensitive_sudo_verified flag on https edit")
	}
}

func TestCredentialLifecycleWritesRejectActiveSudo(t *testing.T) {
	user, session, ctx := sudoAdminFixture(t)
	if exp := credentialaction.GrantSudo(ctx); exp.IsZero() {
		t.Fatal("expected GrantSudo to return expiry")
	}

	mw := api.RequireSensitive2FA()
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "policy", path: "/api/admin/agent-credentials/policy"},
		{name: "reapprove", path: "/api/admin/agent-credentials/node-1/reapprove"},
		{name: "2fa-enable", path: "/api/admin/2fa/enable"},
		{name: "2fa-generate", path: "/api/admin/2fa/generate"},
		{name: "oauth2-bind", path: "/api/admin/oauth2/bind"},
		{name: "oauth2-unbind", path: "/api/admin/oauth2/unbind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, w := makeAdminGinContext(http.MethodPost, tc.path, user, session, `{}`)
			mw(c)
			if !c.IsAborted() || w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 aborted for %s during active sudo, got aborted=%v status=%d body=%s",
					tc.path, c.IsAborted(), w.Code, w.Body.String())
			}
			var payload struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatalf("invalid error payload: %v", err)
			}
			if !strings.Contains(strings.ToLower(payload.Message), "fresh") {
				t.Fatalf("expected fresh-verification message for %s, got %q", tc.path, payload.Message)
			}
		})
	}
}

func TestNoEmptyCredentialHeaderBypassInWeb(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	webRoot := filepath.Join(repoRoot, "web")
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`GetHeader\(\s*credentialaction\.Header\s*\)\s*==\s*""`),
		regexp.MustCompile(`Header\(\)\.Get\(\s*credentialaction\.Header\s*\)\s*==\s*""`),
	}
	err := filepath.WalkDir(webRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		content := string(raw)
		for _, re := range patterns {
			if re.MatchString(content) {
				t.Errorf("%s contains empty credential header short-circuit bypassing sudo gateway: %s", path, re.String())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrossRepoStrictFreshPolicyMatchesSubmodule(t *testing.T) {
	sudoStatePath := filepath.Join("..", "..", "..", "third_party", "komari-web", "src", "utils", "sudoState.ts")
	raw, err := os.ReadFile(sudoStatePath)
	if err != nil {
		t.Skipf("komari-web submodule file unavailable: %v", err)
	}
	source := string(raw)
	marker := "export const DEFAULT_STRICT_FRESH_POLICY: StrictFreshPolicy = {"
	start := strings.Index(source, marker)
	if start == -1 {
		t.Skip("komari-web submodule not yet updated to include DEFAULT_STRICT_FRESH_POLICY")
	}
	block := source[start:]
	end := strings.Index(block, "};")
	if end == -1 {
		t.Fatal("failed to locate end of DEFAULT_STRICT_FRESH_POLICY")
	}
	block = block[:end+2]

	parseStringList := func(field string) []string {
		re := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(field) + `\s*:\s*\[(.*?)\]`)
		match := re.FindStringSubmatch(block)
		if len(match) < 2 {
			t.Fatalf("missing field %q in DEFAULT_STRICT_FRESH_POLICY", field)
		}
		itemRe := regexp.MustCompile(`"([^"]+)"`)
		items := itemRe.FindAllStringSubmatch(match[1], -1)
		out := make([]string, 0, len(items))
		for _, item := range items {
			out = append(out, item[1])
		}
		return out
	}

	parsePatterns := func() []credentialaction.ResourcePattern {
		re := regexp.MustCompile(`(?s)resource_patterns\s*:\s*\[(.*?)\]`)
		match := re.FindStringSubmatch(block)
		if len(match) < 2 {
			t.Fatal("missing resource_patterns in DEFAULT_STRICT_FRESH_POLICY")
		}
		patRe := regexp.MustCompile(`prefix:\s*"([^"]+)",\s*suffix:\s*"([^"]+)"`)
		matches := patRe.FindAllStringSubmatch(match[1], -1)
		out := make([]credentialaction.ResourcePattern, 0, len(matches))
		for _, m := range matches {
			out = append(out, credentialaction.ResourcePattern{Prefix: m[1], Suffix: m[2]})
		}
		return out
	}

	got := credentialaction.StrictFreshPolicy{
		Actions:          parseStringList("actions"),
		Resources:        parseStringList("resources"),
		ResourcePrefixes: parseStringList("resource_prefixes"),
		ResourcePatterns: parsePatterns(),
	}
	want := credentialaction.StrictFreshPolicyMetadata()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("komari-web DEFAULT_STRICT_FRESH_POLICY drifted from backend:\n got=%+v\nwant=%+v", got, want)
	}
}
