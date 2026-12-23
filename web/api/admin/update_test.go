package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestUpdateUserEnforcesPasswordStrengthPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/admin/update/user", UpdateUser)

	for _, weak := range []string{"123456", "lowercaseonly1", "UPPERCASEONLY1", "NoDigitsHere", strings.Repeat("Aa1", 90)} {
		body := `{"uuid":"u-1","password":"` + weak + `"}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/admin/update/user", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("weak password %q status = %d, want 400: %s", weak, rec.Code, rec.Body.String())
		}
	}
}

func TestUploadFaviconValidatesImageMagicBytes(t *testing.T) {
	if !isAllowedFaviconData([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00}) {
		t.Fatal("expected ICO header to be allowed")
	}
	if !isAllowedFaviconData([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}) {
		t.Fatal("expected PNG header to be allowed")
	}
	for name, payload := range map[string][]byte{
		"empty": nil,
		"html":  []byte("<!doctype html><script>alert(1)</script>"),
		"svg":   []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
	} {
		if isAllowedFaviconData(payload) {
			t.Fatalf("expected %s payload to be rejected", name)
		}
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.PUT("/api/admin/update/favicon", UploadFavicon)
	for _, payload := range [][]byte{nil, []byte("<html>bad</html>"), []byte("<svg></svg>")} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/admin/update/favicon", bytes.NewReader(payload))
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid favicon status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
	}
}
