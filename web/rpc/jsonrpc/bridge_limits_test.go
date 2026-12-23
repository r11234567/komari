package jsonrpc

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBindSkipsBodyOnGETAndEnforcesMaxBodyBytes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/version", Bind("rpc.version"))
	r.POST("/api/echo", Bind("rpc.version"))

	oversized := bytes.Repeat([]byte("a"), maxJSONRPCPostBytes+64)
	getReq := httptest.NewRequest(http.MethodGet, "/api/version", bytes.NewReader(oversized))
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	if getRec.Code == http.StatusRequestEntityTooLarge || getRec.Code == http.StatusBadRequest {
		t.Fatalf("GET with oversized body should skip body read, got %d: %s", getRec.Code, getRec.Body.String())
	}

	postBigReq := httptest.NewRequest(http.MethodPost, "/api/echo", bytes.NewReader(oversized))
	postBigReq.Header.Set("Content-Type", "application/json")
	postBigRec := httptest.NewRecorder()
	r.ServeHTTP(postBigRec, postBigReq)
	if postBigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST oversized status = %d, want 413: %s", postBigRec.Code, postBigRec.Body.String())
	}

	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/echo", bytes.NewBufferString("{bad"))
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONRec := httptest.NewRecorder()
	r.ServeHTTP(badJSONRec, badJSONReq)
	if badJSONRec.Code != http.StatusBadRequest {
		t.Fatalf("POST malformed JSON status = %d, want 400: %s", badJSONRec.Code, badJSONRec.Body.String())
	}
}

func TestHeaderTwoFACodeIgnoresQueryParameters(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, query := range []string{"?2fa_code=123456", "?two_factor_code=123456", "?otp=123456"} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/api/rpc2"+query, nil)
		if got := headerTwoFACode(c); got != "" {
			t.Fatalf("headerTwoFACode(%s) = %q, want empty", query, got)
		}
	}

	c1, _ := gin.CreateTestContext(httptest.NewRecorder())
	c1.Request = httptest.NewRequest(http.MethodPost, "/api/rpc2", nil)
	c1.Request.Header.Set("X-2FA-Code", "654321")
	if got := headerTwoFACode(c1); got != "654321" {
		t.Fatalf("X-2FA-Code = %q, want 654321", got)
	}

	c2, _ := gin.CreateTestContext(httptest.NewRecorder())
	c2.Request = httptest.NewRequest(http.MethodPost, "/api/rpc2", nil)
	c2.Request.Header.Set("X-Two-Factor-Code", "112233")
	if got := headerTwoFACode(c2); got != "112233" {
		t.Fatalf("X-Two-Factor-Code = %q, want 112233", got)
	}
}
