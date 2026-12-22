package filemanager

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestCreatePreviewTokenCapsTableSize(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previewTokenMu.Lock()
	previewTokens = make(map[string]previewToken)
	previewTokenMu.Unlock()
	t.Cleanup(func() {
		previewTokenMu.Lock()
		previewTokens = make(map[string]previewToken)
		previewTokenMu.Unlock()
	})

	for i := 0; i < maxPreviewTokens+50; i++ {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "uuid", Value: "node-1"}}
		c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/client/node-1/file/preview?path=/tmp/a.txt", nil)
		createPreviewToken(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("createPreviewToken #%d status = %d", i, rec.Code)
		}
	}

	previewTokenMu.Lock()
	size := len(previewTokens)
	previewTokenMu.Unlock()
	if size > maxPreviewTokens {
		t.Fatalf("previewTokens size = %d, want <= %d", size, maxPreviewTokens)
	}

	// Ensure expired tokens are swept cleanly before insertion.
	previewTokenMu.Lock()
	previewTokens["expired-token"] = previewToken{ExpiresAt: time.Now().Add(-time.Minute)}
	previewTokenMu.Unlock()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "uuid", Value: "node-1"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/client/node-1/file/preview?path=/tmp/b.txt", nil)
	createPreviewToken(c)
	previewTokenMu.Lock()
	_, stillPresent := previewTokens["expired-token"]
	previewTokenMu.Unlock()
	if stillPresent {
		t.Fatal("expired preview token was not swept")
	}
}
