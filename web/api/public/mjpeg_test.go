package public

import (
	"image"
	"image/color"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
)

func TestMJPEGConcurrentDrawingAndStreamLimit(t *testing.T) {
	// Verify font resource caps match hardened limits.
	if maxFontZipBytes != 10<<20 || maxFontFileBytes != 10<<20 {
		t.Fatalf("unexpected font limits: zip=%d file=%d", maxFontZipBytes, maxFontFileBytes)
	}
	if fontHTTPClient.Timeout != 10*time.Second {
		t.Fatalf("fontHTTPClient.Timeout = %s, want 10s", fontHTTPClient.Timeout)
	}
	// Verify outboundpolicy blocks loopback font URLs.
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer loopback.Close()
	if _, err := fontHTTPClient.Get(loopback.URL); err == nil {
		t.Fatal("expected fontHTTPClient to block loopback address")
	}

	parsed, err := opentype.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	face, err := opentype.NewFace(parsed, &opentype.FaceOptions{Size: 13, DPI: 72})
	if err != nil {
		t.Fatal(err)
	}
	defer face.Close()

	// Concurrent drawing against a shared OpenType face must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			img := image.NewRGBA(image.Rect(0, 0, 320, 80))
			for j := 0; j < 20; j++ {
				drawString(img, "Komari Node 01", 10, 20, color.White, face)
				drawCenteredString(img, "Online 99.9%", 160, 50, color.White, face)
				drawProgressBar(img, 10, 60, 100, 14, 42.5, face)
				_ = renderDownloadProgress(DownloadProgress{Total: 1000, Downloaded: 425, Speed: 100})
			}
		}()
	}
	wg.Wait()

	// Saturate all maxMJPEGStreams slots and confirm the next caller gets 503 immediately.
	for i := 0; i < maxMJPEGStreams; i++ {
		mjpegStreamSem <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < maxMJPEGStreams; i++ {
			select {
			case <-mjpegStreamSem:
			default:
			}
		}
	})

	gin.SetMode(gin.TestMode)
	// Per-IP cap returns 429 on 3rd concurrent stream from the same IP.
	if !acquireMJPEGIPSlot("198.51.100.5") || !acquireMJPEGIPSlot("198.51.100.5") {
		t.Fatal("first two per-IP MJPEG slots should succeed")
	}
	t.Cleanup(func() {
		releaseMJPEGIPSlot("198.51.100.5")
		releaseMJPEGIPSlot("198.51.100.5")
	})
	ipRec := httptest.NewRecorder()
	ipCtx, _ := gin.CreateTestContext(ipRec)
	ipCtx.Request = httptest.NewRequest(http.MethodGet, "/api/mjpeg_live", nil)
	ipCtx.Request.RemoteAddr = "198.51.100.5:12345"
	MjpegLiveHandler(ipCtx)
	if ipRec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd concurrent MJPEG stream from same IP returned %d, want 429", ipRec.Code)
	}

	// Global saturation returns 503 for a distinct IP.
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/mjpeg_live", nil)
	c.Request.RemoteAddr = "198.51.100.9:12345"
	MjpegLiveHandler(c)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("MjpegLiveHandler when saturated returned %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}

	// Feature flag disables MJPEG endpoint with 404.
	t.Setenv("KOMARI_MJPEG_ENABLED", "false")
	offRec := httptest.NewRecorder()
	offCtx, _ := gin.CreateTestContext(offRec)
	offCtx.Request = httptest.NewRequest(http.MethodGet, "/api/mjpeg_live", nil)
	MjpegLiveHandler(offCtx)
	if offRec.Code != http.StatusNotFound {
		t.Fatalf("disabled MjpegLiveHandler returned %d, want 404", offRec.Code)
	}
}
