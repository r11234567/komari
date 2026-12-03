package public

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/plugin"
)

// MjpegLiveHandler 处理 MJPEG 流请求
func MjpegLiveHandler(c *gin.Context) {
	select {
	case mjpegStreamSem <- struct{}{}:
		defer func() { <-mjpegStreamSem }()
	default:
		c.String(http.StatusServiceUnavailable, "too many active MJPEG streams")
		return
	}
	if plugin.ServeLegacyMJPEG(c) {
		return
	}

	initFont()

	// 获取参数
	lang := c.DefaultQuery("lang", "en")
	tzOffsetStr := c.DefaultQuery("tz_offset", "")

	// 解析时区偏移
	var tzOffset *int
	if tzOffsetStr != "" {
		if offset, err := strconv.Atoi(tzOffsetStr); err == nil {
			tzOffset = &offset
		}
	}

	c.Header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")

	ctx := c.Request.Context()
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()

	// 立即发送第一帧
	sendFrame(c.Writer, ctx, lang, tzOffset)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sendFrame(c.Writer, ctx, lang, tzOffset)
		}
	}
}

func sendFrame(w http.ResponseWriter, ctx context.Context, lang string, tzOffset *int) {
	img := renderFrame(ctx, lang, tzOffset)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}); err != nil {
		return
	}

	fmt.Fprintf(w, "--frame\r\n")
	fmt.Fprintf(w, "Content-Type: image/jpeg\r\n")
	fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", buf.Len())
	w.Write(buf.Bytes())
	fmt.Fprintf(w, "\r\n")

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func renderFrame(ctx context.Context, lang string, tzOffset *int) *image.RGBA {
	fontMutex.RLock()
	ready := fontReady
	ferr := fontError
	fontMutex.RUnlock()

	// 检查是否正在下载
	downloadMutex.Lock()
	isDownloading := downloading
	var progressCopy *DownloadProgress
	if downloadProgress != nil {
		copied := *downloadProgress
		progressCopy = &copied
	}
	downloadMutex.Unlock()

	if !ready {
		if isDownloading && progressCopy != nil {
			return renderDownloadProgress(*progressCopy)
		}
		// 如果下载失败且不在下载中，尝试使用基础字体渲染
		if ferr != nil {
			return renderStatusTableWithBasicFont(ctx, lang, tzOffset, ferr)
		}
		return renderError(ferr)
	}

	return renderStatusTable(ctx, lang, tzOffset, ferr)
}
