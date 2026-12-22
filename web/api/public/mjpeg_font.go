package public

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/outboundpolicy"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/font/opentype"
)

func newFontHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = outboundpolicy.DialPublic
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("unsupported redirect scheme: %s", req.URL.Scheme)
			}
			return nil
		},
	}
}

var (
	fontFace     font.Face
	fontFaceBold font.Face
	fontReady    bool
	fontError    error
	fontMutex    sync.RWMutex
	fontDrawMu   sync.Mutex
	fontOnce     sync.Once

	mjpegStreamSem = make(chan struct{}, maxMJPEGStreams)
	fontHTTPClient = newFontHTTPClient()

	// 基础字体（用于下载时显示）
	basicFace = basicfont.Face7x13

	// 字体下载状态
	downloadMutex    sync.Mutex
	downloadProgress *DownloadProgress
	downloading      bool
)

type DownloadProgress struct {
	Total      int64
	Downloaded int64
	Speed      float64 // bytes/s
	StartTime  time.Time
}

func (p *DownloadProgress) Percentage() float64 {
	if p.Total == 0 {
		return 0
	}
	return float64(p.Downloaded) / float64(p.Total) * 100
}

func (p *DownloadProgress) RemainingSeconds() int {
	if p.Speed <= 0 {
		return 0
	}
	remaining := float64(p.Total-p.Downloaded) / p.Speed
	return int(remaining)
}

// initFont 初始化字体（只执行一次）
func initFont() {
	fontOnce.Do(func() {
		loadFont()
	})
}

// loadFont 加载字体文件
func loadFont() {
	fontMutex.Lock()
	defer fontMutex.Unlock()

	// 检查字体文件是否存在
	if _, err := os.Stat(datadir.Resolve(fontPath)); err == nil {
		if err := loadFontFromFile(); err != nil {
			fontError = err
			return
		}
		fontReady = true
		return
	}

	// 尝试下载字体
	go downloadFont()
}

// loadFontFromFile 从文件加载字体
func loadFontFromFile() error {
	fontData, err := os.ReadFile(datadir.Resolve(fontPath))
	if err != nil {
		fmt.Printf("[MJPEG] Failed to read font file: %v\n", err)
		return fmt.Errorf("failed to read font file: %w", err)
	}

	parsedFont, err := opentype.Parse(fontData)
	if err != nil {
		fmt.Printf("[MJPEG] Failed to parse font file (corrupted?): %v\n", err)
		return fmt.Errorf("failed to parse font: %w", err)
	}

	fontFace, err = opentype.NewFace(parsedFont, &opentype.FaceOptions{
		Size:    fontSize,
		DPI:     72,
		Hinting: font.HintingFull,
	})
	if err != nil {
		fmt.Printf("[MJPEG] Failed to create font face: %v\n", err)
		return fmt.Errorf("failed to create font face: %w", err)
	}

	fontFaceBold, err = opentype.NewFace(parsedFont, &opentype.FaceOptions{
		Size:    titleFontSize,
		DPI:     72,
		Hinting: font.HintingFull,
	})
	if err != nil {
		fmt.Printf("[MJPEG] Failed to create bold font face: %v\n", err)
		return fmt.Errorf("failed to create bold font face: %w", err)
	}

	return nil
}

// downloadFont 下载字体文件
func downloadFont() {
	downloadMutex.Lock()
	if downloading {
		downloadMutex.Unlock()
		// 等待下载完成
		for {
			downloadMutex.Lock()
			if !downloading {
				downloadMutex.Unlock()
				break
			}
			downloadMutex.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
		return
	}
	downloading = true
	downloadProgress = &DownloadProgress{StartTime: time.Now().UTC()}
	downloadMutex.Unlock()

	defer func() {
		downloadMutex.Lock()
		downloading = false
		downloadProgress = nil
		downloadMutex.Unlock()
	}()

	// 创建目录
	if err := os.MkdirAll(filepath.Dir(datadir.Resolve(fontPath)), 0755); err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to create directory: %w", err)
		fontMutex.Unlock()
		return
	}

	// 下载 ZIP（限制超时与最大体积防止资源耗尽）
	resp, err := fontHTTPClient.Get(fontURL)
	if err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to download font: %w", err)
		fontMutex.Unlock()
		fmt.Printf("[MJPEG] Font download error: %v\n", err)
		return
	}
	defer resp.Body.Close()

	// 检查 HTTP 状态
	if resp.StatusCode != 200 {
		fontMutex.Lock()
		fontError = fmt.Errorf("font download failed with status %d", resp.StatusCode)
		fontMutex.Unlock()
		fmt.Printf("[MJPEG] Font download HTTP error: %d\n", resp.StatusCode)
		return
	}
	if resp.ContentLength > maxFontZipBytes {
		fontMutex.Lock()
		fontError = fmt.Errorf("font archive exceeds maximum allowed size")
		fontMutex.Unlock()
		return
	}

	downloadMutex.Lock()
	downloadProgress.Total = resp.ContentLength
	downloadMutex.Unlock()

	// 读取并跟踪进度
	var buf bytes.Buffer
	lastUpdate := time.Now()
	lastBytes := int64(0)

	reader := &progressReader{
		reader: io.LimitReader(resp.Body, maxFontZipBytes+1),
		onProgress: func(n int64) {
			downloadMutex.Lock()
			defer downloadMutex.Unlock()
			downloadProgress.Downloaded += n

			// 计算速度（每秒更新一次）
			now := time.Now()
			if now.Sub(lastUpdate) >= time.Second {
				downloadProgress.Speed = float64(downloadProgress.Downloaded-lastBytes) / now.Sub(lastUpdate).Seconds()
				lastUpdate = now
				lastBytes = downloadProgress.Downloaded
			}
		},
	}

	if _, err := io.Copy(&buf, reader); err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to download font data: %w", err)
		fontMutex.Unlock()
		return
	}
	if buf.Len() > maxFontZipBytes {
		fontMutex.Lock()
		fontError = fmt.Errorf("font archive exceeds maximum allowed size")
		fontMutex.Unlock()
		return
	}
	if expected := strings.TrimSpace(os.Getenv("KOMARI_MJPEG_FONT_SHA256")); expected != "" {
		sum := sha256.Sum256(buf.Bytes())
		if !strings.EqualFold(hex.EncodeToString(sum[:]), expected) {
			fontMutex.Lock()
			fontError = fmt.Errorf("font archive SHA-256 mismatch")
			fontMutex.Unlock()
			return
		}
	}

	// 解压 ZIP 并提取 TTF
	zipReader, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to open zip: %w", err)
		fontMutex.Unlock()
		fmt.Printf("[MJPEG] ZIP parsing error: %v\n", err)
		return
	}

	var fontFile *zip.File
	for _, f := range zipReader.File {
		if f.Name == fontZipEntry || strings.HasSuffix(f.Name, "MiSans-Normal.ttf") {
			fontFile = f
			break
		}
	}

	if fontFile == nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("font file not found in zip")
		fontMutex.Unlock()
		fmt.Printf("[MJPEG] Font file not found in ZIP archive\n")
		return
	}

	rc, err := fontFile.Open()
	if err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to open font in zip: %w", err)
		fontMutex.Unlock()
		return
	}
	defer rc.Close()

	fontData, err := io.ReadAll(io.LimitReader(rc, maxFontFileBytes+1))
	if err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to read font from zip: %w", err)
		fontMutex.Unlock()
		return
	}
	if len(fontData) > maxFontFileBytes {
		fontMutex.Lock()
		fontError = fmt.Errorf("font file exceeds maximum allowed size")
		fontMutex.Unlock()
		return
	}

	// Validate font parses cleanly before atomic temp-file replacement.
	if _, err := opentype.Parse(fontData); err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("downloaded font file is invalid: %w", err)
		fontMutex.Unlock()
		return
	}

	// 保存字体文件（临时文件校验后原子替换）
	targetPath := datadir.Resolve(fontPath)
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".font-*.ttf.tmp")
	if err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to create temp font file: %w", err)
		fontMutex.Unlock()
		return
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to set temp font permissions: %w", err)
		fontMutex.Unlock()
		return
	}
	if _, err := tmp.Write(fontData); err != nil {
		_ = tmp.Close()
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to write font file: %w", err)
		fontMutex.Unlock()
		return
	}
	if err := tmp.Close(); err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to close temp font file: %w", err)
		fontMutex.Unlock()
		return
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		fontMutex.Lock()
		fontError = fmt.Errorf("failed to save font file: %w", err)
		fontMutex.Unlock()
		return
	}
	renamed = true

	// 加载字体
	fontMutex.Lock()
	defer fontMutex.Unlock()
	if err := loadFontFromFile(); err != nil {
		fontError = err
		fmt.Printf("[MJPEG] Failed to load font from file: %v\n", err)
		return
	}
	fontReady = true
	fontError = nil
	fmt.Printf("[MJPEG] Font loaded successfully\n")
}

type progressReader struct {
	reader     io.Reader
	onProgress func(int64)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 && r.onProgress != nil {
		r.onProgress(int64(n))
	}
	return n, err
}
