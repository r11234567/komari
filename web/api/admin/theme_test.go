package admin

import (
	"archive/zip"
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSetThemeRespectsDeploymentMode(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	config.SetDb(db)
	themeDir := filepath.Join("data", "theme", "installed")
	require.NoError(t, os.MkdirAll(filepath.Join(themeDir, "dist"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(themeDir, "komari-theme.json"), []byte(`{"short":"installed"}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(themeDir, "dist", "index.html"), []byte("installed theme"), 0o644))
	require.NoError(t, config.Set(config.ThemeKey, "default"))
	router := gin.New()
	router.POST("/set", SetTheme)
	check := func(theme string, status int, stored string) {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/set?theme="+theme, nil))
		require.Equal(t, status, response.Code, response.Body.String())
		active, err := config.GetAs[string](config.ThemeKey)
		require.NoError(t, err)
		require.Equal(t, stored, active)
	}
	t.Setenv("KOMARI_PANEL_LISTEN", "")
	t.Setenv("KOMARI_ALLOW_SHARED_ORIGIN_THEMES", "")
	check("installed", http.StatusConflict, "default")
	t.Setenv("KOMARI_ALLOW_SHARED_ORIGIN_THEMES", "true")
	check("missing", http.StatusNotFound, "default")
	check("installed", http.StatusOK, "installed")
	check("default", http.StatusOK, "default")
	t.Setenv("KOMARI_ALLOW_SHARED_ORIGIN_THEMES", "")
	t.Setenv("KOMARI_PANEL_LISTEN", "127.0.0.1:25775")
	check("installed", http.StatusOK, "installed")
}

// TestIsValidThemeShort_PathTraversal 防止 DeleteTheme/UpdateTheme/SetTheme
// 的路径穿越漏洞：req.Short 直接进入 filepath.Join("./data/theme", short)，
// 若 short 含 "../" 会规范化到 ./data/theme 之外，配合 os.RemoveAll 可删除
// 工作目录外任意目录。isValidThemeShort 必须拒绝所有此类 payload。
func TestIsValidThemeShort_PathTraversal(t *testing.T) {
	// 必须被拒绝：路径穿越 / 绝对路径 / 目录分隔符 / 空值 / default
	deny := []string{
		"",
		"default",
		"..",
		"../",
		"./",
		"../../etc",
		"../..",
		"foo/../bar",
		"/etc/passwd",
		"foo/bar",
		"foo\\bar",
		"a b",
		"a;b",
		"a$(id)",
	}
	for _, in := range deny {
		if isValidThemeShort(in) {
			t.Errorf("isValidThemeShort(%q) = true, want false (路径穿越/非法字符未被拦截)", in)
		}
	}

	// 必须被接受：仅字母数字下划线连字符
	accept := []string{
		"mytheme",
		"my-theme",
		"my_theme",
		"theme123",
		"ABC",
		"a",
	}
	for _, in := range accept {
		if !isValidThemeShort(in) {
			t.Errorf("isValidThemeShort(%q) = false, want true (合法名称被误拒)", in)
		}
	}
}

func TestIsThemeShortAllowsBundledDefault(t *testing.T) {
	if !isThemeShort("default") {
		t.Fatal("installed default theme should be selectable")
	}
	if isValidThemeShort("default") {
		t.Fatal("default theme should remain protected from mutation")
	}
}

func TestThemeArchiveCannotEscapeViaTraversalOrSymlink(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"../outside", "../../outside", "/tmp/outside", "dist/../../../outside", "..\\evil.txt", "dist\\index.html"} {
		archive := themeArchive(t, map[string]string{"komari-theme.json": `{"name":"Test","short":"boundary"}`, "dist/index.html": "safe", name: "escaped"})
		path := filepath.Join(t.TempDir(), "theme.zip")
		if err := os.WriteFile(path, archive, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := extractAndValidateTheme(path); err == nil {
			t.Fatalf("traversal accepted: %s", name)
		}
	}
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range map[string]string{"komari-theme.json": `{"name":"Test","short":"boundary"}`, "dist/index.html": "safe"} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	header := &zip.FileHeader{Name: "dist/link"}
	header.SetMode(os.ModeSymlink | 0777)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write([]byte("../../outside")); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "symlink.zip")
	if err = os.WriteFile(path, buffer.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = extractAndValidateTheme(path); err == nil {
		t.Fatal("archive symlink accepted")
	}
}

func themeArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestUploadThemeAcceptsMultipartForm(t *testing.T) {
	t.Chdir(t.TempDir())
	archive := themeArchive(t, map[string]string{
		"komari-theme.json": `{"name":"Uploaded","short":"uploaded","configuration":{"type":"managed","data":[]}}`,
		"dist/index.html":   `<html><body>uploaded theme</body></html>`,
	})

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("file", "uploaded.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/upload", UploadTheme)
	request := httptest.NewRequest(http.MethodPut, "/upload", &body)
	request.Header.Set("Content-Type", form.FormDataContentType())
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(filepath.Join("data", "theme", "uploaded", "dist", "index.html")); err != nil {
		t.Fatalf("uploaded theme was not installed: %v", err)
	}
}

func TestFailedThemeUpdatePreservesExistingTheme(t *testing.T) {
	t.Chdir(t.TempDir())
	themeDir := filepath.Join("data", "theme", "existing")
	if err := os.MkdirAll(filepath.Join(themeDir, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"name":"Existing","short":"existing","configuration":{"type":"managed","data":[]}}`
	if err := os.WriteFile(filepath.Join(themeDir, "komari-theme.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themeDir, "dist", "index.html"), []byte("old theme"), 0o644); err != nil {
		t.Fatal(err)
	}

	invalidArchive := themeArchive(t, map[string]string{
		"komari-theme.json": manifest,
		"dist/app.js":       "new but incomplete",
	})
	archivePath, err := temporaryThemeArchive(invalidArchive, "invalid-theme")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archivePath)
	if _, err := extractAndValidateTheme(archivePath); err == nil {
		t.Fatal("invalid update unexpectedly succeeded")
	}
	content, err := os.ReadFile(filepath.Join(themeDir, "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "old theme" {
		t.Fatalf("existing theme changed after failed update: %q", content)
	}
}

func TestThemeDeletionFallbackRequiresAnotherTheme(t *testing.T) {
	themes := []models.Theme{{Short: "nezha"}}
	found, fallback := themeDeletionFallback(themes, "nezha")
	if !found || fallback != "" {
		t.Fatalf("single theme deletion plan = (%t, %q)", found, fallback)
	}

	themes = append(themes, models.Theme{Short: "komari-classic"})
	found, fallback = themeDeletionFallback(themes, "nezha")
	if !found || fallback != "komari-classic" {
		t.Fatalf("fallback deletion plan = (%t, %q)", found, fallback)
	}
	if found, _ := themeDeletionFallback(themes, "missing"); found {
		t.Fatal("missing theme was reported as installed")
	}
}

func TestUpdateThemeSettingsValidatesThemeAndPayload(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.ThemeConfiguration{}))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(restore)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/settings", UpdateThemeSettings)

	// Invalid theme name rejected with 400.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/settings?theme=../etc", bytes.NewReader([]byte(`{}`))))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Uninstalled theme rejected with 404.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/settings?theme=missing", bytes.NewReader([]byte(`{}`))))
	require.Equal(t, http.StatusNotFound, rec.Code)

	// JSON null payload rejected with 400.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/settings?theme=default", bytes.NewReader([]byte(`null`))))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Valid default theme with JSON object succeeds.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/settings?theme=default", bytes.NewReader([]byte(`{"accent":"blue"}`))))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
