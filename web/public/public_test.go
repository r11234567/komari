package public

import (
	"crypto/sha256"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestPublicDescriptionRendersOnlyMetadata(t *testing.T) {
	const document = `<head><meta name="description" content="A simple server monitor tool."><meta property="og:description" content="A simple server monitor tool."></head><p>A simple server monitor tool.</p>`
	got := renderPublicDescription(document, `Nodes "a" & <b>`)
	if strings.Count(got, `content="Nodes &#34;a&#34; &amp; &lt;b&gt;"`) != 2 {
		t.Fatalf("metadata did not preserve escaped text: %s", got)
	}
	if !strings.Contains(got, `<p>A simple server monitor tool.</p>`) {
		t.Fatalf("rendering changed unrelated text: %s", got)
	}
	if got := renderPublicDescription(document, 42); got != document {
		t.Fatalf("invalid description changed the default metadata: %s", got)
	}
}

func TestRemoveFaviconIfHashMatches(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "favicon.ico")
	legacyData := []byte("legacy default favicon")
	customData := []byte("custom favicon")
	legacyHash := sha256.Sum256(legacyData)

	if err := os.WriteFile(filePath, legacyData, 0644); err != nil {
		t.Fatal(err)
	}
	removed, err := removeFaviconIfHashMatches(filePath, legacyHash)
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("legacy default favicon was not removed")
	}
	if _, err := os.Stat(filePath); !os.IsNotExist(err) {
		t.Fatalf("legacy favicon still exists: %v", err)
	}

	if err := os.WriteFile(filePath, customData, 0644); err != nil {
		t.Fatal(err)
	}
	removed, err = removeFaviconIfHashMatches(filePath, legacyHash)
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatal("custom favicon was removed")
	}
	got, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(customData) {
		t.Fatalf("custom favicon changed: got %q", got)
	}
}

func TestNormalizeHTMLLanguage(t *testing.T) {
	tests := map[string]struct {
		input string
		want  string
	}{
		"hyphen language": {
			input: "zh-CN",
			want:  "zh-CN",
		},
		"underscore language": {
			input: "zh_CN",
			want:  "zh-CN",
		},
		"reject script injection": {
			input: `zh-CN" autofocus`,
		},
		"reject too short": {
			input: "z",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := normalizeHTMLLanguage(tt.input); got != tt.want {
				t.Fatalf("normalizeHTMLLanguage(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestReplaceHTMLLanguage(t *testing.T) {
	tests := map[string]struct {
		html     string
		language string
		want     string
	}{
		"replace existing lang": {
			html:     `<html lang="en"><head></head></html>`,
			language: "zh-CN",
			want:     `<html lang="zh-CN"><head></head></html>`,
		},
		"insert missing lang": {
			html:     `<html><head></head></html>`,
			language: "ja_JP",
			want:     `<html lang="ja-JP"><head></head></html>`,
		},
		"ignore invalid lang": {
			html:     `<html lang="en"><head></head></html>`,
			language: `zh-CN" autofocus`,
			want:     `<html lang="en"><head></head></html>`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := replaceHTMLLanguage(tt.html, tt.language); got != tt.want {
				t.Fatalf("replaceHTMLLanguage() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInjectThemeChangeReload(t *testing.T) {
	withBody := injectThemeChangeReload(`<html><body>theme</body></html>`)
	if !strings.Contains(withBody, themeChangeReloadScript+"</body>") {
		t.Fatalf("theme reload listener was not inserted before body close: %q", withBody)
	}
	if got := strings.Count(injectThemeChangeReload(withBody), themeChangeReloadScript); got != 1 {
		t.Fatalf("theme reload listener count = %d, want 1", got)
	}
	withoutBody := injectThemeChangeReload(`<html>theme</html>`)
	if !strings.HasSuffix(withoutBody, themeChangeReloadScript) {
		t.Fatalf("theme reload listener was not appended: %q", withoutBody)
	}
}

func TestInjectCustomHTML(t *testing.T) {
	got := injectCustomHTML(
		`<HTML><HEAD></HEAD><BODY><main></main></BODY></HTML>`,
		`<style data-custom-head></style>`,
		`<div data-custom-body></div>`,
	)
	if !strings.Contains(got, `<style data-custom-head></style></HEAD>`) {
		t.Fatalf("custom Head content was not inserted before the closing tag: %q", got)
	}
	if !strings.Contains(got, `<div data-custom-body></div></BODY>`) {
		t.Fatalf("custom Body content was not inserted before the closing tag: %q", got)
	}
}

func TestRenderPublicDocumentTitle(t *testing.T) {
	tests := map[string]struct {
		html  string
		title string
		want  string
	}{
		"replace legacy title": {
			html:  `<html><head><title>Komari Monitor</title></head><body></body></html>`,
			title: "Nomi",
			want:  `<title>Nomi</title>`,
		},
		"replace title with attributes and whitespace": {
			html:  "<html><head><TITLE data-theme=\"nezha\">\n Komari Monitor \n</TITLE></head><body></body></html>",
			title: "Nomi",
			want:  `<title>Nomi</title>`,
		},
		"insert missing title": {
			html:  `<html><head><meta charset="utf-8"></head><body></body></html>`,
			title: "Nomi",
			want:  `<meta charset="utf-8"><title>Nomi</title></head>`,
		},
		"escape title markup": {
			html:  `<html><head><title>old</title></head><body></body></html>`,
			title: `Nomi </title><script>alert(1)</script>`,
			want:  `<title>Nomi &lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;</title>`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := renderPublicDocumentTitle(tt.html, tt.title)
			if !strings.Contains(got, tt.want) {
				t.Fatalf("renderPublicDocumentTitle() = %q, want fragment %q", got, tt.want)
			}
			if strings.Count(got, documentTitleSyncMarker) != 1 {
				t.Fatalf("title synchronization marker count = %d, want 1", strings.Count(got, documentTitleSyncMarker))
			}
			if strings.Contains(got, `const expectedTitle="Nomi </title>`) {
				t.Fatalf("title was embedded into script without safe escaping: %q", got)
			}
			if rerendered := renderPublicDocumentTitle(got, tt.title); strings.Count(rerendered, documentTitleSyncMarker) != 1 {
				t.Fatalf("title synchronization was injected more than once: %q", rerendered)
			}
		})
	}
}

func TestSharedListenerOmitsCustomHTML(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	if err := config.SetMany(map[string]any{
		config.CustomHeadKey: `<style data-custom-head>body{--custom-marker:1}</style>`,
		config.CustomBodyKey: `<div data-custom-body>custom body marker</div>`,
	}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	Static(router.Group("/"), router.NoRoute, false)

	tests := []struct {
		path            string
		wantLoginBridge bool
	}{
		{path: "/", wantLoginBridge: true},
		{path: "/index.html", wantLoginBridge: true},
		{path: "/admin"},
		{path: "/admin/settings"},
		{path: "/login"},
		{path: "/login/verify"},
		{path: "/terminal"},
		{path: "/terminal/session"},
		{path: "/install"},
		{path: "/manage"},
	}

	for _, tt := range tests {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, tt.path, nil)
		router.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d", tt.path, recorder.Code, http.StatusOK)
		}
		body := recorder.Body.String()
		if strings.Contains(body, nativeLoginBridgeMarker) != tt.wantLoginBridge {
			t.Fatalf("GET %s native login bridge must be public-theme-only", tt.path)
		}
		hasCustomHead := strings.Contains(body, `data-custom-head`)
		hasCustomBody := strings.Contains(body, `data-custom-body`)
		if hasCustomHead || hasCustomBody {
			t.Fatalf("GET %s served custom HTML on the shared listener", tt.path)
		}
		if got := recorder.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate" {
			t.Fatalf("GET %s Cache-Control = %q", tt.path, got)
		}
	}
}

func TestInstalledThemeServingModes(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	dir := filepath.Join(DataDir, ThemesDir, "third-party", DistDir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..", "komari-theme.json"), []byte(`{"name":"Third party","short":"third-party"}`), 0644); err != nil {
		t.Fatal(err)
	}
	const marker = "third-party document only"
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte("<html><title>Theme</title><body>"+marker+"</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := config.Set(config.ThemeKey, "third-party"); err != nil {
		t.Fatal(err)
	}
	shared, trusted, public := gin.New(), gin.New(), gin.New()
	Static(shared.Group("/"), shared.NoRoute, false)
	Static(trusted.Group("/"), trusted.NoRoute, true)
	StaticPublic(public.Group("/"), public.NoRoute, nil)
	check := func(server *gin.Engine, path string, status int, hasMarker bool) {
		t.Helper()
		response := httptest.NewRecorder()
		server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != status || strings.Contains(response.Body.String(), marker) != hasMarker {
			t.Fatalf("%s: status=%d, has theme marker=%t", path, response.Code, strings.Contains(response.Body.String(), marker))
		}
	}
	check(shared, "/", http.StatusOK, false)
	check(shared, "/themes/third-party/dist/index.html", http.StatusNotFound, false)
	check(trusted, "/", http.StatusOK, true)
	check(trusted, "/index.html", http.StatusOK, true)
	check(trusted, "/instance/example", http.StatusOK, true)
	check(trusted, "/admin", http.StatusOK, false)
	check(trusted, "/login", http.StatusOK, false)
	check(trusted, "/api/missing", http.StatusNotFound, false)
	check(trusted, "/themes/third-party/dist/index.html", http.StatusNotFound, false)
	check(public, "/", http.StatusOK, true)
	check(public, "/themes/third-party/dist/index.html", http.StatusOK, true)

	panel := gin.New()
	StaticPanel(panel.Group("/"), panel.NoRoute)
	for _, server := range []*gin.Engine{trusted, public} {
		for _, image := range []string{
			"/pwa-icon.png",
			"/assets/flags/US.svg",
			"/assets/flags/us.svg",
			"/assets/os-debian.svg",
			"/assets/os-armbian.png",
			"/assets/logo/alibabacloud-color.svg",
			"/assets/logo/os-kali.svg",
			"/assets/logo/os-astra.svg",
			"/assets/logo/os-manjaro.svg",
			"/assets/pwa-icon.png",
		} {
			response := httptest.NewRecorder()
			server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, image, nil))
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "image/") {
				t.Fatalf("%s: status=%d, Content-Type=%q", image, response.Code, response.Header().Get("Content-Type"))
			}
			check(panel, image, http.StatusNotFound, false)
		}
		check(server, "/assets/missing.js", http.StatusNotFound, false)
	}
	for _, rootFavicon := range []string{"/themes/third-party/dist/favicon.ico"} {
		faviconResp := httptest.NewRecorder()
		public.ServeHTTP(faviconResp, httptest.NewRequest(http.MethodGet, rootFavicon, nil))
		if faviconResp.Code != http.StatusOK || !strings.HasPrefix(faviconResp.Header().Get("Content-Type"), "image/") {
			t.Fatalf("%s: status=%d, Content-Type=%q", rootFavicon, faviconResp.Code, faviconResp.Header().Get("Content-Type"))
		}
	}
	themeFallbackResponse := httptest.NewRecorder()
	public.ServeHTTP(themeFallbackResponse, httptest.NewRequest(http.MethodGet, "/themes/third-party/dist/assets/flags/US.svg", nil))
	if themeFallbackResponse.Code != http.StatusOK || !strings.HasPrefix(themeFallbackResponse.Header().Get("Content-Type"), "image/") {
		t.Fatalf("/themes/third-party/dist/assets/flags/US.svg: status=%d, Content-Type=%q", themeFallbackResponse.Code, themeFallbackResponse.Header().Get("Content-Type"))
	}
	themeIcon := filepath.Join(dir, "assets", "os-debian.svg")
	if err := os.MkdirAll(filepath.Dir(themeIcon), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(themeIcon, []byte("<svg><!-- "+marker+" --></svg>"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(trusted, "/assets/os-debian.svg", http.StatusOK, true)
	check(public, "/assets/os-debian.svg", http.StatusOK, true)

	asset := filepath.Join(dir, "switch-theme.js")
	if err := os.WriteFile(asset, []byte("// "+marker), 0o644); err != nil {
		t.Fatal(err)
	}
	check(trusted, "/switch-theme.js", http.StatusOK, true)
	worker := httptest.NewRequest(http.MethodGet, "/switch-theme.js", nil)
	worker.Header.Set("Service-Worker", "script")
	workerResponse := httptest.NewRecorder()
	trusted.ServeHTTP(workerResponse, worker)
	if workerResponse.Code != http.StatusNotFound {
		t.Fatalf("theme service worker script status = %d, want 404", workerResponse.Code)
	}
	if err := config.Set(config.ThemeKey, DefaultTheme); err != nil {
		t.Fatal(err)
	}
	check(trusted, "/", http.StatusOK, false)
	check(trusted, "/switch-theme.js", http.StatusNotFound, false)
}

func TestEnsureBundledThemesUsesOfficialDefaultForNewInstall(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)

	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	active, err := config.GetAs[string](config.ThemeKey)
	if err != nil {
		t.Fatal(err)
	}
	if active != DefaultTheme {
		t.Fatalf("active theme = %q, want %q", active, DefaultTheme)
	}
	if !IsLocalThemeUsable(DefaultTheme) {
		t.Fatal("bundled official default theme was not installed")
	}
	if IsLocalThemeUsable(LegacyLiteDefaultTheme) {
		t.Fatal("a fresh installation installed Nezha")
	}
}

func TestEnsureBundledThemesMigratesLiteDefaultToOfficialTheme(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	if err := config.Set(config.ThemeKey, LegacyLiteDefaultTheme); err != nil {
		t.Fatal(err)
	}

	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	active, err := config.GetAs[string](config.ThemeKey)
	if err != nil {
		t.Fatal(err)
	}
	if active != DefaultTheme {
		t.Fatalf("active theme = %q, want %q", active, DefaultTheme)
	}
	if !IsLocalThemeUsable(DefaultTheme) {
		t.Fatal("Lite migration did not install the official default theme")
	}
	if IsLocalThemeUsable(LegacyLiteDefaultTheme) {
		t.Fatal("Lite migration installed Nezha")
	}
}

func TestEnsureBundledThemesRetainsDeliberatelySelectedNezha(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	themeDir := filepath.Join(DataDir, ThemesDir, LegacyLiteDefaultTheme)
	if err := os.MkdirAll(filepath.Join(themeDir, DistDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themeDir, "komari-theme.json"), []byte(`{"short":"nezha"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themeDir, DistDir, IndexFile), []byte("manually installed Nezha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.SetMany(map[string]any{
		config.ThemeKey:         LegacyLiteDefaultTheme,
		themeBundleMigrationKey: currentThemeBundleMigration - 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	active, err := config.GetAs[string](config.ThemeKey)
	if err != nil || active != LegacyLiteDefaultTheme {
		t.Fatalf("selected theme changed: %q, %v", active, err)
	}
}

func TestEnsureBundledThemesRepairsRestoreWithoutThemeFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	if err := config.SetMany(map[string]any{
		config.ThemeKey:         "missing-after-restore",
		themeBundleMigrationKey: 1,
	}); err != nil {
		t.Fatal(err)
	}

	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	active, err := config.GetAs[string](config.ThemeKey)
	if err != nil {
		t.Fatal(err)
	}
	if active != DefaultTheme || !IsLocalThemeUsable(DefaultTheme) {
		t.Fatalf("restored theme state = %q usable=%t", active, IsLocalThemeUsable(DefaultTheme))
	}
}

func TestEnsureBundledThemesRefreshesExistingDefaultOnce(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)

	staleDir := filepath.Join(DataDir, ThemesDir, DefaultTheme, DistDir)
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(DataDir, ThemesDir, DefaultTheme, "komari-theme.json"), []byte(`{"short":"default"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, IndexFile), []byte("stale-theme-index"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.SetMany(map[string]any{
		config.ThemeKey:         DefaultTheme,
		themeBundleMigrationKey: currentThemeBundleMigration - 1,
	}); err != nil {
		t.Fatal(err)
	}

	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(staleDir, IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(index) == "stale-theme-index" {
		t.Fatal("existing official default theme was not refreshed")
	}
	migration, err := config.GetAs[int](themeBundleMigrationKey, 0)
	if err != nil || migration != currentThemeBundleMigration {
		t.Fatalf("theme bundle migration = %d, err=%v", migration, err)
	}

	if err := os.WriteFile(filepath.Join(staleDir, IndexFile), []byte("user-updated-after-migration"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	index, err = os.ReadFile(filepath.Join(staleDir, IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(index) != "user-updated-after-migration" {
		t.Fatal("completed migration overwrote a later user theme update")
	}
}

func TestEnsureBundledThemesDoesNotReinstallDeletedDefaultAfterMigration(t *testing.T) {
	t.Chdir(t.TempDir())
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)

	customDir := filepath.Join(DataDir, ThemesDir, "third-party", DistDir)
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(DataDir, ThemesDir, "third-party", "komari-theme.json"), []byte(`{"short":"third-party"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, IndexFile), []byte("third-party-theme"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.SetMany(map[string]any{
		config.ThemeKey:         "third-party",
		themeBundleMigrationKey: currentThemeBundleMigration,
	}); err != nil {
		t.Fatal(err)
	}

	if err := EnsureBundledThemes(); err != nil {
		t.Fatal(err)
	}
	if IsLocalThemeUsable(DefaultTheme) {
		t.Fatal("deleted default theme was reinstalled for a third-party active theme")
	}
	active, err := config.GetAs[string](config.ThemeKey)
	if err != nil || active != "third-party" {
		t.Fatalf("active theme = %q, err=%v", active, err)
	}
}

func TestStaticKeepsSystemUIAndPublicThemeResourcesIsolated(t *testing.T) {
	t.Chdir(t.TempDir())
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	config.SetDb(db)
	if err := config.SetMany(map[string]any{
		config.ThemeKey:      "missing-theme",
		config.CustomHeadKey: `<meta data-public-custom-head>`,
		config.CustomBodyKey: `<div data-public-custom-body></div>`,
	}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	Static(router.Group("/"), router.NoRoute, false)

	request := func(requestPath string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, requestPath, nil))
		return recorder
	}

	publicPage := request("/")
	if publicPage.Code != http.StatusOK || strings.Contains(publicPage.Body.String(), "data-public-custom-head") {
		t.Fatalf("public rescue page status=%d body=%q", publicPage.Code, publicPage.Body.String())
	}
	officialEntries, err := fs.Glob(PublicFS, defaultThemeBundle+"/dist/assets/entry-*.js")
	if err != nil || len(officialEntries) == 0 {
		t.Fatalf("find embedded default theme entry: %v", err)
	}
	officialAssetPath := "/" + strings.TrimPrefix(officialEntries[0], defaultThemeBundle+"/dist/")
	if !strings.Contains(publicPage.Body.String(), officialAssetPath) || request(officialAssetPath).Code != http.StatusOK {
		t.Fatal("missing public theme did not serve the embedded default page and its script")
	}
	publicRouter := gin.New()
	StaticPublic(publicRouter.Group("/"), publicRouter.NoRoute, nil)
	for _, path := range []string{"/", officialAssetPath} {
		recorder := httptest.NewRecorder()
		publicRouter.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK || path == "/" && (!strings.Contains(recorder.Body.String(), officialAssetPath) || !strings.Contains(recorder.Body.String(), "data-public-custom-head")) {
			t.Fatalf("public fallback GET %s status=%d", path, recorder.Code)
		}
	}

	adminPage := request("/admin/settings/theme")
	if adminPage.Code != http.StatusOK {
		t.Fatalf("system UI status=%d", adminPage.Code)
	}
	if !strings.Contains(adminPage.Body.String(), "/system-assets/") {
		t.Fatal("system UI did not reference its independent asset prefix")
	}
	if strings.Contains(adminPage.Body.String(), "data-public-custom-head") || strings.Contains(adminPage.Body.String(), "font-logos") {
		t.Fatal("public theme content leaked into the system UI")
	}

	upgradePage := request("/admin/update/1.2.7")
	if upgradePage.Code != http.StatusOK {
		t.Fatalf("dotted system UI route status=%d", upgradePage.Code)
	}
	if !strings.Contains(upgradePage.Body.String(), "/system-assets/") {
		t.Fatal("dotted system UI route did not return the system application")
	}

	entries, err := fs.Glob(PublicFS, "systemUI/dist/assets/entry-*.js")
	if err != nil || len(entries) == 0 {
		t.Fatalf("find embedded system UI entry: %v", err)
	}
	assetPath := "/system-assets/" + strings.TrimPrefix(entries[0], "systemUI/dist/")
	if asset := request(assetPath); asset.Code != http.StatusOK {
		t.Fatalf("GET %s status=%d", assetPath, asset.Code)
	}
	if favicon := request("/favicon.ico"); favicon.Code != http.StatusOK || favicon.Header().Get("Content-Type") != "image/x-icon" {
		t.Fatalf("system favicon fallback status=%d content-type=%q", favicon.Code, favicon.Header().Get("Content-Type"))
	}
	for _, missing := range []string{
		"/system-assets/assets/not-present.js",
		"/themes/nezha/dist/not-present.js",
		"/assets/not-present.js",
	} {
		if response := request(missing); response.Code != http.StatusNotFound {
			t.Fatalf("GET %s status=%d, want 404", missing, response.Code)
		}
	}
}
