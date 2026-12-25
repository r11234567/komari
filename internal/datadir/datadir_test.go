package datadir

import (
	"path/filepath"
	"testing"
)

func TestLayoutResolveDefaultAndCustomRoots(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)

	defaultRoot, err := filepath.Abs(Root)
	if err != nil {
		t.Fatal(err)
	}

	// Default root, no active generation: returns paths unchanged.
	defaultLayout := Layout{Root: defaultRoot, Dir: defaultRoot}
	if got := defaultLayout.Resolve("./data/.uploading"); got != "./data/.uploading" {
		t.Fatalf("default Resolve(.uploading) = %q, want ./data/.uploading", got)
	}
	if got := defaultLayout.Resolve("./data/theme"); got != "./data/theme" {
		t.Fatalf("default Resolve(theme) = %q, want ./data/theme", got)
	}

	// Default root with active generation: control entries stay on ./data, content moves to gen-*.
	genDir := filepath.Join(defaultRoot, Generations, "gen-aaa111")
	defaultGen := Layout{Root: defaultRoot, Dir: genDir}
	if got := defaultGen.Resolve("./data/.uploading"); got != "./data/.uploading" {
		t.Fatalf("default gen Resolve(.uploading) = %q, want ./data/.uploading", got)
	}
	if got := defaultGen.Resolve("./data/.upgrade-backups"); got != "./data/.upgrade-backups" {
		t.Fatalf("default gen Resolve(.upgrade-backups) = %q, want ./data/.upgrade-backups", got)
	}
	if got := defaultGen.Resolve("./data/theme"); got != filepath.Join(genDir, "theme") {
		t.Fatalf("default gen Resolve(theme) = %q, want %q", got, filepath.Join(genDir, "theme"))
	}

	// Custom root, no active generation: logical ./data/... maps into custom root even from another CWD.
	customRoot := filepath.Join(t.TempDir(), "custom-data")
	customLayout := Layout{Root: customRoot, Dir: customRoot, Custom: true}
	for rel, want := range map[string]string{
		"./data":                           customRoot,
		"data":                             customRoot,
		"./data/.uploading":                filepath.Join(customRoot, ".uploading"),
		"./data/.upgrade-backups":          filepath.Join(customRoot, ".upgrade-backups"),
		"./data/backup.zip":                filepath.Join(customRoot, "backup.zip"),
		"./data/.restore-lock":             filepath.Join(customRoot, ".restore-lock"),
		"./data/theme":                     filepath.Join(customRoot, "theme"),
		"./data/plugin":                    filepath.Join(customRoot, "plugin"),
		"./data/plugin-data":               filepath.Join(customRoot, "plugin-data"),
		"./data/exports-v2":                filepath.Join(customRoot, "exports-v2"),
		"./data/secret.key":                filepath.Join(customRoot, "secret.key"),
		"./data/telemetry":                 filepath.Join(customRoot, "telemetry"),
		"./data/traffic-evidence/store.db": filepath.Join(customRoot, "traffic-evidence", "store.db"),
		"/etc/ssl/cert.pem":                "/etc/ssl/cert.pem",
	} {
		if got := customLayout.Resolve(rel); got != want {
			t.Fatalf("custom Resolve(%q) = %q, want %q", rel, got, want)
		}
	}

	// Custom root with active generation: control entries stay at custom root, content maps to custom gen-*.
	customGenDir := filepath.Join(customRoot, Generations, "gen-bbb222")
	customGen := Layout{Root: customRoot, Dir: customGenDir, Custom: true}
	if got := customGen.Resolve("./data/.uploading"); got != filepath.Join(customRoot, ".uploading") {
		t.Fatalf("custom gen Resolve(.uploading) = %q, want %q", got, filepath.Join(customRoot, ".uploading"))
	}
	if got := customGen.Resolve("./data/.upgrade-backups"); got != filepath.Join(customRoot, ".upgrade-backups") {
		t.Fatalf("custom gen Resolve(.upgrade-backups) = %q, want %q", got, filepath.Join(customRoot, ".upgrade-backups"))
	}
	if got := customGen.Resolve("./data/backup.zip"); got != filepath.Join(customRoot, "backup.zip") {
		t.Fatalf("custom gen Resolve(backup.zip) = %q, want %q", got, filepath.Join(customRoot, "backup.zip"))
	}
	if got := customGen.Resolve("./data/theme"); got != filepath.Join(customGenDir, "theme") {
		t.Fatalf("custom gen Resolve(theme) = %q, want %q", got, filepath.Join(customGenDir, "theme"))
	}
	if got := customGen.Resolve("./data/komari.db"); got != filepath.Join(customGenDir, "komari.db") {
		t.Fatalf("custom gen Resolve(komari.db) = %q, want %q", got, filepath.Join(customGenDir, "komari.db"))
	}

	// ResolveSQLite rewrites file:./data/... URIs to custom root and leaves memory URIs untouched.
	prev := SwapPinned(&customLayout)
	t.Cleanup(func() { SwapPinned(prev) })

	wantURI := "file:" + filepath.ToSlash(filepath.Join(customRoot, "metrics.db")) + "?mode=rwc&_txlock=immediate"
	if got := ResolveSQLite("file:./data/metrics.db?mode=rwc&_txlock=immediate"); got != wantURI {
		t.Fatalf("ResolveSQLite(metrics.db) = %q, want %q", got, wantURI)
	}
	if got := ResolveSQLite("file:memdb?mode=memory&cache=shared"); got != "file:memdb?mode=memory&cache=shared" {
		t.Fatalf("ResolveSQLite(memory) = %q, want unchanged", got)
	}
}
