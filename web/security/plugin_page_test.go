package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func openSandboxedTestDir(t *testing.T, files map[string]string) func(string, string) (*os.File, error) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		target := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
		require.NoError(t, os.WriteFile(target, []byte(body), 0o600))
	}
	return func(_ string, rel string) (*os.File, error) {
		return os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
	}
}

func TestInlineSandboxedPageAssetsCSSCommentsAndMedia(t *testing.T) {
	openFn := openSandboxedTestDir(t, map[string]string{
		"pages/style.css": `
/* @import "./ignored.css"; */
.quoted::after { content: "@import './ignored.css';"; }
@import "./base.css";
@import url("./print.css") print;
body { color: #111; }`,
		"pages/ignored.css": `.should-never-appear { display: none; }`,
		"pages/base.css":    `h1 { margin: 0; }`,
		"pages/print.css":   `h1 { color: #000; }`,
	})
	doc := []byte(`<!doctype html><html><head><link rel="stylesheet" href="./style.css"></head><body><h1>Hi</h1></body></html>`)
	out := string(InlineSandboxedPageAssets("demo", "pages/overview.html", doc, openFn))

	require.Contains(t, out, `/* @import "./ignored.css"; */`)
	require.Contains(t, out, `content: "@import './ignored.css';"`)
	require.NotContains(t, out, `.should-never-appear`)
	require.Contains(t, out, `h1 { margin: 0; }`)
	require.Contains(t, out, "@media print {\nh1 { color: #000; }\n}")
}

func TestInlineSandboxedPageAssetsNoDoubleCountAndRollback(t *testing.T) {
	chunk350K := "/* " + strings.Repeat("a", 350<<10) + " */\n"
	sharedRule := ".shared-ok { color: green; }\n"

	// Part 1: single-counted total across imported CSS fits under 2 MiB (would fail if double-counted).
	openSingleCount := openSandboxedTestDir(t, map[string]string{
		"pages/a.css": chunk350K + `@import "./b.css";`,
		"pages/b.css": chunk350K + `@import "./c.css";`,
		"pages/c.css": chunk350K,
		"pages/d.css": chunk350K,
	})
	doc1 := []byte(`<!doctype html><html><head><link rel="stylesheet" href="./a.css"><link rel="stylesheet" href="./d.css"></head><body></body></html>`)
	out1 := string(InlineSandboxedPageAssets("demo", "pages/index.html", doc1, openSingleCount))
	require.NotContains(t, out1, `href="./a.css"`, "4x350KiB (~1.4MiB < 2MiB) should inline when not double-counted")
	require.NotContains(t, out1, `href="./d.css"`)

	// Part 2: atomic rollback when a <link> + its @import overflows 2 MiB on </style> escaping
	// must not poison visitedCSS/assetsInlined/totalSize for subsequent <link> tags referencing shared.css.
	chunk400K := "/* " + strings.Repeat("b", 400<<10) + " */\n"
	bigCSS := `@import "./shared.css";` + "\n" + "/* " + strings.Repeat("x", 4090) + " */\n" + strings.Repeat("/* </style> */", 80)
	smallBody := `@import "./shared.css"; body { font-size: 14px; }`
	doc2 := []byte(`<!doctype html><html><head>` +
		`<link rel="stylesheet" href="./prefill1.css">` +
		`<link rel="stylesheet" href="./prefill2.css">` +
		`<link rel="stylesheet" href="./prefill3.css">` +
		`<link rel="stylesheet" href="./prefill4.css">` +
		`<link rel="stylesheet" href="./prefill5.css">` +
		`<link rel="stylesheet" href="./big.css">` +
		`<link rel="stylesheet" href="./small.css">` +
		`</head><body></body></html>`)

	styleWrapperLen := len("<style>\n\n</style>")
	prefillBlockLen := styleWrapperLen + len(chunk400K)
	bigExpandedBeforeEscape := len(bigCSS) - len(`@import "./shared.css";`) + len(sharedRule)
	bigBlockBeforeEscapeLen := styleWrapperLen + bigExpandedBeforeEscape
	prefill5BodyLen := maxSandboxedInlineOutputSize - (len(doc2) + 4*prefillBlockLen + styleWrapperLen + bigBlockBeforeEscapeLen + 40)
	require.Greater(t, prefill5BodyLen, 1024)
	prefill5CSS := "/* " + strings.Repeat("p", prefill5BodyLen-7) + " */\n"

	openRollback := openSandboxedTestDir(t, map[string]string{
		"pages/prefill1.css": chunk400K,
		"pages/prefill2.css": chunk400K,
		"pages/prefill3.css": chunk400K,
		"pages/prefill4.css": chunk400K,
		"pages/prefill5.css": prefill5CSS,
		"pages/big.css":      bigCSS,
		"pages/shared.css":   sharedRule,
		"pages/small.css":    smallBody,
	})
	out2 := string(InlineSandboxedPageAssets("demo", "pages/index.html", doc2, openRollback))
	// big.css overflows by ~40 bytes after staging shared.css and rolls back cleanly;
	// small.css (~80 bytes total) still fits in the remaining budget and inlines both small.css and shared.css.
	require.Contains(t, out2, `<link rel="stylesheet" href="./big.css">`)
	require.NotContains(t, out2, `href="./small.css"`)
	require.Contains(t, out2, `.shared-ok { color: green; }`)
	require.Contains(t, out2, `body { font-size: 14px; }`)
}
