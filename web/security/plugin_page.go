package security

import (
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	pluginPageSandboxCSP         = "sandbox allow-scripts allow-forms allow-popups allow-modals; frame-ancestors 'self'"
	maxSandboxedPageBytes        = 512 << 10
	maxSandboxedInlineAssets     = 16
	maxSandboxedInlineOutputSize = 2 << 20
)

var (
	reSandboxedStylesheet   = regexp.MustCompile(`(?is)<link\b([^>]*?)>`)
	reSandboxedScriptTag    = regexp.MustCompile(`(?is)<script\b([^>]*?)>\s*</script\s*>`)
	reSandboxedRelAttr      = regexp.MustCompile(`(?i)\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reSandboxedHrefAttr     = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reSandboxedSrcAttr      = regexp.MustCompile(`(?i)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reSandboxedTypeAttr     = regexp.MustCompile(`(?i)\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reSandboxedDeferAttr    = regexp.MustCompile(`(?i)(?:^|\s)defer(?:\s|=|>|$)`)
	reSandboxedClosingStyle = regexp.MustCompile(`(?i)</style`)
	reSandboxedClosingScr   = regexp.MustCompile(`(?i)</script`)
	reSandboxedHTMLComment  = regexp.MustCompile(`<!--`)
	reSandboxedBodyClose    = regexp.MustCompile(`(?i)</body\s*>`)
)

func extractAttrValue(pattern *regexp.Regexp, attrs string) (string, bool) {
	matches := pattern.FindStringSubmatch(attrs)
	if len(matches) == 0 {
		return "", false
	}
	for i := 1; i < len(matches); i++ {
		if matches[i] != "" {
			return matches[i], true
		}
	}
	return "", false
}

func resolveSandboxedAssetPath(short, pagePath, rawRef string) (string, bool) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return "", false
	}
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "//") || strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(ref, "#") || strings.HasPrefix(ref, "?") {
		return "", false
	}
	if idx := strings.IndexAny(ref, "?#"); idx >= 0 {
		ref = ref[:idx]
	}
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.Contains(ref, "\\") {
		return "", false
	}
	var joined string
	adminPrefix := "/api/admin/plugin/" + short + "/"
	publicPrefix := "/api/plugin/" + short + "/"
	switch {
	case strings.HasPrefix(ref, adminPrefix):
		joined = strings.TrimPrefix(ref, adminPrefix)
	case strings.HasPrefix(ref, publicPrefix):
		joined = strings.TrimPrefix(ref, publicPrefix)
	case strings.HasPrefix(ref, "/"):
		return "", false
	default:
		baseDir := path.Dir(filepath.ToSlash(strings.TrimPrefix(pagePath, "/")))
		if baseDir == "." {
			joined = ref
		} else {
			joined = baseDir + "/" + ref
		}
	}
	cleaned := path.Clean("/" + joined)
	if cleaned == "/" || strings.HasPrefix(cleaned, "/..") || strings.Contains(cleaned, "/../") {
		return "", false
	}
	rel := strings.TrimPrefix(cleaned, "/")
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", false
	}
	return rel, true
}

func readSandboxedAsset(short, assetPath string, openFn func(short, name string) (*os.File, error)) ([]byte, bool) {
	f, err := openFn(short, filepath.FromSlash(assetPath))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSandboxedPageBytes+1))
	if err != nil || len(data) > maxSandboxedPageBytes {
		return nil, false
	}
	return data, true
}

func escapeInlineCSS(css []byte) string {
	return reSandboxedClosingStyle.ReplaceAllString(string(css), `<\/style`)
}

func escapeInlineJS(js []byte) string {
	safe := reSandboxedClosingScr.ReplaceAllString(string(js), `<\/script`)
	return reSandboxedHTMLComment.ReplaceAllString(safe, `<\!--`)
}

// InlineSandboxedPageAssets inlines declared local stylesheet and script assets
// referenced by a sandboxed plugin HTML page so opaque-origin iframes (without
// allow-same-origin) load sibling CSS/JS without network or session exposure.
func InlineSandboxedPageAssets(short, pagePath string, document []byte, openFn func(short, name string) (*os.File, error)) []byte {
	if openFn == nil || len(document) == 0 || len(document) > maxSandboxedPageBytes {
		return document
	}
	assetsInlined := 0
	totalSize := len(document)

	replaceTags := func(src string, pattern *regexp.Regexp, rewrite func(attrs string) (string, bool)) string {
		matches := pattern.FindAllStringSubmatchIndex(src, -1)
		if len(matches) == 0 {
			return src
		}
		var buf strings.Builder
		last := 0
		for _, loc := range matches {
			buf.WriteString(src[last:loc[0]])
			fullTag := src[loc[0]:loc[1]]
			attrs := ""
			if loc[2] >= 0 && loc[3] >= 0 {
				attrs = src[loc[2]:loc[3]]
			}
			if replacement, ok := rewrite(attrs); ok {
				buf.WriteString(replacement)
			} else {
				buf.WriteString(fullTag)
			}
			last = loc[1]
		}
		buf.WriteString(src[last:])
		return buf.String()
	}

	out := replaceTags(string(document), reSandboxedStylesheet, func(attrs string) (string, bool) {
		if assetsInlined >= maxSandboxedInlineAssets {
			return "", false
		}
		rel, ok := extractAttrValue(reSandboxedRelAttr, attrs)
		if !ok || !strings.Contains(strings.ToLower(rel), "stylesheet") {
			return "", false
		}
		href, ok := extractAttrValue(reSandboxedHrefAttr, attrs)
		if !ok {
			return "", false
		}
		assetPath, ok := resolveSandboxedAssetPath(short, pagePath, href)
		if !ok {
			return "", false
		}
		raw, ok := readSandboxedAsset(short, assetPath, openFn)
		if !ok {
			return "", false
		}
		block := "<style>\n" + escapeInlineCSS(raw) + "\n</style>"
		if totalSize+len(block) > maxSandboxedInlineOutputSize {
			return "", false
		}
		assetsInlined++
		totalSize += len(block)
		return block, true
	})

	var deferredScripts []string
	out = replaceTags(out, reSandboxedScriptTag, func(attrs string) (string, bool) {
		if assetsInlined >= maxSandboxedInlineAssets {
			return "", false
		}
		srcRef, ok := extractAttrValue(reSandboxedSrcAttr, attrs)
		if !ok {
			return "", false
		}
		assetPath, ok := resolveSandboxedAssetPath(short, pagePath, srcRef)
		if !ok {
			return "", false
		}
		raw, ok := readSandboxedAsset(short, assetPath, openFn)
		if !ok {
			return "", false
		}
		typeAttr, hasType := extractAttrValue(reSandboxedTypeAttr, attrs)
		isModule := hasType && strings.EqualFold(strings.TrimSpace(typeAttr), "module")
		openTag := "<script>"
		if isModule {
			openTag = `<script type="module">`
		}
		block := openTag + "\n" + escapeInlineJS(raw) + "\n</script>"
		if totalSize+len(block) > maxSandboxedInlineOutputSize {
			return "", false
		}
		assetsInlined++
		totalSize += len(block)
		if !isModule && reSandboxedDeferAttr.MatchString(attrs) {
			deferredScripts = append(deferredScripts, block)
			return "", true
		}
		return block, true
	})

	if len(deferredScripts) > 0 {
		joined := strings.Join(deferredScripts, "\n")
		if loc := reSandboxedBodyClose.FindStringIndex(out); loc != nil {
			out = out[:loc[0]] + joined + "\n" + out[loc[0]:]
		} else {
			out += "\n" + joined
		}
	}
	return []byte(out)
}

// ServeSandboxedPluginPage serves a manifest-declared plugin page asset inside an
// isolated iframe sandbox so same-origin credentials and APIs remain unreachable.
func ServeSandboxedPluginPage(c *gin.Context, openFn func(short, name string) (*os.File, error), noStore bool) {
	short := c.Param("short")
	name := strings.TrimPrefix(c.Param("filepath"), "/")
	file, err := openFn(short, name)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Security-Policy", pluginPageSandboxCSP)
	if noStore {
		c.Header("Cache-Control", "no-store")
	}
	ext := strings.ToLower(filepath.Ext(name))
	if (ext == ".html" || ext == ".htm") && info.Size() <= maxSandboxedPageBytes {
		document, readErr := io.ReadAll(io.LimitReader(file, maxSandboxedPageBytes+1))
		if readErr == nil && len(document) <= maxSandboxedPageBytes {
			inlined := InlineSandboxedPageAssets(short, name, document, openFn)
			c.Data(http.StatusOK, "text/html; charset=utf-8", inlined)
			return
		}
	}
	http.ServeContent(c.Writer, c.Request, filepath.Base(name), info.ModTime(), file)
}
