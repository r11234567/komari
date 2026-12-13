package security

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/html"
)

const (
	pluginPageSandboxCSP         = "sandbox allow-scripts allow-forms allow-popups allow-modals; frame-ancestors 'self'"
	maxSandboxedPageBytes        = 512 << 10
	maxSandboxedInlineAssets     = 16
	maxSandboxedInlineOutputSize = 2 << 20
	maxSandboxedCSSImportDepth   = 2
)

var (
	reSandboxedClosingStyle = regexp.MustCompile(`(?i)</style`)
	reSandboxedClosingScr   = regexp.MustCompile(`(?i)</script`)
	reCSSImport             = regexp.MustCompile(`(?i)@import\s+(?:url\(\s*)?(?:"([^"]*)"|'([^']*)'|([^\s);]+))\s*\)?\s*;`)
)

func resolveSandboxedAssetPath(short, pagePath, rawRef string) (string, bool) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" || strings.HasPrefix(ref, "//") || strings.HasPrefix(ref, "#") || strings.HasPrefix(ref, "?") || strings.Contains(ref, "\\") {
		return "", false
	}
	parsed, err := url.Parse(ref)
	if err != nil || parsed.IsAbs() || parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" {
		return "", false
	}
	pathRef := strings.TrimSpace(parsed.Path)
	if pathRef == "" || strings.ContainsRune(pathRef, ':') {
		return "", false
	}
	var joined string
	adminPrefix := "/api/admin/plugin/" + short + "/"
	publicPrefix := "/api/plugin/" + short + "/"
	switch {
	case strings.HasPrefix(pathRef, adminPrefix):
		joined = strings.TrimPrefix(pathRef, adminPrefix)
	case strings.HasPrefix(pathRef, publicPrefix):
		joined = strings.TrimPrefix(pathRef, publicPrefix)
	case strings.HasPrefix(pathRef, "/"):
		return "", false
	default:
		baseDir := path.Dir(filepath.ToSlash(strings.TrimPrefix(pagePath, "/")))
		if baseDir == "." {
			joined = pathRef
		} else {
			joined = baseDir + "/" + pathRef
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
	return reSandboxedClosingScr.ReplaceAllString(string(js), `<\/script`)
}

func tokenAttr(attrs []html.Attribute, key string) (string, bool) {
	for _, a := range attrs {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

func inlineCSSImports(short, cssPath string, css []byte, openFn func(short, name string) (*os.File, error), depth int, visited map[string]bool, assetsInlined, totalSize *int) string {
	src := string(css)
	if depth >= maxSandboxedCSSImportDepth {
		return src
	}
	matches := reCSSImport.FindAllStringSubmatchIndex(src, -1)
	if len(matches) == 0 {
		return src
	}
	var buf strings.Builder
	last := 0
	for _, loc := range matches {
		buf.WriteString(src[last:loc[0]])
		fullRule := src[loc[0]:loc[1]]
		var ref string
		for i := 2; i+1 < len(loc); i += 2 {
			if loc[i] >= 0 && loc[i+1] >= 0 {
				ref = src[loc[i]:loc[i+1]]
				break
			}
		}
		replaced := false
		if *assetsInlined < maxSandboxedInlineAssets {
			if assetPath, ok := resolveSandboxedAssetPath(short, cssPath, ref); ok && !visited[assetPath] {
				if importedRaw, ok := readSandboxedAsset(short, assetPath, openFn); ok && *totalSize+len(importedRaw) <= maxSandboxedInlineOutputSize {
					visited[assetPath] = true
					*assetsInlined++
					*totalSize += len(importedRaw)
					expanded := inlineCSSImports(short, assetPath, importedRaw, openFn, depth+1, visited, assetsInlined, totalSize)
					buf.WriteString(expanded)
					replaced = true
				}
			}
		}
		if !replaced {
			buf.WriteString(fullRule)
		}
		last = loc[1]
	}
	buf.WriteString(src[last:])
	return buf.String()
}

// InlineSandboxedPageAssets uses an HTML5 tokenizer to inline declared local
// stylesheet (including local @import) and script assets referenced by a
// sandboxed plugin HTML page so opaque-origin iframes load sibling CSS/JS
// without session exposure while leaving HTML comments and inline script
// literals untouched.
func InlineSandboxedPageAssets(short, pagePath string, document []byte, openFn func(short, name string) (*os.File, error)) []byte {
	if openFn == nil || len(document) == 0 || len(document) > maxSandboxedPageBytes {
		return document
	}
	assetsInlined := 0
	totalSize := len(document)
	var deferredScripts []string
	var buf strings.Builder
	lastBodyCloseIdx := -1
	visitedCSS := make(map[string]bool)

	z := html.NewTokenizer(bytes.NewReader(document))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				return document
			}
			break
		}
		raw := string(z.Raw())
		tok := z.Token()

		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			if strings.EqualFold(tok.Data, "link") && assetsInlined < maxSandboxedInlineAssets {
				rel, hasRel := tokenAttr(tok.Attr, "rel")
				href, hasHref := tokenAttr(tok.Attr, "href")
				if hasRel && hasHref && strings.Contains(strings.ToLower(rel), "stylesheet") {
					if assetPath, ok := resolveSandboxedAssetPath(short, pagePath, href); ok {
						if cssRaw, ok := readSandboxedAsset(short, assetPath, openFn); ok {
							visitedCSS[assetPath] = true
							expanded := inlineCSSImports(short, assetPath, cssRaw, openFn, 0, visitedCSS, &assetsInlined, &totalSize)
							block := "<style>\n" + escapeInlineCSS([]byte(expanded)) + "\n</style>"
							if totalSize+len(block) <= maxSandboxedInlineOutputSize {
								assetsInlined++
								totalSize += len(block)
								buf.WriteString(block)
								continue
							}
						}
					}
				}
				buf.WriteString(raw)
				continue
			}

			if tt == html.StartTagToken && strings.EqualFold(tok.Data, "script") {
				srcRef, hasSrc := tokenAttr(tok.Attr, "src")
				if !hasSrc || assetsInlined >= maxSandboxedInlineAssets {
					buf.WriteString(raw)
					continue
				}
				nextTT := z.Next()
				if nextTT == html.ErrorToken {
					buf.WriteString(raw)
					if z.Err() != io.EOF {
						return document
					}
					break
				}
				var between, closeRaw string
				closedCleanly := false
				if nextTT == html.EndTagToken && strings.EqualFold(z.Token().Data, "script") {
					closeRaw = string(z.Raw())
					closedCleanly = true
				} else if nextTT == html.TextToken {
					between = string(z.Raw())
					if strings.TrimSpace(between) == "" {
						closeTT := z.Next()
						if closeTT == html.EndTagToken && strings.EqualFold(z.Token().Data, "script") {
							closeRaw = string(z.Raw())
							closedCleanly = true
						} else if closeTT == html.ErrorToken {
							buf.WriteString(raw)
							buf.WriteString(between)
							if z.Err() != io.EOF {
								return document
							}
							break
						} else {
							between += string(z.Raw())
						}
					}
				} else {
					between = string(z.Raw())
				}
				if !closedCleanly {
					buf.WriteString(raw)
					buf.WriteString(between)
					continue
				}
				assetPath, ok := resolveSandboxedAssetPath(short, pagePath, srcRef)
				if !ok {
					buf.WriteString(raw)
					buf.WriteString(between)
					buf.WriteString(closeRaw)
					continue
				}
				jsRaw, ok := readSandboxedAsset(short, assetPath, openFn)
				if !ok {
					buf.WriteString(raw)
					buf.WriteString(between)
					buf.WriteString(closeRaw)
					continue
				}
				typeAttr, hasType := tokenAttr(tok.Attr, "type")
				isModule := hasType && strings.EqualFold(strings.TrimSpace(typeAttr), "module")
				openTag := "<script>"
				if isModule {
					openTag = `<script type="module">`
				}
				block := openTag + "\n" + escapeInlineJS(jsRaw) + "\n</script>"
				if totalSize+len(block) > maxSandboxedInlineOutputSize {
					buf.WriteString(raw)
					buf.WriteString(between)
					buf.WriteString(closeRaw)
					continue
				}
				assetsInlined++
				totalSize += len(block)
				if _, hasDefer := tokenAttr(tok.Attr, "defer"); !isModule && hasDefer {
					deferredScripts = append(deferredScripts, block)
				} else {
					buf.WriteString(block)
				}
				continue
			}
			buf.WriteString(raw)

		case html.EndTagToken:
			if strings.EqualFold(tok.Data, "body") {
				lastBodyCloseIdx = buf.Len()
			}
			buf.WriteString(raw)

		default:
			buf.WriteString(raw)
		}
	}

	out := buf.String()
	if len(deferredScripts) > 0 {
		joined := strings.Join(deferredScripts, "\n")
		if lastBodyCloseIdx >= 0 && lastBodyCloseIdx <= len(out) {
			out = out[:lastBodyCloseIdx] + joined + "\n" + out[lastBodyCloseIdx:]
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
