package security

import (
	"bytes"
	"io"
	"maps"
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

type cssImportDirective struct {
	start int
	end   int
	ref   string
	media string
}

func isCSSIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b >= 0x80
}

func parseCSSImportClause(clause string) (ref, media string, ok bool) {
	s := strings.TrimSpace(clause)
	if s == "" {
		return "", "", false
	}
	lower := strings.ToLower(s)
	var rest string
	switch {
	case strings.HasPrefix(lower, "url("):
		innerIdx := 4
		for innerIdx < len(s) && (s[innerIdx] == ' ' || s[innerIdx] == '\t' || s[innerIdx] == '\r' || s[innerIdx] == '\n') {
			innerIdx++
		}
		if innerIdx >= len(s) {
			return "", "", false
		}
		if s[innerIdx] == '"' || s[innerIdx] == '\'' {
			q := s[innerIdx]
			j := innerIdx + 1
			for j < len(s) {
				if s[j] == '\\' && j+1 < len(s) {
					j += 2
					continue
				}
				if s[j] == q {
					break
				}
				j++
			}
			if j >= len(s) {
				return "", "", false
			}
			ref = s[innerIdx+1 : j]
			closeIdx := strings.IndexByte(s[j+1:], ')')
			if closeIdx < 0 {
				return "", "", false
			}
			rest = strings.TrimSpace(s[j+1+closeIdx+1:])
		} else {
			closeIdx := strings.IndexByte(s[innerIdx:], ')')
			if closeIdx < 0 {
				return "", "", false
			}
			ref = strings.TrimSpace(s[innerIdx : innerIdx+closeIdx])
			rest = strings.TrimSpace(s[innerIdx+closeIdx+1:])
		}
	case s[0] == '"' || s[0] == '\'':
		q := s[0]
		j := 1
		for j < len(s) {
			if s[j] == '\\' && j+1 < len(s) {
				j += 2
				continue
			}
			if s[j] == q {
				break
			}
			j++
		}
		if j >= len(s) {
			return "", "", false
		}
		ref = s[1:j]
		rest = strings.TrimSpace(s[j+1:])
	default:
		return "", "", false
	}
	if rest != "" {
		lowerRest := strings.ToLower(rest)
		if strings.HasPrefix(lowerRest, "layer") || strings.HasPrefix(lowerRest, "supports(") {
			return "", "", false
		}
	}
	return ref, rest, true
}

func scanCSSImports(src string) []cssImportDirective {
	var imports []cssImportDirective
	for i := 0; i < len(src); {
		if src[i] == '/' && i+1 < len(src) && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		if src[i] == '"' || src[i] == '\'' {
			q := src[i]
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				if src[i] == q {
					i++
					break
				}
				i++
			}
			continue
		}
		if src[i] == '@' && i+7 <= len(src) && strings.EqualFold(src[i:i+7], "@import") &&
			(i == 0 || !isCSSIdentByte(src[i-1])) &&
			(i+7 < len(src) && (src[i+7] == ' ' || src[i+7] == '\t' || src[i+7] == '\r' || src[i+7] == '\n' || src[i+7] == '"' || src[i+7] == '\'')) {
			j := i + 7
			parenDepth := 0
			semi := -1
			for j < len(src) {
				if src[j] == '/' && j+1 < len(src) && src[j+1] == '*' {
					end := strings.Index(src[j+2:], "*/")
					if end < 0 {
						j = len(src)
						break
					}
					j += 2 + end + 2
					continue
				}
				if src[j] == '"' || src[j] == '\'' {
					q := src[j]
					j++
					for j < len(src) {
						if src[j] == '\\' && j+1 < len(src) {
							j += 2
							continue
						}
						if src[j] == q {
							j++
							break
						}
						j++
					}
					continue
				}
				if src[j] == '(' {
					parenDepth++
				} else if src[j] == ')' && parenDepth > 0 {
					parenDepth--
				} else if src[j] == ';' && parenDepth == 0 {
					semi = j
					break
				} else if src[j] == '{' && parenDepth == 0 {
					break
				}
				j++
			}
			if semi > i {
				if ref, media, ok := parseCSSImportClause(src[i+7 : semi]); ok {
					imports = append(imports, cssImportDirective{
						start: i,
						end:   semi + 1,
						ref:   ref,
						media: media,
					})
				}
				i = semi + 1
				continue
			}
		}
		i++
	}
	return imports
}

// inlineCSSImports resolves local @import directives while skipping comments and strings
// and enforcing a strict single-counted maxBodyBytes cap without mutating outer state on overflow.
func inlineCSSImports(short, cssPath string, css []byte, openFn func(short, name string) (*os.File, error), depth int, visited map[string]bool, assetsInlined *int, maxBodyBytes int) string {
	src := string(css)
	if depth >= maxSandboxedCSSImportDepth {
		return src
	}
	directives := scanCSSImports(src)
	if len(directives) == 0 {
		return src
	}
	var buf strings.Builder
	last := 0
	runningLen := len(src)
	for _, dir := range directives {
		buf.WriteString(src[last:dir.start])
		fullRule := src[dir.start:dir.end]
		replaced := false
		if *assetsInlined < maxSandboxedInlineAssets {
			if assetPath, ok := resolveSandboxedAssetPath(short, cssPath, dir.ref); ok && !visited[assetPath] {
				if importedRaw, ok := readSandboxedAsset(short, assetPath, openFn); ok {
					wrapperOverhead := 0
					if dir.media != "" {
						wrapperOverhead = len("@media ") + len(dir.media) + len(" {\n\n}")
					}
					if runningLen-len(fullRule)+len(importedRaw)+wrapperOverhead <= maxBodyBytes {
						visited[assetPath] = true
						*assetsInlined++
						subBudget := maxBodyBytes - (runningLen - len(fullRule) + wrapperOverhead)
						expanded := inlineCSSImports(short, assetPath, importedRaw, openFn, depth+1, visited, assetsInlined, subBudget)
						piece := expanded
						if dir.media != "" {
							piece = "@media " + dir.media + " {\n" + expanded + "\n}"
						}
						if runningLen-len(fullRule)+len(piece) <= maxBodyBytes {
							runningLen += len(piece) - len(fullRule)
							buf.WriteString(piece)
							replaced = true
						} else {
							delete(visited, assetPath)
							*assetsInlined--
						}
					}
				}
			}
		}
		if !replaced {
			buf.WriteString(fullRule)
		}
		last = dir.end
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
							stagedVisited := maps.Clone(visitedCSS)
							stagedVisited[assetPath] = true
							stagedAssets := assetsInlined + 1
							maxBodyBytes := maxSandboxedInlineOutputSize - totalSize - len("<style>\n\n</style>")
							if maxBodyBytes > 0 && len(cssRaw) <= maxBodyBytes {
								expanded := inlineCSSImports(short, assetPath, cssRaw, openFn, 0, stagedVisited, &stagedAssets, maxBodyBytes)
								block := "<style>\n" + escapeInlineCSS([]byte(expanded)) + "\n</style>"
								if stagedAssets <= maxSandboxedInlineAssets && totalSize+len(block) <= maxSandboxedInlineOutputSize {
									visitedCSS = stagedVisited
									assetsInlined = stagedAssets
									totalSize += len(block)
									buf.WriteString(block)
									continue
								}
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
	c.Header("X-Frame-Options", "SAMEORIGIN")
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
