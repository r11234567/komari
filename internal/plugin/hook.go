package plugin

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"

	"github.com/komari-monitor/komari/pkg/jsruntime/httpbody"
)

// hookKind identifies the HTTP hook phase.
type hookKind string

const (
	hookRequest  hookKind = "request"
	hookResponse hookKind = "response"
)

// hookEntry is one registered JavaScript hook.
type hookEntry struct {
	short     string
	kind      hookKind
	handler   pluginHookCallback
	ctx       context.Context
	matcher   *hookMatcher // nil matches every request
	bodyLimit int64        // plugin-declared maxHTTPBodyBytes (0 = default)
}

// hookMatcher optionally restricts a hook to matching requests. A nil
// matcher matches every request.
type hookMatcher struct {
	method string // optional HTTP method; "" matches any
	path   string // cleaned request path, lowercase
	prefix bool   // subtree match when the pattern ended with "*"
}

// parseHookMatcher parses a server.hook path filter: "POST /api/foo",
// "/api/foo" or "/api/foo/*". The optional leading HTTP method restricts the
// hook to one request method; a trailing "*" matches the path and its whole
// subtree; any other pattern is an exact path match.
func parseHookMatcher(pattern string) (*hookMatcher, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil, errors.New("hook path must not be empty")
	}
	m := &hookMatcher{}
	if method, rest, ok := strings.Cut(pattern, " "); ok {
		method = strings.ToUpper(strings.TrimSpace(method))
		if isHTTPMethod(method) {
			m.method = method
			pattern = strings.TrimSpace(rest)
		}
	}
	if !strings.HasPrefix(pattern, "/") {
		return nil, fmt.Errorf("hook path %q must start with /", pattern)
	}
	if strings.HasSuffix(pattern, "*") {
		m.prefix = true
		pattern = strings.TrimSuffix(pattern, "*")
	}
	pattern = strings.TrimRight(pattern, "/")
	if pattern == "" {
		if m.prefix {
			return m, nil // "/*" matches every path
		}
		return nil, fmt.Errorf("hook path %q is invalid", pattern)
	}
	if !filepath.IsLocal(strings.TrimPrefix(pattern, "/")) {
		return nil, fmt.Errorf("hook path %q contains invalid segments", pattern)
	}
	m.path = strings.ToLower(pattern)
	return m, nil
}

// matchesPath reports whether a request path matches the filter. A nil
// matcher matches everything.
func (m *hookMatcher) matchesPath(path string) bool {
	if m == nil {
		return true
	}
	if path == "" {
		path = "/"
	}
	path = strings.ToLower(path)
	if m.prefix {
		return path == m.path || strings.HasPrefix(path, m.path+"/")
	}
	return path == m.path
}

// matches reports whether the request matches the filter. A nil matcher
// matches everything.
func (m *hookMatcher) matches(r *http.Request) bool {
	if m == nil {
		return true
	}
	if m.method != "" && r.Method != m.method {
		return false
	}
	return m.matchesPath(r.URL.Path)
}

// isHTTPMethod reports whether s is a known HTTP request method.
func isHTTPMethod(s string) bool {
	switch s {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

// matches reports whether the hook applies to the request: no matcher, or a
// matching filter.
func (h *hookEntry) matches(r *http.Request) bool {
	return h.matcher == nil || h.matcher.matches(r)
}

// filterHooks returns the hooks matching the request without mutating hooks.
func filterHooks(hooks []*hookEntry, r *http.Request) []*hookEntry {
	if len(hooks) == 0 {
		return nil
	}
	allMatch := true
	for _, hook := range hooks {
		if !hook.matches(r) {
			allMatch = false
			break
		}
	}
	if allMatch {
		return hooks
	}
	kept := make([]*hookEntry, 0, len(hooks))
	for _, hook := range hooks {
		if hook.matches(r) {
			kept = append(kept, hook)
		}
	}
	return kept
}

// maxHookBodyLimit returns the body read limit for the request hooks that
// will run: the largest plugin-declared maxHTTPBodyBytes, or the default
// when no hook declares a limit.
func maxHookBodyLimit(hooks []*hookEntry) int64 {
	var limit int64
	for _, hook := range hooks {
		if hook.bodyLimit > limit {
			limit = hook.bodyLimit
		}
	}
	if limit < 1 {
		return defaultMaxHTTPBodyBytes
	}
	return limit
}

// filterAllowedHooks removes hooks belonging to plugins not permitted on path.
func filterAllowedHooks(hooks []*hookEntry, path string) []*hookEntry {
	if len(hooks) == 0 {
		return nil
	}
	out := make([]*hookEntry, 0, len(hooks))
	for _, h := range hooks {
		if pluginAllowedOnPath(path, h.short) {
			out = append(out, h)
		}
	}
	return out
}

// wrapHandler installs the hook chain around the application handler. WebSocket
// upgrades pass through untouched because the response cannot be buffered.
// Hooks with a path/method filter only run for matching requests; unfiltered
// requests skip both the hook chain and its body buffering.
func (m *Manager) wrapHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUpgradeRequest(r) || protectedWorkspacePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		reqHooks := filterAllowedHooks(filterHooks(m.hooksOf(hookRequest), r), r.URL.Path)
		var respHooks []*hookEntry
		if !isPublicPluginPagePath(r.URL.Path) {
			respHooks = filterAllowedHooks(filterHooks(m.hooksOf(hookResponse), r), r.URL.Path)
		}
		if len(reqHooks) == 0 && len(respHooks) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		req := r
		if len(reqHooks) > 0 {
			body, err := httpbody.ReadAll(r.Body, maxHookBodyLimit(reqHooks))
			if err != nil {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			for _, hook := range reqHooks {
				body, err = m.runRequestHook(req, body, hook)
				if err != nil {
					m.logHookError(hook, err)
					http.Error(w, "plugin request hook failed", http.StatusInternalServerError)
					return
				}
			}
			if protectedWorkspacePath(req.URL.Path) {
				http.Error(w, "plugin hooks cannot redirect into the workspace", http.StatusForbidden)
				return
			}
			req = requestWithBody(req, body)
		}

		if len(respHooks) == 0 {
			next.ServeHTTP(w, req)
			return
		}
		bw := newBufferedResponseWriter(w)
		next.ServeHTTP(bw, req)
		for _, hook := range respHooks {
			if err := m.runResponseHook(req, bw, hook); err != nil {
				m.logHookError(hook, err)
			}
		}
		bw.flushTo(w)
	})
}

// runRequestHook applies only changes returned by a completed callback.
func (m *Manager) runRequestHook(r *http.Request, body []byte, h *hookEntry) ([]byte, error) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()
	changes, err := h.handler(ctx, hookInvocation{
		Request: hookRequestValues(r, body, sanitizedPluginHeaders(r.Header, false)),
	})
	if err != nil {
		return body, err
	}
	if method := strings.ToUpper(strings.TrimSpace(changes.Method)); method != "" {
		r.Method = method
	}
	if raw := strings.TrimSpace(changes.URL); raw != "" {
		if parsed, err := url.Parse(raw); err == nil {
			r.URL = parsed
			r.RequestURI = raw
		}
	}
	if headers := changes.Headers; headers != nil {
		for name := range headers {
			if isRestrictedHookMutationHeader(name) {
				delete(headers, name)
			}
		}
		for name, values := range r.Header {
			if isRestrictedHookMutationHeader(name) {
				headers[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
			}
		}
		r.Header = headers
	}
	if changes.Body != nil {
		body = []byte(*changes.Body)
	}
	return body, nil
}

func (m *Manager) runResponseHook(r *http.Request, bw *bufferedResponseWriter, h *hookEntry) error {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()
	status, headers, body := bw.status(), bw.Header().Clone(), bw.bodyBytes()
	changes, err := h.handler(ctx, hookInvocation{
		Request:  hookRequestValues(r, nil, sanitizedPluginHeaders(r.Header, false)),
		Response: map[string]any{"statusCode": status, "statusMessage": "", "headers": headerToMap(headers), "body": string(body)},
	})
	if err != nil {
		return err
	}
	if changes.Status != nil {
		if *changes.Status < 100 || *changes.Status > 599 {
			return fmt.Errorf("invalid plugin response status %d", *changes.Status)
		}
		status = *changes.Status
	}
	if changes.Headers != nil {
		origHeaders := headers.Clone()
		for name := range changes.Headers {
			if isImmutableResponseSecurityHeader(name) {
				delete(changes.Headers, name)
			}
		}
		for name, values := range origHeaders {
			if isImmutableResponseSecurityHeader(name) {
				changes.Headers[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
			}
		}
		headers = changes.Headers
	}
	if changes.Body != nil {
		body = []byte(*changes.Body)
	}
	stripReservedSetCookies(headers)
	bw.apply(status, headers, body)
	if bw.passedThrough() {
		_, _ = m.logStore(h.short).Write([]byte(
			fmt.Sprintf("[plugin] response exceeded the %d-byte hook buffer limit and was sent to the client unmodified\n", maxHookBufferBytes)))
	}
	return nil
}

func (m *Manager) logHookError(h *hookEntry, err error) {
	_, _ = m.logStore(h.short).Write([]byte("[plugin] hook error: " + err.Error() + "\n"))
}

func hookRequestValues(r *http.Request, body []byte, headers http.Header) map[string]any {
	query := make(map[string]string, len(r.URL.Query()))
	for name, values := range r.URL.Query() {
		query[name] = strings.Join(values, ",")
	}
	return map[string]any{
		"method":  r.Method,
		"url":     r.URL.RequestURI(),
		"headers": headerToMap(headers),
		"query":   query,
		"body":    string(body),
		"context": map[string]any{"remote_ip": remoteIP(r), "user_agent": r.Header.Get("User-Agent")},
	}
}

func requestWithBody(r *http.Request, body []byte) *http.Request {
	clone := r.Clone(r.Context())
	clone.Body = io.NopCloser(bytes.NewReader(body))
	clone.ContentLength = int64(len(body))
	return clone
}

func normalizeHeader(raw map[string]any) http.Header {
	header := make(http.Header, len(raw))
	for name, value := range raw {
		switch values := value.(type) {
		case string:
			header.Set(name, values)
		case []any:
			for _, item := range values {
				header.Add(name, fmt.Sprint(item))
			}
		case []string:
			for _, item := range values {
				header.Add(name, item)
			}
		default:
			header.Set(name, fmt.Sprint(value))
		}
	}
	return header
}

func headerToMap(header http.Header) map[string]any {
	out := make(map[string]any, len(header))
	for name, values := range header {
		if len(values) == 1 {
			out[strings.ToLower(name)] = values[0]
		} else {
			out[strings.ToLower(name)] = values
		}
	}
	return out
}

// isUpgradeRequest reports whether r is a genuine protocol-upgrade request:
// both Connection: upgrade and an Upgrade header must be present (RFC 9110 §7.8).
func isUpgradeRequest(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// bufferedResponseWriter captures status/headers/body so response hooks can
// modify them before the real writer receives the final bytes.
//
// Streaming responses (SSE / MJPEG / chunked feeds) must not be buffered:
// their handlers never return, so buffering would hold the client empty
// forever and grow memory without bound. The first Flush() switches the
// writer to passthrough mode: buffered status/headers/body are forwarded to
// the real writer immediately, every later Write/WriteHeader goes straight
// through, and the response hooks can no longer rewrite the stream.
type bufferedResponseWriter struct {
	mu          sync.Mutex
	header      http.Header
	statusCode  int
	body        bytes.Buffer
	wroteHeader bool
	streaming   bool // switched to passthrough after the first Flush()
	forwarded   bool // status/headers already sent to the underlying writer
	hijacked    bool
	limit       int  // maximum buffered body bytes before passthrough
	passthrough bool // buffering abandoned because the body exceeded limit
	underlying  http.ResponseWriter
}

func newBufferedResponseWriter(w http.ResponseWriter) *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header), limit: maxHookBufferBytes, underlying: w}
}

func (b *bufferedResponseWriter) passedThrough() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.passthrough
}

func (b *bufferedResponseWriter) Header() http.Header { return b.header }

func (b *bufferedResponseWriter) WriteHeader(code int) {
	b.mu.Lock()
	if b.streaming {
		if b.forwarded || b.hijacked {
			b.mu.Unlock()
			return
		}
		b.forwarded = true
		status, header := code, b.header.Clone()
		b.mu.Unlock()
		b.writeThrough(status, header)
		return
	}
	if !b.wroteHeader {
		b.statusCode = code
		b.wroteHeader = true
	}
	b.mu.Unlock()
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.streaming {
		b.mu.Unlock()
		return b.underlying.Write(p)
	}
	if !b.wroteHeader {
		b.statusCode = http.StatusOK
		b.wroteHeader = true
	}
	if b.body.Len()+len(p) > b.limit {
		// Response is too large to rewrite: switch to passthrough mode and
		// forward status/headers and the buffered body to the real writer
		// immediately. Response hooks can no longer modify this response.
		status, header, buffered := b.statusCode, b.header.Clone(), b.body.Bytes()
		b.streaming = true
		b.forwarded = true
		b.passthrough = true
		b.mu.Unlock()
		b.writeThrough(status, header)
		_, _ = b.underlying.Write(buffered)
		_, _ = b.underlying.Write(p)
		return len(p), nil
	}
	_, err := b.body.Write(p)
	b.mu.Unlock()
	return len(p), err
}

func (b *bufferedResponseWriter) status() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.wroteHeader {
		return http.StatusOK
	}
	return b.statusCode
}

func (b *bufferedResponseWriter) bodyBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.body.Bytes()...)
}

func (b *bufferedResponseWriter) apply(status int, header http.Header, body []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.streaming {
		return // already streamed to the client; hooks cannot rewrite it
	}
	bodyChanged := !bytes.Equal(body, b.body.Bytes())
	b.statusCode = status
	b.wroteHeader = true
	b.header = header
	b.body.Reset()
	_, _ = b.body.Write(body)
	if bodyChanged {
		// The rewritten body differs from the original response; a
		// Content-Length copied from it is now stale and would truncate or
		// hang the client. Drop it so Go recomputes the length (or falls
		// back to chunked encoding).
		b.header.Del("Content-Length")
	}
}

func (b *bufferedResponseWriter) flushTo(w http.ResponseWriter) {
	b.mu.Lock()
	if b.streaming || b.hijacked {
		b.mu.Unlock()
		return // passthrough already forwarded everything
	}
	status, body, header := b.statusCode, append([]byte(nil), b.body.Bytes()...), b.header.Clone()
	b.mu.Unlock()
	for name, values := range header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (b *bufferedResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	b.mu.Lock()
	b.hijacked = true
	b.mu.Unlock()
	hijacker, ok := b.underlying.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("plugin response buffer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (b *bufferedResponseWriter) Flush() {
	b.mu.Lock()
	if !b.streaming {
		// First Flush: switch to passthrough mode and forward the buffered
		// response to the real writer immediately.
		b.streaming = true
		status, body, header := b.statusCode, append([]byte(nil), b.body.Bytes()...), b.header.Clone()
		b.mu.Unlock()
		b.writeThrough(status, header)
		_, _ = b.underlying.Write(body)
	} else {
		b.mu.Unlock()
	}
	if flusher, ok := b.underlying.(http.Flusher); ok {
		flusher.Flush()
	}
}

// writeThrough forwards status and headers to the underlying writer once.
func (b *bufferedResponseWriter) writeThrough(status int, header http.Header) {
	for name, values := range header {
		for _, value := range values {
			b.underlying.Header().Add(name, value)
		}
	}
	b.underlying.WriteHeader(status)
}

func (b *bufferedResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	if !b.wroteHeader {
		b.WriteHeader(http.StatusOK)
	}
	return io.Copy(b, r)
}

func (b *bufferedResponseWriter) CloseNotify() <-chan bool {
	if notifier, ok := b.underlying.(interface{ CloseNotify() <-chan bool }); ok {
		return notifier.CloseNotify()
	}
	return nil
}

var (
	_ http.ResponseWriter = (*bufferedResponseWriter)(nil)
	_ http.Hijacker       = (*bufferedResponseWriter)(nil)
	_ http.Flusher        = (*bufferedResponseWriter)(nil)
)
