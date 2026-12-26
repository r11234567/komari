package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/messageSender/outboundhttp"
)

type WebhookSender struct {
	Addition
}

func (w *WebhookSender) Unload() error {
	return nil
}

func (w *WebhookSender) Send(ctx context.Context, notification messageSender.Notification, config map[string]any) error {
	var addition Addition
	if err := messageSender.DecodeConfiguration(config, &addition); err != nil {
		return err
	}
	if addition.URL == "" {
		return fmt.Errorf("webhook URL is not configured")
	}

	method := strings.ToUpper(addition.Method)
	if method == "" {
		method = "GET" // 默认使用 GET
	}

	// 按 JSON 原始键顺序确定性解析自定义头部（大小写冲突键遵循 JSON last-key-wins）。
	customHeaders, err := parseWebhookHeaders(addition.Headers)
	if err != nil {
		return err
	}
	if ct := strings.TrimSpace(customHeaders.Get("Content-Type")); ct != "" {
		addition.ContentType = ct
	}

	var req *http.Request

	switch method {
	case "POST":
		req, err = w.createPOSTRequest(addition, notification.Message, notification.Title)
	case "GET":
		req, err = w.createGETRequest(addition, notification.Message, notification.Title)
	default:
		return fmt.Errorf("unsupported HTTP method: %s", method)
	}

	if err != nil {
		return fmt.Errorf("failed to create request: %v", err)
	}
	if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || req.URL.Hostname() == "" || req.URL.User != nil {
		return fmt.Errorf("webhook requires an HTTP or HTTPS URL without embedded credentials")
	}
	client, err := outboundhttp.NewWebhookClient(30 * time.Second)
	if err != nil {
		return fmt.Errorf("load webhook destination policy: %w", err)
	}

	// 设置自定义头部（跳过空白 Content-Type，确保请求头与 Body 转义判定严格一致）
	for key, values := range customHeaders {
		if len(values) == 0 {
			continue
		}
		if strings.EqualFold(key, "Content-Type") && strings.TrimSpace(values[0]) == "" {
			continue
		}
		req.Header.Set(key, values[0])
	}

	// 设置基本认证
	if addition.Username != "" && addition.Password != "" {
		req.SetBasicAuth(addition.Username, addition.Password)
	}

	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("failed to send webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		const maxErrorBodyBytes = 4 << 10
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return fmt.Errorf("webhook request failed with status %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

func (w *WebhookSender) createPOSTRequest(addition Addition, message, title string) (*http.Request, error) {
	contentType := addition.ContentType
	if contentType == "" {
		contentType = "application/json"
	}

	// 用户自定义模板，按 Content-Type 决定如何替换占位符
	var body string
	switch {
	case isJSONContentType(contentType):
		body = w.replaceTemplateJSON(addition.Body, message, title)
	case isFormURLEncodedContentType(contentType):
		body = w.replaceTemplate(addition.Body, url.QueryEscape(message), url.QueryEscape(title))
	default:
		body = w.replaceTemplate(addition.Body, message, title)
	}

	req, err := http.NewRequest("POST", addition.URL, bytes.NewBufferString(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", contentType)
	return req, nil
}

func (w *WebhookSender) createGETRequest(addition Addition, message, title string) (*http.Request, error) {
	URL := w.replaceTemplate(addition.URL, url.QueryEscape(message), url.QueryEscape(title))
	u, err := url.Parse(URL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %v", err)
	}

	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return nil, err
	}

	return req, nil
}

func Register() error {
	return messageSender.RegisterNotificationChannel("webhook", messageSender.ManagedConfiguration("Webhook", Addition{}), &WebhookSender{})
}

var _ messageSender.NotificationChannel = (*WebhookSender)(nil)

// replaceTemplate 替换模板中的 {{message}} 和 {{title}} 占位符（不做转义）
func (w *WebhookSender) replaceTemplate(template, message, title string) string {
	result := template
	result = strings.ReplaceAll(result, "{{message}}", message)
	result = strings.ReplaceAll(result, "{{title}}", title)
	return result
}

// replaceTemplateJSON 在 JSON 场景下替换占位符，使用 \uXXXX 形式进行转义（尤其换行/控制字符）
func (w *WebhookSender) replaceTemplateJSON(template, message, title string) string {
	result := template
	result = strings.ReplaceAll(result, "{{message}}", jsonUnicodeEscapeString(message))
	result = strings.ReplaceAll(result, "{{title}}", jsonUnicodeEscapeString(title))
	return result
}

// parseWebhookHeaders parses a JSON header object in source key order so
// case-insensitive duplicate keys deterministically resolve last-key-wins.
func parseWebhookHeaders(raw string) (http.Header, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid webhook headers JSON: %w", err)
	}
	if tok == nil {
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, fmt.Errorf("invalid webhook headers JSON: trailing data")
		}
		return nil, nil
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("invalid webhook headers JSON: expected object")
	}
	headers := make(http.Header)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid webhook headers JSON: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("invalid webhook headers JSON: header name must be string")
		}
		var value string
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("invalid webhook headers JSON: %w", err)
		}
		headers.Set(key, value)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid webhook headers JSON: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, fmt.Errorf("invalid webhook headers JSON: expected closing brace")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("invalid webhook headers JSON: trailing data")
	}
	return headers, nil
}

// isJSONContentType 判断是否为 JSON 内容类型
func isJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err == nil {
		return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
	}
	return strings.Contains(strings.ToLower(ct), "application/json")
}

// isFormURLEncodedContentType 判断是否为表单 URL 编码内容类型
func isFormURLEncodedContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err == nil {
		return strings.EqualFold(mediaType, "application/x-www-form-urlencoded")
	}
	return strings.Contains(strings.ToLower(ct), "application/x-www-form-urlencoded")
}

// jsonUnicodeEscapeString 将字符串按 JSON 规则进行转义，并尽量使用 \uXXXX 形式（尤其控制字符、引号和反斜杠）
// 注意：该结果适合放入 JSON 字符串字面量的引号内部。
func jsonUnicodeEscapeString(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\u0022")
		case '\\':
			b.WriteString("\\u005C")
		case '\b':
			b.WriteString("\\u0008")
		case '\f':
			b.WriteString("\\u000C")
		case '\n':
			b.WriteString("\\u000A")
		case '\r':
			b.WriteString("\\u000D")
		case '\t':
			b.WriteString("\\u0009")
		default:
			if r < 0x20 {
				// 其他控制字符
				b.WriteString(fmt.Sprintf("\\u%04X", r))
			} else {
				// 其余字符按原样输出（UTF-8），JSON 允许非 ASCII 字符
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}
