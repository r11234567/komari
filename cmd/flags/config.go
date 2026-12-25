package flags

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/net/idna"
)

const (
	DatabaseTypeSQLite = "sqlite"
)

var (
	// 数据库配置
	DatabaseType string // 数据库类型：sqlite
	DatabaseFile string // SQLite数据库文件路径
	DataDir      string // 自定义数据根目录（为空时跟随 -d 所在目录或 ./data）

	Listen                           string
	PanelListen                      string
	PanelOrigin                      string
	PublicOrigin                     string
	AllowSharedOriginThemes          bool
	LegacyRemoteCompat               bool
	DiagnosticArchive                string
	DiagnosticNodes                  []string
	DiagnosticReceiptKey             string
	DiagnosticLegacySigningKey       string
	DiagnosticLegacyReceiptPublicKey string
)

func firstNonEmptyTrimmed(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// EffectivePanelListen returns the configured dedicated panel listener address,
// using startup settings first, then the saved dashboard settings.
func EffectivePanelListen() string {
	return effectiveDashboardIsolation().PanelListen
}

// SplitPanelEnabled reports whether dual-listener physical route isolation is enabled.
func SplitPanelEnabled() bool {
	return EffectivePanelListen() != ""
}

// SharedOriginThemesEnabled is an operator opt-in to running installed themes
// with the browser privileges of the management origin.
func SharedOriginThemesEnabled() bool {
	return !SplitPanelEnabled() && (AllowSharedOriginThemes || strings.EqualFold(strings.TrimSpace(os.Getenv("KOMARI_ALLOW_SHARED_ORIGIN_THEMES")), "true"))
}

func LegacyRemoteEnabled() bool {
	return LegacyRemoteCompat || strings.EqualFold(strings.TrimSpace(os.Getenv("KOMARI_LEGACY_REMOTE_COMPAT")), "true")
}

// ControlListenAddr returns the listener address where management and setup
// ceremonies (install guide, legacy upgrade, storage migration) must bind.
func ControlListenAddr() string {
	if SplitPanelEnabled() {
		return EffectivePanelListen()
	}
	return strings.TrimSpace(Listen)
}

// NormalizeOriginConfig validates and canonicalizes an external http(s) origin
// (scheme://host[:port]) without path, query, fragment, or userinfo.
func NormalizeOriginConfig(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", raw, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("origin %q must use http or https scheme", raw)
	}
	if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("origin %q must contain only scheme and host", raw)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("origin %q must not include a path (%q)", raw, parsed.Path)
	}
	return scheme + "://" + strings.ToLower(parsed.Host), nil
}

// EffectivePublicOrigin returns the normalized KOMARI_PUBLIC_ORIGIN if configured.
func EffectivePublicOrigin() string {
	normalized, err := NormalizeOriginConfig(effectiveDashboardIsolation().PublicOrigin)
	if err != nil {
		return ""
	}
	return normalized
}

// EffectivePanelOrigin returns the normalized KOMARI_PANEL_ORIGIN, falling back
// to KOMARI_PUBLIC_ORIGIN only in single-port combined mode.
func EffectivePanelOrigin() string {
	rawPanel := effectiveDashboardIsolation().PanelOrigin
	if rawPanel != "" {
		normalized, err := NormalizeOriginConfig(rawPanel)
		if err != nil {
			return ""
		}
		return normalized
	}
	if !SplitPanelEnabled() {
		return EffectivePublicOrigin()
	}
	return ""
}

// ValidateListenerConfig checks listener addresses and external origins before startup.
func ValidateListenerConfig() error {
	settings := effectiveDashboardIsolation()
	public, err := NormalizeOriginConfig(settings.PublicOrigin)
	if err != nil {
		return fmt.Errorf("public origin: %w", err)
	}
	panel, err := NormalizeOriginConfig(settings.PanelOrigin)
	if err != nil {
		return fmt.Errorf("management origin: %w", err)
	}
	settings.PublicOrigin, settings.PanelOrigin = public, panel
	return validateSplitListeners(settings)
}

func validateSplitListeners(settings DashboardIsolation) error {
	if settings.PanelListen == "" {
		return nil
	}
	if settings.PublicOrigin == "" || settings.PanelOrigin == "" {
		return fmt.Errorf("separate listeners require both public dashboard and management origins")
	}
	publicHost, err := originHostname(settings.PublicOrigin)
	if err != nil {
		return fmt.Errorf("public origin: %w", err)
	}
	panelHost, err := originHostname(settings.PanelOrigin)
	if err != nil {
		return fmt.Errorf("management origin: %w", err)
	}
	if publicHost == panelHost {
		return fmt.Errorf("the public dashboard and management origins must use distinct hostnames for cookie isolation")
	}
	if _, _, err := net.SplitHostPort(settings.PanelListen); err != nil {
		return fmt.Errorf("invalid management listener %q: %w", settings.PanelListen, err)
	}
	if ListenerAddressesOverlap(settings.PanelListen, strings.TrimSpace(Listen)) {
		return fmt.Errorf("management listener (%s) conflicts with the public listener (%s)", settings.PanelListen, Listen)
	}
	return nil
}

func originHostname(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return "", err
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if host == "" {
		return "", fmt.Errorf("empty origin hostname")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	return strings.ToLower(ascii), err
}

func canonicalListenHost(host string) string {
	trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	switch trimmed {
	case "", "0.0.0.0", "::":
		return "*"
	default:
		if ip := net.ParseIP(trimmed); ip != nil {
			if ip.IsUnspecified() {
				return "*"
			}
			return ip.String()
		}
		return trimmed
	}
}

func NormalizeDatabaseType(databaseType string) string {
	databaseType = strings.ToLower(strings.TrimSpace(databaseType))
	if databaseType == "" {
		return DatabaseTypeSQLite
	}
	return databaseType
}

func ApplyDatabaseTypeNormalization() string {
	DatabaseType = NormalizeDatabaseType(DatabaseType)
	return DatabaseType
}

func IsSQLite() bool {
	return NormalizeDatabaseType(DatabaseType) == DatabaseTypeSQLite
}

func SupportedDatabaseTypes() string {
	return DatabaseTypeSQLite
}

// EffectiveDataDir returns the root directory for Komari's persistent runtime
// files (.uploading, .restore-lock, theme, plugin, exports-v2, telemetry, etc.).
// Priority: explicit --data-dir / KOMARI_DATA_DIR, then the directory of a
// custom file-backed -d/--database SQLite path, falling back to "./data".
func EffectiveDataDir() string {
	if dir := firstNonEmptyTrimmed(DataDir, os.Getenv("KOMARI_DATA_DIR")); dir != "" {
		return filepath.Clean(dir)
	}
	if IsSQLite() {
		raw := strings.TrimSpace(DatabaseFile)
		if raw == "" || raw == ":memory:" {
			return "./data"
		}
		if rest, isURI := strings.CutPrefix(raw, "file:"); isURI {
			pathPart, query, hasQuery := strings.Cut(rest, "?")
			if hasQuery {
				if parsed, err := url.ParseQuery(query); err == nil && strings.EqualFold(parsed.Get("mode"), "memory") {
					return "./data"
				}
			}
			unescaped, err := url.PathUnescape(pathPart)
			if err != nil {
				return "./data"
			}
			raw = strings.TrimSpace(unescaped)
			if raw == "" || raw == ":memory:" {
				return "./data"
			}
		}
		dir := filepath.Dir(filepath.Clean(raw))
		if dir == "" || dir == "data" {
			return "./data"
		}
		return dir
	}
	return "./data"
}

// NativePasskeyConfigured selects the native store even if RP settings are incomplete.
func NativePasskeyConfigured() bool {
	return strings.TrimSpace(os.Getenv("KOMARI_PASSKEY_ORIGIN")) != "" ||
		strings.TrimSpace(os.Getenv("KOMARI_PASSKEY_PANEL_ORIGIN")) != "" ||
		strings.TrimSpace(os.Getenv("KOMARI_PASSKEY_RP_ID")) != ""
}
