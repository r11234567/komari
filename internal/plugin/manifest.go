package plugin

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/r11234567/komari-proto/pluginjob"
)

// urlSchemeRE matches a leading URL scheme such as "http:" or "javascript:",
// mirroring the theme redirect validation.
var urlSchemeRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+\-.]*:`)

// readManifest loads and validates the manifest of an installed plugin.
func readManifest(short string) (models.Plugin, error) {
	var info models.Plugin
	if !validShort(short) {
		return info, fmt.Errorf("invalid plugin short %q", short)
	}
	root, err := os.OpenRoot(datadir.Resolve(DataDir))
	if err != nil {
		return info, fmt.Errorf("open plugin directory: %w", err)
	}
	defer root.Close()
	data, err := root.ReadFile(filepath.Join(short, manifestFile))
	if err != nil {
		return info, fmt.Errorf("read plugin manifest: %w", err)
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return info, fmt.Errorf("parse plugin manifest: %w", err)
	}
	if err := validateManifest(&info); err != nil {
		return info, err
	}
	return info, nil
}

// validateManifest checks the fields the server relies on and fills in
// defaults.
func validateManifest(info *models.Plugin) error {
	switch info.APIVersion {
	case 0, 1:
		if len(info.AgentTasks) != 0 || len(info.AgentExports) != 0 {
			return fmt.Errorf("agentTasks requires apiVersion 2")
		}
	case 2:
		tasks, err := manifestPluginTasks(info.AgentTasks)
		if err != nil {
			return err
		}
		wantsExports := slices.ContainsFunc(tasks, func(task pluginjob.Task) bool { return task.Name == "export.read" })
		canConsumeExports := wantsExports || slices.ContainsFunc(tasks, func(task pluginjob.Task) bool {
			return task.Name == "sandbox.exec" || task.Name == "sandbox.execNet"
		})
		if (wantsExports && len(info.AgentExports) == 0) || (len(info.AgentExports) > 0 && !canConsumeExports) || len(info.AgentExports) > 32 {
			return fmt.Errorf("export.read requires an explicit list of export names")
		}
		seen := make(map[string]bool, len(info.AgentExports))
		for _, name := range info.AgentExports {
			if !pluginjob.ValidExportName(name) || seen[name] {
				return fmt.Errorf("invalid or duplicate Agent export name")
			}
			seen[name] = true
		}
		if info.Permissions.AllowSystemRPC || info.Permissions.AllowHooks || info.Permissions.AllowHTMLInject {
			return fmt.Errorf("V2 plugins cannot declare legacy system RPC, hooks or HTML injection")
		}
	default:
		return fmt.Errorf("unsupported plugin API version %d", info.APIVersion)
	}
	if info.Short == "" {
		return fmt.Errorf("plugin short is required")
	}
	if !validShort(info.Short) {
		return fmt.Errorf("plugin short %q is invalid: only letters, digits, '_' and '-' are allowed", info.Short)
	}
	if !localizedText(info.Name) {
		return fmt.Errorf("plugin name is required")
	}
	if info.Entry == "" {
		info.Entry = defaultEntry
	}
	if !filepath.IsLocal(info.Entry) {
		return fmt.Errorf("plugin entry %q must be a relative path inside the plugin directory", info.Entry)
	}
	if info.APIVersion != 2 && strings.HasPrefix(info.Icon, "https://") {
		if icon, err := url.Parse(info.Icon); err == nil && icon.Hostname() != "" && icon.User == nil {
			// V1 catalogs may ship remote artwork. Use the default local icon.
			info.Icon = ""
		}
	}
	if info.Icon != "" && (!filepath.IsLocal(info.Icon) || urlSchemeRE.MatchString(info.Icon)) {
		return fmt.Errorf("plugin icon %q must be a relative path inside the plugin directory", info.Icon)
	}
	for i := range info.Pages {
		if err := validatePage(&info.Pages[i]); err != nil {
			return err
		}
	}
	return nil
}

func manifestPluginTasks(names []string) ([]pluginjob.Task, error) {
	tasks := make([]pluginjob.Task, 0, len(names))
	seen := make(map[pluginjob.TaskKey]bool, len(names))
	for _, declaration := range names {
		name, rawVersion, explicit := strings.Cut(declaration, "@")
		version := uint64(1)
		if explicit {
			var err error
			version, err = strconv.ParseUint(rawVersion, 10, 32)
			if err != nil || strconv.FormatUint(version, 10) != rawVersion {
				return nil, fmt.Errorf("invalid Agent task version in %q", declaration)
			}
		}
		key := pluginjob.TaskKey{Name: name, Version: uint32(version)}
		task, ok := pluginjob.ByKey(key)
		if !ok || seen[key] {
			return nil, fmt.Errorf("unsupported or duplicate Agent task %q", declaration)
		}
		seen[key] = true
		tasks = append(tasks, task)
	}
	return tasks, nil
}

// validatePage checks one declared plugin page. Type and visibility default
// to iframe/admin so existing manifests keep their behavior.
func validatePage(page *models.PluginPage) error {
	if page.Type == "" {
		page.Type = models.PageTypeIframe
	}
	if page.Visibility == "" {
		page.Visibility = models.PageVisibilityAdmin
	}
	switch page.Visibility {
	case models.PageVisibilityAdmin, models.PageVisibilityPublic:
	default:
		return fmt.Errorf("plugin page visibility %q is invalid: use \"admin\" or \"public\"", page.Visibility)
	}
	if page.Icon != "" && !filepath.IsLocal(page.Icon) {
		return fmt.Errorf("plugin page icon %q must be a relative path inside the plugin directory", page.Icon)
	}
	switch page.Type {
	case models.PageTypeIframe:
		if page.File == "" || !filepath.IsLocal(page.File) {
			return fmt.Errorf("plugin iframe page requires a relative file path inside the plugin directory")
		}
	case models.PageTypeRedirect:
		if page.URL == "" || !isSafeInternalPath(page.URL) {
			return fmt.Errorf("plugin redirect page requires an internal site path starting with /")
		}
	default:
		return fmt.Errorf("plugin page type %q is invalid: use \"iframe\" or \"redirect\"", page.Type)
	}
	if !localizedText(page.Title) {
		return fmt.Errorf("plugin page %q requires a title", page.Title)
	}
	return nil
}

// isSafeInternalPath mirrors the theme redirect rule: only same-origin
// relative paths are allowed, no scheme, no backslashes, no traversal.
func isSafeInternalPath(target string) bool {
	target = strings.TrimSpace(target)
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return false
	}
	if strings.Contains(target, "\\") || urlSchemeRE.MatchString(target) {
		return false
	}
	for _, segment := range strings.Split(target, "/") {
		if segment == ".." {
			return false
		}
	}
	return true
}

// localizedText reports whether v is a usable name/description/author value:
// a non-empty string, or an i18n object with at least one non-empty value.
func localizedText(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(t) != ""
	case map[string]any:
		for _, value := range t {
			if s, ok := value.(string); ok && strings.TrimSpace(s) != "" {
				return true
			}
		}
		return false
	default:
		return false
	}
}
