package plugin

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/komari-monitor/komari/database/models"
)

var errPluginPolicy = errors.New("plugin package is blocked by runtime policy")

// MarketRestriction describes published plugins whose required behavior the
// fork cannot grant. Capability checks still apply to manually uploaded ZIPs.
func MarketRestriction(short string) string {
	switch strings.ToLower(strings.TrimSpace(short)) {
	case "admin-path", "cloudflare-tunnel", "github-proxy", "komari-gfw",
		"komari-otp-login", "komari-passkey", "onebox-bridge", "tailscale-status", "cloudflare-ddns":
		return "blocked"
	case "fix-1-5-0-theme-404":
		return "not_applicable"
	default:
		return ""
	}
}

func checkPluginRuntimePolicy(info models.Plugin) error {
	if IsRetiredPlugin(info.Short) {
		return fmt.Errorf("%w: legacy Passkey plugin is retired; configure native Passkey instead", errPluginPolicy)
	}
	if strings.EqualFold(info.Short, "cloudflare-ddns") {
		return fmt.Errorf("%w: this legacy package requires a Cloudflare Global API Key", errPluginPolicy)
	}
	switch MarketRestriction(info.Short) {
	case "blocked":
		return fmt.Errorf("%w: plugin requires a protected host or control-plane capability", errPluginPolicy)
	case "not_applicable":
		return fmt.Errorf("%w: historical theme patch does not apply to this fork", errPluginPolicy)
	}
	if info.Permissions.AllowExec || info.Permissions.AllowListen || info.Permissions.AllowAllFileAccess {
		return fmt.Errorf("%w: host execution, listener sockets and unrestricted file access are prohibited for plugins", errPluginPolicy)
	}
	return nil
}

// Denied entry fingerprints identify reviewed archives even when repacked
// with another name. A fingerprint never enables a compatibility capability.
var deniedPluginEntries = map[string]string{
	"373347c94f13d49ab5284b278a9b11d7026516b1613170519b691b5d771c6230": "admin-path",
	"f095a3c2b8e80bad7ccd101fadb37637c5c0b2e1386f59da5803c7c6ddd0a978": "cloudflare-tunnel",
	"4708705516f24356950056bb423e148219b1ed265c1bfec97e85652a559f687a": "github-proxy",
	"e01d6ccec95387de3c5fdbfd4b2ed4ba988b21badbfa058e803f174d5ca9360e": "komari-gfw",
	"477ebe503514524d99175a674bf0c01afb05ec029c883d1f2d18608994f744e8": "komari-otp-login",
	"8753fee90c52156c016072c46b10c53ffc3c453eb468607103f3c66999f240a9": "komari-passkey",
	"57568b90e4547099582ca6c41a33d4f58d9064ef33fea0ede0529ca63a8ca8d9": "onebox-bridge",
	"68f27f2165722778b22937a0bd49d7e5ddead8caa8900f050070e860c0fbc635": "tailscale-status",
	"f306c6f7309e813fae72e22d36dcc447c38cd43c0f71d331d44ba7376592e8f7": "fix-1-5-0-theme-404",
	"02d241d7a41799d287ab6dff42f13e3d078483f29e903891b8715ca0dc1478d4": "cloudflare-ddns",
}

func checkPluginEntryPolicy(digest string) error {
	if blocked := deniedPluginEntries[digest]; blocked != "" {
		return fmt.Errorf("%w: plugin entry matches %s", errPluginPolicy, blocked)
	}
	return nil
}

func checkArchiveEntryPolicy(files []*zip.File, entryPoint string) error {
	for _, file := range files {
		if filepath.Clean(file.Name) != filepath.Clean(entryPoint) || !file.Mode().IsRegular() {
			continue
		}
		reader, err := file.Open()
		if err != nil {
			return err
		}
		hash := sha256.New()
		length, copyErr := io.Copy(hash, io.LimitReader(reader, maxPluginFileSize+1))
		if err := errors.Join(copyErr, reader.Close()); err != nil {
			return err
		}
		if length > maxPluginFileSize {
			return errors.New("plugin entry exceeds file size limit")
		}
		return checkPluginEntryPolicy(hex.EncodeToString(hash.Sum(nil)))
	}
	return errors.New("plugin entry must be a regular file")
}
