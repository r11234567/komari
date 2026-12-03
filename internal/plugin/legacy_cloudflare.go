package plugin

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	"github.com/komari-monitor/komari/utils/secureconfig"
)

const legacyCloudflareShort = "cloudflare-ddns"
const legacyCloudflarePath = "/api/plugins/cloudflare-ddns"
const legacyCloudflareConfigPrefix = "cloudflare-ddns:v2\x00"

var legacyCloudflareModuleDigests = map[string]string{
	"lib/cloudflare.js": "87a3a1889a07b8170985b93052f102e51e4e8df3e9ccb1413e1ac8b64dda7088",
	"lib/core.js":       "3bd59643084bae25a90c74ea4a8a3114de81f95162b9d32bd43f2906f802475f",
	"lib/service.js":    "95640f413c910cebb2ffe61cfd3adcaaff3eaf41fa4fcc72717e9f81510b8d1b",
}

var legacyCloudflareEntryEdits = strings.NewReplacer(
	`var csrf = crypto.randomBytes(32).toString("hex");`, "",
	`Object.assign({ csrf }, service.state())`, `service.state()`,
	`          if (req.headers["x-komari-ddns-csrf"] !== csrf) {
            res.statusCode = 403; res.end(JSON.stringify({ error: "页面凭证已失效，请刷新页面" })); return;
          }`, "",
	`var target = path.join(__storageDir__, name);`, `if (name === "config.json") {
        var scoped = server.readScopedDNSConfig();
        return scoped ? JSON.parse(scoped) : fallback;
      }
      var target = path.join(__storageDir__, name);`,
	`var target = path.join(__storageDir__, name), temp`, `if (name === "config.json") {
        server.saveScopedDNSConfig(JSON.stringify(value));
        return;
      }
      var target = path.join(__storageDir__, name), temp`,
)

var legacyCloudflarePageEdits = strings.NewReplacer(
	"Global API Key", "API Token",
	"账户邮箱", "Cloudflare Zone ID",
	`type="email" autocomplete="off" placeholder="you@example.com" maxlength="254"`, `type="text" autocomplete="off" placeholder="32 位 Zone ID" maxlength="32"`,
	"使用Cloudflare Zone ID与 API Token 连接。", "填写 Zone ID，并使用仅对该域具有 DNS 编辑权限的 API Token。",
	"使用账户邮箱与 API Token 连接。", "填写 Zone ID，并使用仅对该域具有 DNS 编辑权限的 API Token。",
)

func (inst *Instance) legacyCloudflareLoader(modulePath string) ([]byte, error) {
	name, data, err := inst.readAuditedModule(modulePath, legacyCloudflareModuleDigests)
	if err != nil {
		return nil, err
	}
	source := string(data)
	switch name {
	case "lib/core.js":
		source = legacyCloudflareCoreSource(source)
	case "lib/service.js":
		source = strings.Replace(source, `await api.request("/zones?per_page=1");`, `await api.request("/zones/" + auth.email);`, 1)
	case "lib/cloudflare.js":
		source = legacyCloudflareProviderSource(source)
	}
	return []byte(source), nil
}

func (inst *Instance) readAuditedModule(modulePath string, digests map[string]string) (string, []byte, error) {
	base, err := filepath.EvalSymlinks(inst.dir)
	if err != nil {
		return "", nil, err
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return "", nil, err
	}
	relative, err := filepath.Rel(base, modulePath)
	if err != nil {
		return "", nil, err
	}
	name := filepath.ToSlash(relative)
	digest, approved := digests[name]
	if !approved {
		return "", nil, require.ModuleFileDoesNotExistError
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return "", nil, err
	}
	defer root.Close()
	data, err := root.ReadFile(name)
	if err != nil || scriptSHA256(data) != digest {
		return "", nil, errors.New("plugin module does not match the audited package")
	}
	return name, data, nil
}

func legacyCloudflareCoreSource(source string) string {
	return strings.NewReplacer(
		`if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) fail("请输入有效的 Cloudflare 邮箱");`,
		`if (!/^[a-f0-9]{32}$/.test(email)) fail("请输入有效的 Cloudflare Zone ID");`,
		`请输入有效的 Global API Key（不是 API Token）`, `请输入有效的 Cloudflare API Token`,
		`更换邮箱时必须同时填写对应的 Global API Key`, `更换 Zone ID 时必须填写对应的 API Token`,
	).Replace(source)
}

func legacyCloudflareProviderSource(source string) string {
	source = strings.NewReplacer(
		`"X-Auth-Email": auth.email, "X-Auth-Key": auth.key`, `"Authorization": "Bearer " + auth.key`,
		`请检查邮箱与 Global API Key`, `请检查 Zone ID 与 API Token`,
		`result.push.apply(result, data.result);`, `result.push.apply(result, data.result.filter(r => r.name === rule.domain && /^[a-f0-9]{32}$/.test(r.id)));`,
	).Replace(source)
	start := strings.Index(source, "  async function zoneFor(name) {")
	end := strings.Index(source, "  async function records(zone, rule) {")
	return source[:start] + `  async function zoneFor(name) {
    if (now() >= zoneCacheExpires) { zoneCache.clear(); zoneCacheExpires = now() + 300000; }
    if (!zoneCache.has(auth.email)) {
      var response = await request("/zones/" + auth.email);
      var zone = response.result || {};
      if (zone.id !== auth.email || zone.status !== "active" || !zone.name) fail("指定的 Cloudflare Zone 不可用", 422);
      zoneCache.set(auth.email, zone.name);
    }
    var root = zoneCache.get(auth.email);
    if (name !== root && !name.endsWith("." + root)) fail("DNS 记录不属于指定的 Cloudflare Zone", 422);
    return auth.email;
  }
` + source[end:]
}

func bindLegacyCloudflareConfig(vm *moejs.Runtime, exports *engine.Object) {
	configFile := filepath.Join(datadir.Resolve(StorageDir), legacyCloudflareShort, "scoped-config.sealed")
	_ = native.Function(vm, exports, "readScopedDNSConfig", func(_ *moejs.Realm, _ moejs.Value, _ []moejs.Value) (moejs.Value, error) {
		encoded, err := os.ReadFile(configFile)
		if errors.Is(err, os.ErrNotExist) {
			return moejs.Undefined(), nil
		}
		if err != nil || len(encoded) > 1<<20 {
			return moejs.Undefined(), errors.New("could not read Cloudflare DDNS configuration")
		}
		plaintext, err := secureconfig.DecryptString(string(encoded))
		data, valid := strings.CutPrefix(plaintext, legacyCloudflareConfigPrefix)
		if err != nil || !valid || !json.Valid([]byte(data)) {
			return moejs.Undefined(), errors.New("could not decrypt Cloudflare DDNS configuration")
		}
		return native.From(vm, data), nil
	})
	_ = native.Function(vm, exports, "saveScopedDNSConfig", func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
		data := native.String(vm, moejs.Arg(args, 0))
		if len(data) > 262144 || !json.Valid([]byte(data)) {
			return moejs.Undefined(), errors.New("invalid Cloudflare DDNS configuration")
		}
		encoded, err := secureconfig.EncryptString(legacyCloudflareConfigPrefix + data)
		if err != nil || atomicPackageFile(configFile, []byte(encoded)) != nil {
			return moejs.Undefined(), errors.New("could not save Cloudflare DDNS configuration")
		}
		return moejs.Undefined(), nil
	})
}

// LegacyCloudflarePageScript replaces the UI labels after verifying the asset.
func LegacyCloudflarePageScript(short, file string) ([]byte, bool) {
	if short != legacyCloudflareShort || file != "web/app.js" {
		return nil, false
	}
	inst, _ := legacyAdminPage(short, "web/index.html")
	if inst == nil {
		return nil, false
	}
	asset, err := OpenAdminPageFile(short, file)
	if err != nil {
		return nil, true
	}
	defer asset.Close()
	data, err := io.ReadAll(io.LimitReader(asset, 512<<10))
	if err != nil || scriptSHA256(data) != "44f1b952af35a09ae03ca93d72acfb5a28524dfe07136d46b4aaaadda2accc07" {
		return nil, true
	}
	source := strings.Replace(string(data), `, "X-Komari-DDNS-CSRF": current.csrf`, "", 1)
	return []byte(legacyCloudflarePageEdits.Replace(source)), true
}
