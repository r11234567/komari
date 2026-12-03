package plugin

import "strings"

var legacyCFDDNSEntryEdits = strings.NewReplacer(
	`return data.result && data.result.length ? data.result[0] : null;`, `
    if (!Array.isArray(data.result)) throw new Error("Invalid Cloudflare record list");
    const normalized = value => String(value || "").toLowerCase().replace(/\.$/, "");
    const matches = data.result.filter(record => normalized(record.name) === normalized(name) && record.type === type);
    if (matches.length > 1) throw new Error("Multiple Cloudflare records match this name and type");
    if (matches.length === 1 && !/^[0-9a-f]{32}$/i.test(matches[0].id)) throw new Error("Invalid Cloudflare record ID");
    return matches[0] || null;`,
	`record.content === ip && record.proxied === payload.proxied`, `record.content === ip && record.proxied === payload.proxied && record.ttl === payload.ttl`,
)
