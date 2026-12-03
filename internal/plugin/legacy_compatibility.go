package plugin

import (
	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
)

// A compatibility adapter is registered by the host. A ZIP cannot register
// an adapter or pick one by name. New versions can coexist with old versions.
type legacyAdapter struct {
	short, zip, entry string
	requireReviewed   error
	rpc               legacyRPCPolicy
	agent             *legacyAgentAdapter
	transformEntry    func(string) (string, error)
	moduleLoader      func(*Instance) require.SourceLoader
	bindServer        func(*moejs.Runtime, *engine.Object)
	configureNative   func(*Instance) error
	reserveRoute      func(method, pattern string) bool
	pages             map[string]legacyPagePolicy
	addedPages        []models.PluginPage
	assets            map[string]legacyPageAsset
}

type legacyAdapterKey struct{ short, digest string }

type legacyAdapterRegistry struct {
	byRelease map[legacyAdapterKey]*legacyAdapter
	required  map[string]error
}

func newLegacyAdapterRegistry() *legacyAdapterRegistry {
	return &legacyAdapterRegistry{byRelease: make(map[legacyAdapterKey]*legacyAdapter), required: make(map[string]error)}
}

// Registration runs during host initialization before the runtime serves requests.
func (r *legacyAdapterRegistry) register(adapter legacyAdapter) {
	if !validShort(adapter.short) || !validDigest(adapter.zip) || !validDigest(adapter.entry) {
		panic("invalid V1 plugin adapter identity: " + adapter.short)
	}
	key := legacyAdapterKey{adapter.short, adapter.zip}
	if r.byRelease[key] != nil {
		panic("duplicate V1 plugin adapter: " + adapter.short)
	}
	r.byRelease[key] = &adapter
	if adapter.requireReviewed != nil {
		r.required[adapter.short] = adapter.requireReviewed
	}
}

func (r *legacyAdapterRegistry) match(info models.Plugin, digest, receipt string, entry []byte) (*legacyAdapter, error) {
	if info.APIVersion == 2 {
		return nil, nil
	}
	adapter := r.byRelease[legacyAdapterKey{info.Short, digest}]
	if adapter != nil && digest == receipt && scriptSHA256(entry) == adapter.entry {
		return adapter, nil
	}
	return nil, r.required[info.Short]
}

func legacyEntryEdit(edit func(string) string) func(string) (string, error) {
	return func(source string) (string, error) { return edit(source), nil }
}

var legacyCompatibility *legacyAdapterRegistry

func init() {
	registry := newLegacyAdapterRegistry()
	registerLegacyAdapters(registry)
	legacyCompatibility = registry
}
