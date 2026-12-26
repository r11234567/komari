package oauth

import (
	"testing"

	"github.com/komari-monitor/komari/web/oauth/factory"
)

// Test function
func TestRegisterAndGetProviderConfigs(t *testing.T) {
	All()
	configs := factory.GetProviderConfigs()
	if len(configs) == 0 {
		t.Error("Expected non-empty provider configs, got empty")
	}
	providers := factory.GetAllOidcProviders()
	if len(providers) == 0 {
		t.Error("Expected non-empty OIDC providers, got empty")
	}
	names := factory.GetAllOidcProviderNames()
	if len(names) == 0 {
		t.Error("Expected non-empty OIDC provider names, got empty")
	}

	provider := providers["github"]
	if provider == nil {
		provider = providers[names[0]]
	}
	cfg := provider.GetConfiguration()
	if cfg == nil {
		t.Errorf("Expected non-nil configuration for %q provider, got nil", provider.GetName())
	}
}

func TestLoadProviderPreservesCurrentProviderOnFailure(t *testing.T) {
	All()
	t.Cleanup(func() { _ = Shutdown() })

	if err := LoadProvider("github", `{}`); err != nil {
		t.Fatalf("initial LoadProvider(github) failed: %v", err)
	}
	original := CurrentProvider()
	if original == nil {
		t.Fatal("expected active provider after initial load")
	}
	_, state := original.GetAuthorizationURL("https://panel.example/api/oauth_callback")
	if state == "" {
		t.Fatal("expected initial provider to issue state")
	}

	// 1. Unknown provider name must not destroy or replace the active provider.
	if err := LoadProvider("nonexistent-provider", `{}`); err == nil {
		t.Fatal("expected error for unknown provider")
	}
	if CurrentProvider() != original {
		t.Fatal("active provider changed after unknown provider failure")
	}

	// 2. Malformed JSON config must not destroy or replace the active provider.
	if err := LoadProvider("github", `{not-valid-json`); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if CurrentProvider() != original {
		t.Fatal("active provider changed after invalid JSON failure")
	}

	// 3. Init() error (e.g. non-HTTPS QQ AggregationURL) must not destroy or replace the active provider.
	if err := LoadProvider("qq", `{"aggregation_url":"http://insecure.example.com"}`); err == nil {
		t.Fatal("expected error when candidate Init() fails")
	}
	if CurrentProvider() != original {
		t.Fatal("active provider changed after Init() failure")
	}
	// Confirm original stateStore was never destroyed.
	if _, nextState := original.GetAuthorizationURL("https://panel.example/api/oauth_callback"); nextState == "" {
		t.Fatal("original provider appears destroyed after failed reloads")
	}

	// ValidateProviderConfig must validate without mutating CurrentProvider().
	if err := ValidateProviderConfig("qq", `{"aggregation_url":"http://insecure.example.com"}`); err == nil {
		t.Fatal("expected ValidateProviderConfig to reject http:// QQ aggregation_url")
	}
	if err := ValidateProviderConfig("qq", `{"aggregation_url":"https://valid.example.com","login_type":"qq"}`); err != nil {
		t.Fatalf("expected ValidateProviderConfig to accept valid HTTPS QQ config, got %v", err)
	}
	if CurrentProvider() != original {
		t.Fatal("ValidateProviderConfig mutated CurrentProvider()")
	}
}
