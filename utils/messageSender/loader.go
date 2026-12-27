package messageSender

import (
	"encoding/json"
	"fmt"

	"github.com/komari-monitor/komari/utils/messageSender/factory"
)

// ValidateProviderConfig validates that addition is a non-null JSON object and,
// for legacy factory-backed providers, verifies config decoding and Init().
func ValidateProviderConfig(name string, addition string) error {
	var raw map[string]any
	if err := json.Unmarshal([]byte(addition), &raw); err != nil || raw == nil {
		if err != nil {
			return fmt.Errorf("invalid configuration JSON for provider %s: %w", name, err)
		}
		return fmt.Errorf("configuration for provider %s must be a JSON object", name)
	}
	if NotificationChannelRegistered(name) {
		return nil
	}
	constructor, exists := factory.GetConstructor(name)
	if !exists {
		return fmt.Errorf("message sender provider not found: %s", name)
	}
	provider := constructor()
	if err := json.Unmarshal([]byte(addition), provider.GetConfiguration()); err != nil {
		return fmt.Errorf("failed to load config for provider %s: %w", name, err)
	}
	if err := provider.Init(); err != nil {
		_ = provider.Destroy()
		return fmt.Errorf("failed to init provider %s: %w", name, err)
	}
	_ = provider.Destroy()
	return nil
}

func LoadProvider(name string, addition string) error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	mu.Lock()
	prev, err := loadProviderFromAdditionLocked(name, addition)
	mu.Unlock()
	if prev != nil {
		_ = prev.retire()
	}
	return err
}

// UnloadProvider drops a channel that no alert is using, so a saved
// connection is not initialized until a route selects it.
func UnloadProvider(name string) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	mu.Lock()
	holder := providers[name]
	delete(providers, name)
	mu.Unlock()
	if holder != nil {
		_ = holder.retire()
	}
}

func loadProviderFromAdditionLocked(name, addition string) (*managedSender, error) {
	constructor, exists := factory.GetConstructor(name)
	if !exists {
		return nil, fmt.Errorf("message sender provider not found: %s", name)
	}
	provider := constructor()
	if err := json.Unmarshal([]byte(addition), provider.GetConfiguration()); err != nil {
		return nil, fmt.Errorf("failed to load config for provider %s: %w", name, err)
	}
	return loadProviderLocked(name, provider)
}

func loadProviderLocked(name string, provider factory.IMessageSender) (*managedSender, error) {
	if err := provider.Init(); err != nil {
		_ = provider.Destroy()
		return nil, fmt.Errorf("failed to init provider %s: %w", name, err)
	}
	prev := providers[name]
	providers[name] = newManagedSender(provider)
	return prev, nil
}

// 将配置转换为map

func GetProviderConfiguration(name string) (map[string]interface{}, error) {
	constructor, exists := factory.GetConstructor(name)
	if !exists {
		return nil, fmt.Errorf("message sender provider not found: %s", name)
	}

	provider := constructor()
	config := provider.GetConfiguration()

	// 将配置转换为map
	configBytes, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal configuration: %w", err)
	}

	var configMap map[string]interface{}
	if err := json.Unmarshal(configBytes, &configMap); err != nil {
		return nil, fmt.Errorf("failed to unmarshal configuration: %w", err)
	}

	return configMap, nil
}
