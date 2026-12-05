// Package agentsetup holds the active Agent transport settings.
package agentsetup

import (
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/r11234567/komari-proto/signatures"
	"gorm.io/gorm"
)

type settings struct {
	origin string
	legacy bool
}

var active atomic.Pointer[settings]
var loadLock sync.Mutex

func DedicatedAddress() string {
	return strings.TrimSpace(os.Getenv("KOMARI_AGENT_PQ_LISTEN"))
}

func Enabled() bool {
	return active.Load() != nil || DedicatedAddress() != "" || os.Getenv("KOMARI_AGENT_PQ_SAME_ORIGIN") == "1"
}

func AllowsLegacy() bool {
	if current := active.Load(); current != nil {
		return current.legacy
	}
	return !Enabled() || os.Getenv("KOMARI_AGENT_PQ_ALLOW_LEGACY") == "1"
}

func ConfiguredHTTPSOrigin() string {
	origin, _ := NormalizeHTTPSOrigin(flags.EffectivePanelOrigin())
	return origin
}

func HTTPSOrigin() string {
	if origin := ConfiguredHTTPSOrigin(); origin != "" {
		return origin
	}
	if current := active.Load(); current != nil {
		return current.origin
	}
	return ""
}

func NormalizeHTTPSOrigin(raw string) (string, error) {
	origin, err := requestmeta.NormalizeOrigin(strings.TrimSpace(raw))
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return "", errors.New("enter the panel's HTTPS origin, for example https://panel.example.com")
	}
	return origin, nil
}

// Load imports the legacy opt-in once, or keeps existing traditional nodes
// online on upgrades where no Agent transport policy was configured.
func Load() error {
	loadLock.Lock()
	defer loadLock.Unlock()
	legacy, err := config.GetAs[bool](config.AgentLegacyTransportKey)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if DedicatedAddress() != "" || os.Getenv("KOMARI_AGENT_PQ_SAME_ORIGIN") == "1" {
			legacy = os.Getenv("KOMARI_AGENT_PQ_ALLOW_LEGACY") == "1"
		} else {
			count, countErr := LegacyNodeCount()
			if countErr != nil {
				return countErr
			}
			legacy = count > 0 || os.Getenv("KOMARI_AGENT_PQ_ALLOW_LEGACY") == "1"
		}
		err = config.Set(config.AgentLegacyTransportKey, legacy)
	}
	if err != nil {
		return err
	}
	origin, err := config.GetAs[string](config.AgentHTTPSOriginKey)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	if origin != "" {
		origin, err = NormalizeHTTPSOrigin(origin)
		if err != nil {
			return err
		}
	}
	active.Store(&settings{origin: origin, legacy: legacy})
	return nil
}

// RecordBindOrigin adopts the verified HTTPS origin of an authenticated bind
// ceremony if the deployment just started and has no configured address.
func RecordBindOrigin(origin string) error {
	loadLock.Lock()
	defer loadLock.Unlock()
	current := active.Load()
	if current == nil || HTTPSOrigin() != "" {
		return nil
	}
	normalized, err := NormalizeHTTPSOrigin(origin)
	if err != nil {
		return err
	}
	if err := config.Set(config.AgentHTTPSOriginKey, normalized); err != nil {
		return err
	}
	active.Store(&settings{origin: normalized, legacy: current.legacy})
	return nil
}

// SetHTTPSOrigin changes the running Agent plane. An empty origin allows
// another authenticated HTTPS bind ceremony to set it.
func SetHTTPSOrigin(origin string) error {
	loadLock.Lock()
	defer loadLock.Unlock()
	current := active.Load()
	if current == nil {
		return errors.New("Agent transport is not initialized")
	}
	if err := config.Set(config.AgentHTTPSOriginKey, origin); err != nil {
		return err
	}
	active.Store(&settings{origin: origin, legacy: current.legacy})
	return nil
}

func LegacyNodeCount() (int64, error) {
	var count int64
	db := dbcore.GetDBInstance()
	err := db.Table("clients AS nodes").
		Joins("LEFT JOIN agent_credentials AS credential ON credential.client = nodes.uuid").
		Where("credential.client IS NULL OR (credential.revoked_at IS NULL AND credential.key_algorithm IN ?)", []int32{0, int32(signatures.Ed25519)}).
		Count(&count).Error
	return count, err
}
