package geoip

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/patrickmn/go-cache"
)

type managedProvider struct {
	service   GeoIPService
	mu        sync.Mutex
	refs      int64
	retired   bool
	closeOnce sync.Once
	closeErr  error
}

func newManagedProvider(service GeoIPService) *managedProvider {
	if service == nil {
		service = &EmptyProvider{}
	}
	return &managedProvider{service: service}
}

func (m *managedProvider) acquire() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retired {
		return false
	}
	m.refs++
	return true
}

func (m *managedProvider) release() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.refs--
	shouldClose := m.retired && m.refs == 0
	m.mu.Unlock()
	if shouldClose {
		_ = m.closeService()
	}
}

func (m *managedProvider) retire() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.retired = true
	shouldClose := m.refs == 0
	m.mu.Unlock()
	if shouldClose {
		return m.closeService()
	}
	return nil
}

func (m *managedProvider) closeService() error {
	m.closeOnce.Do(func() {
		if m.service != nil {
			m.closeErr = m.service.Close()
		}
	})
	return m.closeErr
}

var (
	providerMu      sync.RWMutex
	CurrentProvider GeoIPService
	currentManaged  *managedProvider
	geoCache        *cache.Cache
)

type GeoInfo struct {
	ISOCode string
	Name    string
}

func init() {
	empty := &EmptyProvider{}
	CurrentProvider = empty
	currentManaged = newManagedProvider(empty)
	geoCache = cache.New(48*time.Hour, 1*time.Hour)
}

func acquireProvider() (*managedProvider, GeoIPService) {
	providerMu.RLock()
	managed := currentManaged
	raw := CurrentProvider
	if managed != nil && raw == managed.service && managed.acquire() {
		providerMu.RUnlock()
		return managed, managed.service
	}
	providerMu.RUnlock()
	if raw == nil {
		return nil, &EmptyProvider{}
	}
	return nil, raw
}

func swapProvider(next GeoIPService) {
	if next == nil {
		next = &EmptyProvider{}
	}
	nextManaged := newManagedProvider(next)
	providerMu.Lock()
	prev := currentManaged
	prevRaw := CurrentProvider
	currentManaged = nextManaged
	CurrentProvider = next
	providerMu.Unlock()
	if prev != nil && prev.service != next {
		_ = prev.retire()
	} else if prev == nil && prevRaw != nil && prevRaw != next {
		_ = prevRaw.Close()
	}
}

// GeoIPService 接口定义了获取地理位置信息的核心方法。
// 任何实现此接口的类型都可以作为地理位置服务提供者。
type GeoIPService interface {
	Name() string

	GetGeoInfo(ip net.IP) (*GeoInfo, error)

	UpdateDatabase() error

	Close() error
}

func GetRegionUnicodeEmoji(isoCode string) string {
	if len(isoCode) != 2 {
		return ""
	}
	isoCode = strings.ToUpper(isoCode)

	if !unicode.IsLetter(rune(isoCode[0])) || !unicode.IsLetter(rune(isoCode[1])) {
		return ""
	}

	rune1 := rune(0x1F1E6 + (rune(isoCode[0]) - 'A'))
	rune2 := rune(0x1F1E6 + (rune(isoCode[1]) - 'A'))
	return string(rune1) + string(rune2)
}

func InitGeoIp() {
	InitGeoIpContext(context.Background())
}

func InitGeoIpContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	conf, err := config.GetMany(map[string]any{
		config.GeoIpEnabledKey:  true,
		config.GeoIpProviderKey: "ipinfo",
	})
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		logger.Error("geoip", "failed to load GeoIP configuration; using EmptyProvider", "error", err)
		swapProvider(&EmptyProvider{})
		return
	}
	enabled, _ := conf[config.GeoIpEnabledKey].(bool)
	if !enabled {
		swapProvider(&EmptyProvider{})
		return
	}
	providerName, _ := conf[config.GeoIpProviderKey].(string)
	switch providerName {
	case "mmdb":
		next, err := NewMaxMindGeoIPServiceContext(ctx)
		if ctx.Err() != nil {
			if next != nil {
				_ = next.Close()
			}
			return
		}
		if err != nil {
			logger.Error("geoip", "failed to initialize MaxMind GeoIP service", "error", err)
		}
		if next != nil {
			swapProvider(next)
		} else {
			swapProvider(&EmptyProvider{})
			logger.Error("geoip", "failed to initialize MaxMind GeoIP service; using EmptyProvider")
		}
	case "ip-api":
		next, err := NewIPAPIService()
		if err != nil {
			logger.Error("geoip", "failed to initialize ip-api service", "error", err)
		}
		if next != nil {
			swapProvider(next)
			logger.Info("geoip", "using GeoIP provider", "provider", "ip-api.com")
		} else {
			swapProvider(&EmptyProvider{})
			logger.Warn("geoip", "failed to initialize ip-api service; using EmptyProvider")
		}
	case "geojs":
		next, err := NewGeoJSService()
		if err != nil {
			logger.Error("geoip", "failed to initialize GeoJS service", "error", err)
		}
		if next != nil {
			swapProvider(next)
			logger.Info("geoip", "using GeoIP provider", "provider", "geojs.io")
		} else {
			swapProvider(&EmptyProvider{})
			logger.Warn("geoip", "failed to initialize GeoJS service; using EmptyProvider")
		}
	case "ipinfo":
		next, err := NewIPInfoService()
		if err != nil {
			logger.Error("geoip", "failed to initialize IPInfo service", "error", err)
		}
		if next != nil {
			swapProvider(next)
			logger.Info("geoip", "using GeoIP provider", "provider", "ipinfo.io")
		} else {
			swapProvider(&EmptyProvider{})
			logger.Warn("geoip", "failed to initialize IPInfo service; using EmptyProvider")
		}
	default:
		swapProvider(&EmptyProvider{})
	}
}

// Shutdown 关闭当前 GeoIP provider 持有的资源（如 mmdb 文件句柄）。供关闭流程调用。
func Shutdown() error {
	empty := &EmptyProvider{}
	nextManaged := newManagedProvider(empty)
	providerMu.Lock()
	prev := currentManaged
	prevRaw := CurrentProvider
	currentManaged = nextManaged
	CurrentProvider = empty
	providerMu.Unlock()
	if prev != nil {
		return prev.retire()
	}
	if prevRaw == nil {
		return nil
	}
	return prevRaw.Close()
}

func GetGeoInfo(ip net.IP) (*GeoInfo, error) {
	if len(ip) == 0 || ip.To16() == nil {
		return nil, errors.New("invalid IP address")
	}
	holder, provider := acquireProvider()
	if holder != nil {
		defer holder.release()
	}
	providerName := provider.Name()
	cacheKey := providerName + ":" + ip.String()

	if cachedInfo, found := geoCache.Get(cacheKey); found {
		return cachedInfo.(*GeoInfo), nil
	}

	info, err := provider.GetGeoInfo(ip)
	if err == nil && info != nil {
		geoCache.Set(cacheKey, info, cache.DefaultExpiration)
	}
	return info, err
}

func UpdateDatabase() error {
	holder, provider := acquireProvider()
	if holder != nil {
		defer holder.release()
	}
	err := provider.UpdateDatabase()
	if err == nil {
		geoCache.Flush()
		logger.Info("geoip", "cache cleared due to database update")
	}
	return err
}
