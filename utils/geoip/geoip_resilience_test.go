package geoip

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

type stubGeoProvider struct {
	name   string
	closed atomic.Int32
}

func (s *stubGeoProvider) Name() string { return s.name }
func (s *stubGeoProvider) GetGeoInfo(net.IP) (*GeoInfo, error) {
	return &GeoInfo{ISOCode: "US", Name: s.name}, nil
}
func (s *stubGeoProvider) UpdateDatabase() error { return nil }
func (s *stubGeoProvider) Close() error          { s.closed.Add(1); return nil }

func TestGeoIPSwapClosesPreviousAndRaceSafe(t *testing.T) {
	t.Cleanup(func() { _ = Shutdown() })

	first := &stubGeoProvider{name: "first"}
	second := &stubGeoProvider{name: "second"}
	swapProvider(first)
	swapProvider(second)
	if first.closed.Load() != 1 {
		t.Fatalf("expected previous provider to be closed once, got %d", first.closed.Load())
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if id%2 == 0 {
					swapProvider(&stubGeoProvider{name: "p"})
				} else {
					_, _ = GetGeoInfo(net.ParseIP("1.1.1.1"))
				}
			}
		}(i)
	}
	wg.Wait()
	if err := Shutdown(); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
}
