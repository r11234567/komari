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

type blockingGeoProvider struct {
	name    string
	entered chan struct{}
	release chan struct{}
	closed  atomic.Int32
}

func (b *blockingGeoProvider) Name() string { return b.name }
func (b *blockingGeoProvider) GetGeoInfo(net.IP) (*GeoInfo, error) {
	close(b.entered)
	<-b.release
	return &GeoInfo{ISOCode: "JP", Name: b.name}, nil
}
func (b *blockingGeoProvider) UpdateDatabase() error { return nil }
func (b *blockingGeoProvider) Close() error          { b.closed.Add(1); return nil }

func TestGeoIPRefCountedSwapDoesNotCloseInFlightReader(t *testing.T) {
	t.Cleanup(func() { _ = Shutdown() })

	geoCache.Flush()
	p := &blockingGeoProvider{
		name:    "blocking-geo-test",
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	swapProvider(p)

	done := make(chan error, 1)
	go func() {
		_, err := GetGeoInfo(net.ParseIP("198.51.100.1"))
		done <- err
	}()
	<-p.entered

	swapProvider(&stubGeoProvider{name: "replacement"})
	if p.closed.Load() != 0 {
		t.Fatalf("provider closed while GetGeoInfo still in flight: closed=%d", p.closed.Load())
	}

	close(p.release)
	if err := <-done; err != nil {
		t.Fatalf("GetGeoInfo returned error: %v", err)
	}
	if p.closed.Load() != 1 {
		t.Fatalf("expected retired provider to close once after reader exit, got %d", p.closed.Load())
	}
}
