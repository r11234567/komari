package geoip

import (
	"net"
	"sync/atomic"
	"testing"
)

type countingGeoProvider struct {
	name  string
	calls atomic.Int32
}

func (c *countingGeoProvider) Name() string { return c.name }
func (c *countingGeoProvider) GetGeoInfo(net.IP) (*GeoInfo, error) {
	c.calls.Add(1)
	return &GeoInfo{ISOCode: "US", Name: c.name}, nil
}
func (c *countingGeoProvider) UpdateDatabase() error { return nil }
func (c *countingGeoProvider) Close() error          { return nil }

func TestFI17GetGeoInfoRejectsNilAndEmptyIP(t *testing.T) {
	t.Cleanup(func() {
		geoCache.Flush()
		_ = Shutdown()
	})
	geoCache.Flush()
	p := &countingGeoProvider{name: "fi17-counting"}
	swapProvider(p)

	for _, tc := range []struct {
		name string
		ip   net.IP
	}{
		{name: "nil", ip: nil},
		{name: "empty", ip: net.IP{}},
		{name: "malformed_len", ip: net.IP{1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := GetGeoInfo(tc.ip)
			if err == nil {
				t.Fatalf("GetGeoInfo(%s) returned nil error (info=%+v), want error", tc.name, info)
			}
			if info != nil {
				t.Fatalf("GetGeoInfo(%s) returned non-nil info: %+v", tc.name, info)
			}
		})
	}
	if calls := p.calls.Load(); calls != 0 {
		t.Fatalf("provider called %d times for invalid IPs, want 0", calls)
	}
	if _, found := geoCache.Get(p.Name() + ":<nil>"); found {
		t.Fatalf("geoCache was polluted with <nil> key")
	}
}
