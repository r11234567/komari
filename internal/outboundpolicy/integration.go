package outboundpolicy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/utils/httpsserver"
)

var ErrIntegrationDestination = errors.New("blocked integration destination")

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")
var reservedIntegrationIPs = [...]netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("168.63.129.16"),
	netip.MustParseAddr("100.100.100.100"),
	netip.MustParseAddr("fd7a:115c:a1e0::53"),
}

func DialIntegration(ctx context.Context, network, endpoint string) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			return CheckIntegrationDestination(endpoint, address)
		},
	}
	return dialer.DialContext(ctx, network, endpoint)
}

// CheckIntegrationDestination permits private services and checks the actual
// address selected by DNS. Komari listeners and infrastructure stay excluded.
func CheckIntegrationDestination(endpoint, address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return ErrIntegrationDestination
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return ErrIntegrationDestination
	}
	ip = ip.Unmap()
	for _, reserved := range reservedIntegrationIPs {
		if ip == reserved {
			return ErrIntegrationDestination
		}
	}
	if localPanelEgress(endpoint, port, ip) {
		return ErrIntegrationDestination
	}
	if ip.IsPrivate() || ip.IsLoopback() || sharedIPv4.Contains(ip) {
		return nil
	}
	if BlockedAddress(ip.AsSlice()) {
		return ErrIntegrationDestination
	}
	return nil
}

func localPanelEgress(endpoint, port string, ip netip.Addr) bool {
	hostname, _, _ := net.SplitHostPort(endpoint)
	https := httpsserver.Default.Status()
	addresses := []string{flags.Listen, flags.EffectivePanelListen(), strings.TrimSpace(os.Getenv("KOMARI_AGENT_PQ_LISTEN"))}
	if https.Running {
		addresses = append(addresses, https.Listen)
	}
	for _, raw := range []string{flags.EffectivePanelOrigin(), flags.EffectivePublicOrigin()} {
		if raw == "" {
			continue
		}
		origin, err := url.Parse(raw)
		if err != nil {
			continue
		}
		originPort := origin.Port()
		if originPort == "" && origin.Scheme == "https" {
			originPort = "443"
		} else if originPort == "" {
			originPort = "80"
		}
		if strings.EqualFold(strings.TrimSuffix(origin.Hostname(), "."), strings.TrimSuffix(hostname, ".")) && originPort == port {
			return true
		}
	}
	for _, address := range addresses {
		_, listenerPort, err := net.SplitHostPort(address)
		if err != nil || listenerPort != port {
			continue
		}
		if ip.IsLoopback() {
			return true
		}
		interfaces, err := net.InterfaceAddrs()
		if err != nil {
			return true
		}
		for _, address := range interfaces {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Unmap() == ip {
				return true
			}
		}
	}
	return false
}
