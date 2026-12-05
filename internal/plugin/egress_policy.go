package plugin

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/utils/httpsserver"
)

// A grant names a TCP endpoint and the private addresses it may resolve to.
// An explicit address pins the decision even when a local DNS record changes.
type EgressGrant struct {
	Endpoint string `json:"endpoint"`
	IP       string `json:"ip,omitempty"`
	CIDR     string `json:"cidr,omitempty"`
}

func (g EgressGrant) Destination() string {
	if g.CIDR != "" {
		return g.CIDR
	}
	return g.IP
}

var ErrEgressConflict = errors.New("plugin package or egress revision changed")
var egressDNSName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var workerEgressPolicyMu sync.RWMutex
var cloudMetadataIPv6 = netip.MustParseAddr("fd00:ec2::254")
var cloudPlatformIPv4 = netip.MustParseAddr("168.63.129.16")
var tailscaleLocalService = netip.MustParseAddr("100.100.100.100")
var tailscaleLocalServiceIPv6 = netip.MustParseAddr("fd7a:115c:a1e0::53")
var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")
var privateEgressNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func canonicalEgressEndpoint(endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || number == 0 || len(host) == 0 || len(host) > 254 {
		return "", errors.New("enter an exact TCP host and port")
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		for label := range strings.SplitSeq(host, ".") {
			if !egressDNSName.MatchString(label) {
				return "", errors.New("enter a valid DNS name or IP address")
			}
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}

func ValidateEgressGrant(grant EgressGrant) (EgressGrant, error) {
	endpoint, err := canonicalEgressEndpoint(grant.Endpoint)
	if err != nil {
		return EgressGrant{}, err
	}
	if grant.CIDR != "" {
		if grant.IP != "" {
			return EgressGrant{}, errors.New("enter either an exact IP or a private CIDR")
		}
		host, _, _ := net.SplitHostPort(endpoint)
		if _, err := netip.ParseAddr(host); err == nil {
			return EgressGrant{}, errors.New("a private CIDR grant requires an exact DNS hostname")
		}
		prefix, err := netip.ParsePrefix(grant.CIDR)
		if err != nil || prefix != prefix.Masked() || !slices.ContainsFunc(privateEgressNetworks, func(network netip.Prefix) bool {
			return prefix.Bits() >= network.Bits() && network.Contains(prefix.Addr())
		}) {
			return EgressGrant{}, errors.New("enter a private network CIDR with its network address")
		}
		if localPanelEgress(endpoint, netip.Addr{}) {
			return EgressGrant{}, errors.New("plugin network grants cannot target a local Komari listener")
		}
		return EgressGrant{Endpoint: endpoint, CIDR: prefix.String()}, nil
	}
	ip, err := netip.ParseAddr(grant.IP)
	if err != nil || ip.Zone() != "" {
		return EgressGrant{}, errors.New("enter the exact private or loopback IP address")
	}
	ip = ip.Unmap()
	if !grantableEgressIP(ip) {
		return EgressGrant{}, errors.New("enter a grantable private, shared IPv4 or loopback address")
	}
	host, _, _ := net.SplitHostPort(endpoint)
	if literal, err := netip.ParseAddr(host); err == nil && literal != ip {
		return EgressGrant{}, errors.New("the endpoint and pinned IP must match")
	}
	if localPanelEgress(endpoint, ip) {
		return EgressGrant{}, errors.New("plugin network grants cannot target a local Komari listener")
	}
	return EgressGrant{Endpoint: endpoint, IP: ip.String()}, nil
}

func grantableEgressIP(ip netip.Addr) bool {
	return ip != cloudMetadataIPv6 && ip != cloudPlatformIPv4 && ip != tailscaleLocalService && ip != tailscaleLocalServiceIPv6 &&
		(ip.IsPrivate() || ip.IsLoopback() || sharedIPv4.Contains(ip))
}

func (g EgressGrant) matchesIP(ip netip.Addr) bool {
	if g.CIDR == "" {
		return g.IP == ip.String()
	}
	prefix, err := netip.ParsePrefix(g.CIDR)
	return err == nil && prefix.Contains(ip)
}

func localPanelEgress(endpoint string, ip netip.Addr) bool {
	_, port, _ := net.SplitHostPort(endpoint)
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
		host, _, _ := net.SplitHostPort(endpoint)
		if strings.EqualFold(strings.TrimSuffix(origin.Hostname(), "."), host) && originPort == port {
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

func PluginEgress(short string) (string, []EgressGrant, []EgressGrant, uint64, error) {
	if !validShort(short) {
		return "", nil, nil, 0, ErrEgressConflict
	}
	workerEgressPolicyMu.RLock()
	defer workerEgressPolicyMu.RUnlock()
	state := global.stateStore().get(short)
	if !packageApproved(short, state) {
		return "", nil, nil, 0, ErrEgressConflict
	}
	return state.ApprovedPackageDigest, append([]EgressGrant{}, state.WorkerEgressGrants...),
		append([]EgressGrant{}, state.WorkerEgressDraft...), state.WorkerEgressRevision, nil
}

const maxPluginEgressGrants = 32

func ValidateEgressGrants(grants []EgressGrant) ([]EgressGrant, error) {
	if len(grants) == 0 || len(grants) > maxPluginEgressGrants {
		return nil, errors.New("enter between 1 and 32 private TCP grants")
	}
	normalized := make([]EgressGrant, 0, len(grants))
	for _, raw := range grants {
		grant, err := ValidateEgressGrant(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(normalized, grant) {
			normalized = append(normalized, grant)
		}
	}
	return normalized, nil
}

func SetPluginEgress(short, digest string, revision uint64, grants []EgressGrant, remove bool, authorize func() error) error {
	if !remove {
		var err error
		grants, err = ValidateEgressGrants(grants)
		if err != nil {
			return err
		}
	} else if len(grants) != 1 {
		return errors.New("select one private TCP grant to revoke")
	}
	packageMu.Lock()
	defer packageMu.Unlock()
	current, existing, _, expected, err := PluginEgress(short)
	if err != nil || digest != current || revision != expected || revision == ^uint64(0) {
		return ErrEgressConflict
	}
	next := slices.Clone(existing)
	if remove {
		next = slices.DeleteFunc(next, func(grant EgressGrant) bool { return grant == grants[0] })
	} else {
		for _, grant := range grants {
			if !slices.Contains(next, grant) {
				next = append(next, grant)
			}
		}
	}
	if slices.Equal(next, existing) {
		return nil
	}
	if !remove {
		if len(next) > maxPluginEgressGrants {
			return errors.New("a plugin can have at most 32 private TCP grants")
		}
		if err := authorize(); err != nil {
			return err
		}
	}
	workerEgressPolicyMu.Lock()
	defer workerEgressPolicyMu.Unlock()
	state := global.stateStore().get(short)
	state.WorkerEgressGrants = next
	state.WorkerEgressDraft = slices.DeleteFunc(slices.Clone(state.WorkerEgressDraft), func(grant EgressGrant) bool {
		return slices.Contains(grants, grant)
	})
	state.WorkerEgressRevision++
	if err := global.stateStore().set(short, state); err != nil {
		return err
	}
	if remove {
		closeWorkerEgressGrant(short, grants[0])
	}
	return nil
}
