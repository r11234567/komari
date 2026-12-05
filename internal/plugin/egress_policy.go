package plugin

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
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
	IP       string `json:"ip"`
}

var ErrEgressConflict = errors.New("plugin package or egress revision changed")
var egressDNSName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var workerEgressPolicyMu sync.RWMutex
var cloudMetadataIPv6 = netip.MustParseAddr("fd00:ec2::254")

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
	ip, err := netip.ParseAddr(grant.IP)
	if err != nil || ip.Zone() != "" {
		return EgressGrant{}, errors.New("enter the exact private or loopback IP address")
	}
	ip = ip.Unmap()
	if ip == cloudMetadataIPv6 || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return EgressGrant{}, errors.New("only private and loopback addresses can receive a grant")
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

func PluginEgress(short string) (string, []EgressGrant, uint64, error) {
	if !validShort(short) {
		return "", nil, 0, ErrEgressConflict
	}
	workerEgressPolicyMu.RLock()
	defer workerEgressPolicyMu.RUnlock()
	state := global.stateStore().get(short)
	if !packageApproved(short, state) {
		return "", nil, 0, ErrEgressConflict
	}
	return state.ApprovedPackageDigest, append([]EgressGrant{}, state.WorkerEgressGrants...), state.WorkerEgressRevision, nil
}

func SetPluginEgress(short, digest string, revision uint64, grant EgressGrant, remove bool, authorize func() error) error {
	grant, err := ValidateEgressGrant(grant)
	if err != nil {
		return err
	}
	packageMu.Lock()
	defer packageMu.Unlock()
	current, grants, expected, err := PluginEgress(short)
	if err != nil || digest != current || revision != expected || revision == ^uint64(0) {
		return ErrEgressConflict
	}
	var next []EgressGrant
	for _, existing := range grants {
		if existing == grant {
			if !remove {
				return nil
			}
			continue
		}
		next = append(next, existing)
	}
	if remove && len(next) == len(grants) {
		return nil
	}
	if !remove {
		if len(next) >= 32 {
			return errors.New("a plugin can have at most 32 private TCP grants")
		}
		if err := authorize(); err != nil {
			return err
		}
		next = append(next, grant)
	}
	workerEgressPolicyMu.Lock()
	defer workerEgressPolicyMu.Unlock()
	state := global.stateStore().get(short)
	state.WorkerEgressGrants = next
	state.WorkerEgressRevision++
	if err := global.stateStore().set(short, state); err != nil {
		return err
	}
	if remove {
		closeWorkerEgressGrant(short, grant)
	}
	return nil
}
