package net

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// PrivateTargets permits only the listed literal IP and port pairs.
type PrivateTargets []netip.AddrPort

func ParsePrivateTargets(raw string) (PrivateTargets, error) {
	values := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == '\r' })
	if len(values) > 64 {
		return nil, fmt.Errorf("at most 64 private destinations may be allowed")
	}
	targets := make(PrivateTargets, 0, len(values))
	for _, value := range values {
		target, err := netip.ParseAddrPort(value)
		if err != nil || target.Port() == 0 || target.Addr().Zone() != "" ||
			target.Addr().IsUnspecified() || target.Addr().IsMulticast() || target.Addr().IsLinkLocalUnicast() {
			return nil, fmt.Errorf("invalid private destination %q, expected an IP address and port", value)
		}
		targets = append(targets, netip.AddrPortFrom(target.Addr().Unmap(), target.Port()))
	}
	return targets, nil
}

func (targets PrivateTargets) Control(originalHost string) func(string, string, syscall.RawConn) error {
	original, err := netip.ParseAddr(strings.Trim(originalHost, "[]"))
	return func(network, address string, conn syscall.RawConn) error {
		if err == nil {
			host, port, parseErr := net.SplitHostPort(address)
			ip, ipErr := netip.ParseAddr(host)
			number, portErr := strconv.ParseUint(port, 10, 16)
			if parseErr == nil && ipErr == nil && portErr == nil && original.Unmap() == ip.Unmap() {
				for _, target := range targets {
					if target == netip.AddrPortFrom(ip.Unmap(), uint16(number)) {
						return nil
					}
				}
			}
		}
		return RejectPrivateAddress(network, address, conn)
	}
}
