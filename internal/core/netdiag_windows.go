//go:build windows

package core

import (
	"net/netip"
	"sort"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// EnumerateLocalLANIPv4 discovers active physical RFC1918 LAN IPv4 addresses and prefixes on Windows
// via Win32 GetAdaptersAddresses so virtual adapters with generic friendly names (e.g. "以太网 5"
// backed by "VirtualBox Host-Only Ethernet Adapter") are accurately excluded by driver description,
// and gateway-backed physical NICs (Wi-Fi/Ethernet) are prioritized first.
func EnumerateLocalLANIPv4() (addrs []netip.Addr, prefixes []netip.Prefix) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludePrefix|winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return enumerateLocalLANIPv4Stdlib()
	}

	type cand struct {
		addr   netip.Addr
		pref   netip.Prefix
		hasGW  bool
		metric uint32
	}
	var cands []cand
	seenAddr := make(map[netip.Addr]bool)
	seenPref := make(map[netip.Prefix]bool)

	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		if a.IfType == winipcfg.IfTypeSoftwareLoopback || a.IfType == winipcfg.IfTypeTunnel {
			continue
		}
		if IsExcludedVirtualAdapter(a.FriendlyName() + " " + a.Description()) {
			continue
		}
		hasGW := a.FirstGatewayAddress != nil
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip := u.Address.IP()
			if ip == nil {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok || !IsUsablePrivateLANIPv4(addr) {
				continue
			}
			ones := int(u.OnLinkPrefixLength)
			if ones < 8 || ones > 30 {
				ones = 24
			}
			pref := netip.PrefixFrom(addr, ones).Masked()
			if !seenAddr[addr] {
				seenAddr[addr] = true
				cands = append(cands, cand{
					addr:   addr,
					pref:   pref,
					hasGW:  hasGW,
					metric: a.Ipv4Metric,
				})
			}
			if !seenPref[pref] {
				seenPref[pref] = true
				prefixes = append(prefixes, pref)
			}
		}
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].hasGW != cands[j].hasGW {
			return cands[i].hasGW
		}
		if cands[i].metric != cands[j].metric {
			return cands[i].metric < cands[j].metric
		}
		return lanIPv4Rank(cands[i].addr) < lanIPv4Rank(cands[j].addr)
	})
	addrs = make([]netip.Addr, len(cands))
	for i := range cands {
		addrs[i] = cands[i].addr
	}
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	return addrs, prefixes
}
