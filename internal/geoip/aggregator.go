package geoip

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"
)

// IPv4RangeToCIDRs decomposes an RIR IPv4 allocation (startIP + host count) into the exact
// minimal list of aligned CIDR prefixes (handles non-power-of-two counts cleanly).
func IPv4RangeToCIDRs(startIP netip.Addr, count uint64) []netip.Prefix {
	if !startIP.Is4() || count == 0 {
		return nil
	}
	b := startIP.As4()
	cur := uint64(binary.BigEndian.Uint32(b[:]))
	end := cur + count
	if end > (1 << 32) {
		end = 1 << 32
	}

	var out []netip.Prefix
	for cur < end {
		rem := end - cur
		// Max alignment allowed by trailing zeros of cur.
		tz := bits.TrailingZeros64(cur)
		if cur == 0 {
			tz = 32
		}
		// Max power of two <= rem.
		maxPow := 63 - bits.LeadingZeros64(rem)
		shift := tz
		if maxPow < shift {
			shift = maxPow
		}
		if shift > 32 {
			shift = 32
		}
		prefixLen := 32 - shift
		if prefixLen == 0 {
			// Guardrail: never allow /0 from an RIR feed.
			break
		}
		var addrBytes [4]byte
		binary.BigEndian.PutUint32(addrBytes[:], uint32(cur))
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(addrBytes), prefixLen))
		cur += 1 << uint(shift)
	}
	return out
}

// AggregateIPv4 merges overlapping and adjacent IPv4 CIDR prefixes into a minimal set.
// Dramatically reduces eBPF LPM_TRIE memory consumption.
func AggregateIPv4(prefixes []netip.Prefix) []netip.Prefix {
	type interval struct {
		start uint64
		end   uint64 // exclusive
	}
	ivs := make([]interval, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() > 32 {
			continue
		}
		p = p.Masked()
		b := p.Addr().As4()
		s := uint64(binary.BigEndian.Uint32(b[:]))
		size := uint64(1) << uint(32-p.Bits())
		ivs = append(ivs, interval{start: s, end: s + size})
	}
	if len(ivs) == 0 {
		return nil
	}
	sort.Slice(ivs, func(i, j int) bool {
		if ivs[i].start != ivs[j].start {
			return ivs[i].start < ivs[j].start
		}
		return ivs[i].end < ivs[j].end
	})

	merged := make([]interval, 0, len(ivs))
	cur := ivs[0]
	for _, next := range ivs[1:] {
		if next.start <= cur.end {
			if next.end > cur.end {
				cur.end = next.end
			}
		} else {
			merged = append(merged, cur)
			cur = next
		}
	}
	merged = append(merged, cur)

	out := make([]netip.Prefix, 0, len(merged))
	for _, iv := range merged {
		var startBytes [4]byte
		binary.BigEndian.PutUint32(startBytes[:], uint32(iv.start))
		out = append(out, IPv4RangeToCIDRs(netip.AddrFrom4(startBytes), iv.end-iv.start)...)
	}
	return out
}

// AggregateIPv6 deduplicates and removes contained IPv6 sub-prefixes.
func AggregateIPv6(prefixes []netip.Prefix) []netip.Prefix {
	clean := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is6() || p.Bits() <= 0 || p.Bits() > 128 {
			continue
		}
		clean = append(clean, p.Masked())
	}
	if len(clean) == 0 {
		return nil
	}
	sort.Slice(clean, func(i, j int) bool {
		c := clean[i].Addr().Compare(clean[j].Addr())
		if c != 0 {
			return c < 0
		}
		return clean[i].Bits() < clean[j].Bits()
	})
	out := make([]netip.Prefix, 0, len(clean))
	for _, p := range clean {
		if len(out) > 0 && out[len(out)-1].Contains(p.Addr()) && out[len(out)-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}
