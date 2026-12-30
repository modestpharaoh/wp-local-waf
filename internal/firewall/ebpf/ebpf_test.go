//go:build linux

package ebpf

import (
	"net/netip"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
)

func TestEmbeddedBPFELFSpec(t *testing.T) {
	spec, err := InspectEmbeddedSpec()
	if err != nil {
		t.Fatalf("InspectEmbeddedSpec failed: %v", err)
	}

	wantProgs := map[string]ciliumebpf.ProgramType{
		"xdp_wp_waf": ciliumebpf.XDP,
		"tc_wp_waf":  ciliumebpf.SchedCLS,
	}
	for name, wantType := range wantProgs {
		p, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("missing BPF program %q", name)
		}
		if p.Type != wantType {
			t.Fatalf("program %q type = %s, want %s", name, p.Type, wantType)
		}
	}

	wantMaps := map[string]ciliumebpf.MapType{
		"cfg_map":        ciliumebpf.Array,
		"allow_v4":       ciliumebpf.LPMTrie,
		"allow_v6":       ciliumebpf.LPMTrie,
		"ban_v4":         ciliumebpf.LRUHash,
		"ban_v6":         ciliumebpf.LRUHash,
		"geo_v4_0":       ciliumebpf.LPMTrie,
		"geo_v4_1":       ciliumebpf.LPMTrie,
		"geo_v6_0":       ciliumebpf.LPMTrie,
		"geo_v6_1":       ciliumebpf.LPMTrie,
		"geo_action_map": ciliumebpf.Array,
		"ratelimit_v4":   ciliumebpf.LRUHash,
		"stats_map":      ciliumebpf.PerCPUArray,
		"drop_events":    ciliumebpf.RingBuf,
	}
	for name, wantType := range wantMaps {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("missing BPF map %q", name)
		}
		if m.Type != wantType {
			t.Fatalf("map %q type = %s, want %s", name, m.Type, wantType)
		}
	}
}

func TestByteOrderHelpers(t *testing.T) {
	k := lpmKeyV4(netip.MustParsePrefix("198.51.100.0/24"))
	if k.Prefixlen != 24 {
		t.Fatalf("expected prefixlen 24, got %d", k.Prefixlen)
	}
	if hostToNet16(80) == hostToNet16(443) {
		t.Fatalf("unexpected collision for port conversion")
	}
}
