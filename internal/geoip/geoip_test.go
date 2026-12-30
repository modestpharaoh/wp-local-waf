package geoip

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	noopengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/noop"
	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

func TestIPv4RangeToCIDRsAndAggregation(t *testing.T) {
	// 768 hosts = /23 (512) + /24 (256)
	start := netip.MustParseAddr("198.51.100.0")
	cidrs := IPv4RangeToCIDRs(start, 768)
	if len(cidrs) != 2 {
		t.Fatalf("expected 2 CIDRs for 768 hosts, got %d: %v", len(cidrs), cidrs)
	}
	if cidrs[0].String() != "198.51.100.0/23" || cidrs[1].String() != "198.51.102.0/24" {
		t.Fatalf("unexpected decomposition: %v", cidrs)
	}

	// Merge two adjacent /24s + one duplicate /25 + reject /0 guardrail
	agg := AggregateIPv4([]netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("203.0.113.128/25"), // contained
		netip.MustParsePrefix("203.0.112.0/24"),   // adjacent sibling -> merges to /23
		netip.MustParsePrefix("0.0.0.0/0"),        // must be rejected
	})
	if len(agg) != 1 || agg[0].String() != "203.0.112.0/23" {
		t.Fatalf("expected [203.0.112.0/23], got %v", agg)
	}
}

func TestParseRIRDelegatedAndSanityCheck(t *testing.T) {
	sample := `
# comment
ripencc|DE|ipv4|198.51.100.0|256|20200101|allocated
ripencc|DE|ipv4|198.51.101.0|256|20200101|allocated
ripencc|DE|ipv6|2001:db8:1::|48|20200101|allocated
arin|US|ipv4|203.0.113.0|256|20200101|assigned
arin|US|ipv4|203.0.114.0|256|20200101|available
`
	raw := make(map[string][]netip.Prefix)
	if err := ParseRIRDelegated(strings.NewReader(sample), raw); err != nil {
		t.Fatalf("ParseRIRDelegated: %v", err)
	}
	ds := BuildAggregatedDataset("test-rir", raw)
	if len(ds.Countries["DE"]) != 2 { // 198.51.100.0/23 + 2001:db8:1::/48
		t.Fatalf("expected 2 aggregated prefixes for DE, got %v", ds.Countries["DE"])
	}
	if len(ds.Countries["US"]) != 1 { // available record ignored
		t.Fatalf("expected 1 prefix for US, got %v", ds.Countries["US"])
	}

	// Sanity guard: >50% drop from a non-trivial dataset must be rejected
	bigPrev := &CountryDataset{TotalV4: 100, TotalV6: 20}
	tinyNext := &CountryDataset{TotalV4: 10, TotalV6: 0}
	if err := ValidateSanity(bigPrev, tinyNext, 50); err == nil {
		t.Fatalf("expected sanity check to reject >50%% drop")
	}
	healthyNext := &CountryDataset{TotalV4: 95, TotalV6: 22}
	if err := ValidateSanity(bigPrev, healthyNext, 50); err != nil {
		t.Fatalf("unexpected sanity failure on healthy update: %v", err)
	}
}

func TestEngineApplyLookupAndSnapshotRollback(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := storage.Open(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	fw := noopengine.New("eth0", []uint16{80, 443}, "test")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := NewEngine(config.GeoIPConfig{SanityMaxDropPercent: 50}, tmpDir, store, fw, logger)

	ds1 := BuildAggregatedDataset("v1", map[string][]netip.Prefix{
		"EG": {netip.MustParsePrefix("41.32.0.0/16")},
		"RU": {netip.MustParsePrefix("5.45.192.0/18")},
	})
	snap1, err := SaveSnapshot(filepath.Join(tmpDir, "snaps"), ds1)
	if err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	if err := eng.ApplyDataset(context.Background(), ds1); err != nil {
		t.Fatalf("ApplyDataset: %v", err)
	}

	cc, _, ok := eng.Lookup(netip.MustParseAddr("41.32.10.5"))
	if !ok || cc != "EG" {
		t.Fatalf("expected EG lookup, got %q (ok=%v)", cc, ok)
	}

	// Overwrite with v2 (missing EG) then rollback to snap1
	ds2 := BuildAggregatedDataset("v2", map[string][]netip.Prefix{
		"RU": {netip.MustParsePrefix("5.45.192.0/18")},
	})
	_ = eng.ApplyDataset(context.Background(), ds2)
	if _, _, ok := eng.Lookup(netip.MustParseAddr("41.32.10.5")); ok {
		t.Fatalf("expected EG missing in v2")
	}
	if err := eng.RollbackToSnapshot(context.Background(), snap1); err != nil {
		t.Fatalf("RollbackToSnapshot: %v", err)
	}
	cc, _, ok = eng.Lookup(netip.MustParseAddr("41.32.10.5"))
	if !ok || cc != "EG" {
		t.Fatalf("expected EG restored after rollback, got %q (ok=%v)", cc, ok)
	}
}
