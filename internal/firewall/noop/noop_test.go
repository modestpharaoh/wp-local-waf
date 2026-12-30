package noop

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
)

func TestNoopFirewallStatsAndPortScope(t *testing.T) {
	eng := New("eth0", []uint16{80, 443}, "unit-test")
	if eng.Type() != firewall.BackendUserspace {
		t.Fatalf("expected userspace backend, got %s", eng.Type())
	}

	if err := eng.SetPortScope(true, false); err != nil {
		t.Fatalf("SetPortScope: %v", err)
	}
	_ = eng.SyncGeoPrefixes(context.Background(), []firewall.GeoPrefix{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), CountryID: 1},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), CountryID: 1},
	})
	_ = eng.SyncAllowlist([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	_ = eng.UpsertBan(netip.MustParseAddr("203.0.113.5"), 10*time.Minute, 1)

	st := eng.Stats()
	if !st.BlockAllPorts || st.ExemptSSH || st.GeoPrefixesV4 != 1 || st.GeoPrefixesV6 != 1 || st.AllowlistCount != 1 || st.BanlistCount != 1 {
		t.Fatalf("unexpected noop stats: %+v", st)
	}
	_ = eng.RemoveBan(netip.MustParseAddr("203.0.113.5"))
	if eng.Stats().BanlistCount != 0 {
		t.Fatalf("expected BanlistCount=0 after RemoveBan")
	}
}
