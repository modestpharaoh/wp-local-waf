package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
)

func TestStoreLifecycleAndStats(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultConfig()
	cfg.KernelFilter.BlockAllPorts = true
	if err := store.SeedFromConfig(ctx, cfg); err != nil {
		t.Fatalf("SeedFromConfig: %v", err)
	}

	// Verify kernel scope seeded from YAML
	if val, _ := store.GetSetting(ctx, "kernel_block_all_ports", "false"); val != "true" {
		t.Fatalf("expected kernel_block_all_ports=true, got %q", val)
	}

	// Sites CRUD
	sites, err := store.ListSites(ctx)
	if err != nil || len(sites) != 1 {
		t.Fatalf("expected 1 seeded site, got %d (err=%v)", len(sites), err)
	}
	newID, err := store.UpsertSite(ctx, Site{
		Domain:      "blog.example.com",
		UpstreamURL: "http://127.0.0.1:8082",
		WAFMode:     "enforce",
		Enabled:     true,
	})
	if err != nil || newID == 0 {
		t.Fatalf("UpsertSite: id=%d err=%v", newID, err)
	}
	if err := store.DeleteSite(ctx, newID); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}

	// Geo Rules
	if err := store.UpsertGeoRule(ctx, GeoRule{CountryCode: "kp", Action: "drop_silent", Enabled: true}); err != nil {
		t.Fatalf("UpsertGeoRule: %v", err)
	}
	if err := store.UpsertGeoRule(ctx, GeoRule{CountryCode: "INVALID", Action: "block_403", Enabled: true}); err == nil {
		t.Fatalf("expected invalid ISO-2 rejection")
	}

	// IP entries + expired ban purge
	past := time.Now().UTC().Add(-5 * time.Minute)
	future := time.Now().UTC().Add(30 * time.Minute)
	_ = store.UpsertIPEntry(ctx, IPEntry{CIDR: "198.51.100.1/32", ListType: "ban", Source: "autoban", Reason: "expired", ExpiresAt: &past})
	_ = store.UpsertIPEntry(ctx, IPEntry{CIDR: "198.51.100.2/32", ListType: "ban", Source: "autoban", Reason: "active", ExpiresAt: &future})
	purged, err := store.PurgeExpiredBans(ctx)
	if err != nil || purged != 1 {
		t.Fatalf("expected 1 purged ban, got %d (err=%v)", purged, err)
	}
	bans, _ := store.ListIPEntries(ctx, "ban")
	if len(bans) != 1 || bans[0].CIDR != "198.51.100.2/32" {
		t.Fatalf("unexpected active bans: %+v", bans)
	}

	// Custom Rules
	rid, err := store.CreateCustomRule(ctx, CustomRule{
		Name: "Block Bad UA", Priority: 10, Field: "user_agent", Operator: "contains", Value: "evilbot", Action: "drop_silent", Enabled: true,
	})
	if err != nil || rid == 0 {
		t.Fatalf("CreateCustomRule: %v", err)
	}
	crules, _ := store.ListCustomRules(ctx)
	if len(crules) != 1 {
		t.Fatalf("expected 1 custom rule, got %d", len(crules))
	}

	// Events + Stats including drop_silent
	_ = store.InsertEvent(ctx, SecurityEvent{
		Layer: "l7", ClientIP: "198.51.100.9", CountryCode: "KP", Method: "GET", URI: "/wp-login.php",
		RuleID: "GEO-BLOCK-KP", Action: "drop_silent", StatusCode: 0,
	})
	_ = store.InsertEvent(ctx, SecurityEvent{
		Layer: "xdp", ClientIP: "198.51.100.9", CountryCode: "KP",
		RuleID: "XDP-GEO-BLOCK", Action: "xdp_drop", StatusCode: 0,
	})

	stats, err := store.GetDashboardStats(ctx)
	if err != nil {
		t.Fatalf("GetDashboardStats: %v", err)
	}
	if stats.TotalRequests != 2 || stats.BlockedL7 != 1 || stats.BlockedXDP != 1 || stats.BlockedCountries != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Sessions
	_ = store.CreateAdminUser(ctx, AdminUser{Username: "tester", PasswordHash: "hash"})
	u, _ := store.GetAdminUser(ctx, "tester")
	if u == nil {
		t.Fatalf("expected admin user")
	}
	_ = store.CreateSession(ctx, "tokhash", u.ID, "127.0.0.1", future)
	uid, ok, err := store.ValidateSession(ctx, "tokhash")
	if err != nil || !ok || uid != u.ID {
		t.Fatalf("ValidateSession failed: uid=%d ok=%v err=%v", uid, ok, err)
	}
	_ = store.DeleteSession(ctx, "tokhash")
	if _, ok, _ := store.ValidateSession(ctx, "tokhash"); ok {
		t.Fatalf("expected session deleted")
	}
}
