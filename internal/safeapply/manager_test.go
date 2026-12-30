package safeapply

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

func TestSafeApplyAutoRollbackOnTimeout(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// Baseline: only KP is blocked.
	if err := store.UpsertGeoRule(ctx, storage.GeoRule{
		CountryCode: "KP",
		Action:      "xdp_drop",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("seed rule: %v", err)
	}

	var reconciled atomic.Int32
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(store, func(context.Context) error {
		reconciled.Add(1)
		return nil
	}, logger, 3, 1, 60)
	defer mgr.Close()

	// Start Safe-Apply with short 120ms timer before accidentally blocking admin's country (EG).
	pc, err := mgr.BeginWithDuration(ctx, "geo_policy", "Accidental self-lockout block EG", "198.51.100.1", 120*time.Millisecond)
	if err != nil {
		t.Fatalf("BeginWithDuration: %v", err)
	}

	// Mutate geo rules to block EG too.
	if err := store.UpsertGeoRule(ctx, storage.GeoRule{
		CountryCode: "EG",
		Action:      "xdp_drop",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("upsert EG: %v", err)
	}

	// Admin fails to confirm -> wait for dead-man's switch to auto-rollback!
	time.Sleep(300 * time.Millisecond)

	rules, err := store.ListGeoRules(ctx)
	if err != nil {
		t.Fatalf("ListGeoRules: %v", err)
	}
	if len(rules) != 1 || rules[0].CountryCode != "KP" {
		t.Fatalf("expected rollback to only [KP], got %+v", rules)
	}
	if reconciled.Load() < 1 {
		t.Fatalf("expected Reconcile callback to be invoked after rollback")
	}
	updatedPC, _ := store.GetPendingChange(ctx, pc.ID)
	if updatedPC == nil || updatedPC.Status != "rolled_back" {
		t.Fatalf("expected pending change status 'rolled_back', got %+v", updatedPC)
	}
}

func TestSafeApplyConfirmCancelsRollback(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(store, nil, logger, 3, 1, 60)
	defer mgr.Close()

	pc, err := mgr.BeginWithDuration(ctx, "geo_policy", "Block RU", "127.0.0.1", 150*time.Millisecond)
	if err != nil {
		t.Fatalf("BeginWithDuration: %v", err)
	}
	_ = store.UpsertGeoRule(ctx, storage.GeoRule{CountryCode: "RU", Action: "block_403", Enabled: true})

	if err := mgr.Confirm(ctx, pc.ID); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	time.Sleep(250 * time.Millisecond)

	rules, _ := store.ListGeoRules(ctx)
	if len(rules) != 1 || rules[0].CountryCode != "RU" {
		t.Fatalf("confirmed rule should remain active, got %+v", rules)
	}
}

func TestSafeApplyRecoverExpiredOnRestart(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr1 := NewManager(store, nil, logger, 3, 1, 60)
	// Create an already-expired unconfirmed change (simulating daemon crash during countdown).
	_, err = mgr1.BeginWithDuration(ctx, "geo_policy", "Crash before rollback", "127.0.0.1", -1*time.Second)
	if err != nil {
		t.Fatalf("BeginWithDuration: %v", err)
	}
	mgr1.Close() // Cancel in-memory timer before it fires to simulate sudden crash.

	_ = store.UpsertGeoRule(ctx, storage.GeoRule{CountryCode: "US", Action: "xdp_drop", Enabled: true})

	// Fresh Manager on daemon restart must roll back the expired unconfirmed change!
	var reconciled atomic.Int32
	mgr2 := NewManager(store, func(context.Context) error {
		reconciled.Add(1)
		return nil
	}, logger, 3, 1, 60)
	defer mgr2.Close()

	if err := mgr2.RecoverPending(ctx); err != nil {
		t.Fatalf("RecoverPending: %v", err)
	}
	rules, _ := store.ListGeoRules(ctx)
	if len(rules) != 0 {
		t.Fatalf("expected startup recovery to revert US block, got %+v", rules)
	}
	if reconciled.Load() != 1 {
		t.Fatalf("expected Reconcile on startup recovery")
	}
}
