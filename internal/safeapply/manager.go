package safeapply

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

// PolicySnapshot captures the full reversible state of geo rules, global geo mode,
// IP lists, and site configs so an unconfirmed high-risk change can be rolled back atomically.
type PolicySnapshot struct {
	GlobalGeoMode       string            `json:"global_geo_mode"`
	KernelBlockAllPorts string            `json:"kernel_block_all_ports,omitempty"`
	KernelExemptSSH     string            `json:"kernel_exempt_ssh,omitempty"`
	GeoRules            []storage.GeoRule `json:"geo_rules"`
	IPEntries           []storage.IPEntry `json:"ip_entries"`
	Sites               []storage.Site    `json:"sites"`
}

// ReconcileFunc is invoked after a rollback restores SQLite state so both L7 memory
// structures and the kernel eBPF/XDP maps are synchronously reverted.
type ReconcileFunc func(ctx context.Context) error

// Manager coordinates Timed Auto-Rollback ("Safe Apply" / dead-man's switch) checkpoints.
type Manager struct {
	store     *storage.Store
	reconcile ReconcileFunc
	logger    *slog.Logger
	minMin    int
	maxMin    int
	defMin    int

	mu     sync.Mutex
	timers map[string]*time.Timer
}

func NewManager(store *storage.Store, reconcile ReconcileFunc, logger *slog.Logger, defMin, minMin, maxMin int) *Manager {
	if defMin <= 0 {
		defMin = 3
	}
	if minMin <= 0 {
		minMin = 1
	}
	if maxMin <= 0 {
		maxMin = 60
	}
	return &Manager{
		store:     store,
		reconcile: reconcile,
		logger:    logger,
		defMin:    defMin,
		minMin:    minMin,
		maxMin:    maxMin,
		timers:    make(map[string]*time.Timer),
	}
}

// RecoverPending inspects SQLite on daemon startup: any expired unconfirmed change is
// immediately rolled back, and any still-active change gets its countdown timer re-armed.
func (m *Manager) RecoverPending(ctx context.Context) error {
	pending, err := m.store.ListPendingChanges(ctx, true)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, pc := range pending {
		if !now.Before(pc.ExpiresAt) {
			m.logger.Warn("rolling back expired unconfirmed Safe-Apply change found on startup",
				"change_id", pc.ID, "type", pc.ChangeType, "expired_at", pc.ExpiresAt)
			if err := m.Rollback(ctx, pc.ID); err != nil {
				m.logger.Error("startup auto-rollback failed", "change_id", pc.ID, "err", err)
			}
			continue
		}
		remaining := time.Until(pc.ExpiresAt)
		m.armTimer(pc.ID, remaining)
		m.logger.Info("re-armed pending Safe-Apply rollback timer",
			"change_id", pc.ID, "remaining", remaining.Round(time.Second))
	}
	return nil
}

// Begin captures a full PolicySnapshot BEFORE a risky mutation is applied and starts an
// N-minute countdown. If Confirm(id) is not called before the timer expires, the previous
// state is restored automatically in both SQLite, L7 memory, and eBPF/XDP maps.
func (m *Manager) Begin(ctx context.Context, changeType, description, createdByIP string, timeoutMinutes int) (*storage.PendingChange, error) {
	if timeoutMinutes <= 0 {
		timeoutMinutes = m.defMin
	}
	if timeoutMinutes < m.minMin {
		timeoutMinutes = m.minMin
	}
	if timeoutMinutes > m.maxMin {
		timeoutMinutes = m.maxMin
	}

	// Capture full pre-change snapshot.
	snap, err := m.captureSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("capture snapshot: %w", err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot: %w", err)
	}

	now := time.Now().UTC()
	dur := time.Duration(timeoutMinutes) * time.Minute
	pc := storage.PendingChange{
		ID:           uuid.NewString(),
		ChangeType:   changeType,
		Description:  description,
		SnapshotJSON: string(raw),
		TimeoutMin:   timeoutMinutes,
		ExpiresAt:    now.Add(dur),
		Status:       "pending",
		CreatedByIP:  createdByIP,
		CreatedAt:    now,
	}
	if err := m.store.CreatePendingChange(ctx, pc); err != nil {
		return nil, fmt.Errorf("persist pending change: %w", err)
	}
	m.armTimer(pc.ID, dur)
	m.logger.Info("Safe-Apply checkpoint created",
		"change_id", pc.ID, "type", changeType, "timeout_minutes", timeoutMinutes, "expires_at", pc.ExpiresAt)
	return &pc, nil
}

// BeginWithDuration is identical to Begin but accepts an arbitrary duration (used in tests).
func (m *Manager) BeginWithDuration(ctx context.Context, changeType, description, createdByIP string, dur time.Duration) (*storage.PendingChange, error) {
	snap, err := m.captureSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	pc := storage.PendingChange{
		ID:           uuid.NewString(),
		ChangeType:   changeType,
		Description:  description,
		SnapshotJSON: string(raw),
		TimeoutMin:   int(dur.Minutes()),
		ExpiresAt:    now.Add(dur),
		Status:       "pending",
		CreatedByIP:  createdByIP,
		CreatedAt:    now,
	}
	if err := m.store.CreatePendingChange(ctx, pc); err != nil {
		return nil, err
	}
	m.armTimer(pc.ID, dur)
	return &pc, nil
}

// Confirm locks in a pending change and cancels its auto-rollback timer.
func (m *Manager) Confirm(ctx context.Context, id string) error {
	m.cancelTimer(id)
	pc, err := m.store.GetPendingChange(ctx, id)
	if err != nil {
		return err
	}
	if pc == nil {
		return fmt.Errorf("pending change %q not found", id)
	}
	if pc.Status != "pending" {
		return fmt.Errorf("change %q is already %s", id, pc.Status)
	}
	if err := m.store.ResolvePendingChange(ctx, id, "confirmed"); err != nil {
		return err
	}
	m.logger.Info("Safe-Apply change confirmed by admin", "change_id", id)
	return nil
}

// Rollback reverts SQLite, L7 memory, and kernel eBPF/XDP maps to the stored snapshot.
func (m *Manager) Rollback(ctx context.Context, id string) error {
	m.cancelTimer(id)
	pc, err := m.store.GetPendingChange(ctx, id)
	if err != nil {
		return err
	}
	if pc == nil {
		return fmt.Errorf("pending change %q not found", id)
	}
	if pc.Status != "pending" {
		return nil // already confirmed or rolled back
	}

	var snap PolicySnapshot
	if err := json.Unmarshal([]byte(pc.SnapshotJSON), &snap); err != nil {
		return fmt.Errorf("unmarshal snapshot %s: %w", id, err)
	}

	if snap.GlobalGeoMode != "" {
		if err := m.store.SetSetting(ctx, "global_geo_mode", snap.GlobalGeoMode); err != nil {
			return err
		}
	}
	if snap.KernelBlockAllPorts != "" {
		_ = m.store.SetSetting(ctx, "kernel_block_all_ports", snap.KernelBlockAllPorts)
	}
	if snap.KernelExemptSSH != "" {
		_ = m.store.SetSetting(ctx, "kernel_exempt_ssh", snap.KernelExemptSSH)
	}
	if err := m.store.ReplaceAllGeoRules(ctx, snap.GeoRules); err != nil {
		return fmt.Errorf("restore geo rules: %w", err)
	}
	if err := m.store.ReplaceAllIPEntries(ctx, snap.IPEntries); err != nil {
		return fmt.Errorf("restore ip entries: %w", err)
	}
	for _, s := range snap.Sites {
		if _, err := m.store.UpsertSite(ctx, s); err != nil {
			return fmt.Errorf("restore site %s: %w", s.Domain, err)
		}
	}

	if err := m.store.ResolvePendingChange(ctx, id, "rolled_back"); err != nil {
		return err
	}

	if m.reconcile != nil {
		if err := m.reconcile(ctx); err != nil {
			m.logger.Error("reconcile after Safe-Apply rollback failed", "change_id", id, "err", err)
			return err
		}
	}
	m.logger.Warn("Safe-Apply change rolled back to previous known-good state",
		"change_id", id, "type", pc.ChangeType, "description", pc.Description)
	return nil
}

func (m *Manager) ListPending(ctx context.Context) ([]storage.PendingChange, error) {
	return m.store.ListPendingChanges(ctx, true)
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, t := range m.timers {
		t.Stop()
		delete(m.timers, id)
	}
}

func (m *Manager) captureSnapshot(ctx context.Context) (PolicySnapshot, error) {
	mode, err := m.store.GetSetting(ctx, "global_geo_mode", "blocklist")
	if err != nil {
		return PolicySnapshot{}, err
	}
	kBlockAll, _ := m.store.GetSetting(ctx, "kernel_block_all_ports", "false")
	kExemptSSH, _ := m.store.GetSetting(ctx, "kernel_exempt_ssh", "true")
	geoRules, err := m.store.ListGeoRules(ctx)
	if err != nil {
		return PolicySnapshot{}, err
	}
	ipEntries, err := m.store.ListIPEntries(ctx, "")
	if err != nil {
		return PolicySnapshot{}, err
	}
	sites, err := m.store.ListSites(ctx)
	if err != nil {
		return PolicySnapshot{}, err
	}
	return PolicySnapshot{
		GlobalGeoMode:       mode,
		KernelBlockAllPorts: kBlockAll,
		KernelExemptSSH:     kExemptSSH,
		GeoRules:            geoRules,
		IPEntries:           ipEntries,
		Sites:               sites,
	}, nil
}

func (m *Manager) armTimer(id string, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.timers[id]; ok {
		old.Stop()
	}
	m.timers[id] = time.AfterFunc(d, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := m.Rollback(ctx, id); err != nil {
			m.logger.Error("auto-rollback execution failed", "change_id", id, "err", err)
		}
	})
}

func (m *Manager) cancelTimer(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.timers[id]; ok {
		t.Stop()
		delete(m.timers, id)
	}
}
