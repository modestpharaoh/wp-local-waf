package geoip

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/robfig/cron/v3"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

type geoTable struct {
	table   *bart.Table[uint16]
	dataset *CountryDataset
}

// Engine manages in-memory userspace Country IP lookups (via atomic pointer swap on bart.Table),
// scheduled automatic updates from free RIR / IPdeny feeds, snapshot rollback, and atomic push
// into the active kernel firewall backend (eBPF/XDP or nftables).
type Engine struct {
	cfg      config.GeoIPConfig
	snapDir  string
	store    *storage.Store
	fw       firewall.Engine
	logger   *slog.Logger
	client   *http.Client
	cronSched *cron.Cron

	current atomic.Pointer[geoTable]
	syncMu  sync.Mutex
}

func NewEngine(cfg config.GeoIPConfig, dataDir string, store *storage.Store, fw firewall.Engine, logger *slog.Logger) *Engine {
	e := &Engine{
		cfg:     cfg,
		snapDir: filepath.Join(dataDir, "geoip", "snapshots"),
		store:   store,
		fw:      fw,
		logger:  logger,
		client:  &http.Client{Timeout: 45 * time.Second},
	}
	e.current.Store(&geoTable{
		table:   &bart.Table[uint16]{},
		dataset: &CountryDataset{Countries: map[string][]netip.Prefix{}},
	})
	return e
}

// LoadLatestSnapshot restores the most recent saved Country CIDR snapshot from disk on startup
// so blocking works immediately even before the first online sync completes.
func (e *Engine) LoadLatestSnapshot(ctx context.Context) error {
	if e.cfg.CustomFeedDir != "" {
		if ds, err := LoadFromCustomDir(e.cfg.CustomFeedDir); err == nil && (ds.TotalV4+ds.TotalV6) > 0 {
			return e.ApplyDataset(ctx, ds)
		}
	}
	runs, err := e.store.ListFeedSyncRuns(ctx, 10)
	if err != nil {
		return err
	}
	for _, r := range runs {
		if r.Status == "success" && r.SnapshotPath != "" {
			ds, err := LoadSnapshot(r.SnapshotPath)
			if err == nil {
				e.logger.Info("loaded cached Country IP snapshot",
					"path", r.SnapshotPath, "v4", ds.TotalV4, "v6", ds.TotalV6, "countries", len(ds.Countries))
				return e.ApplyDataset(ctx, ds)
			}
		}
	}
	return nil
}

// StartScheduler launches the recurring cron job that updates country IP lists regularly.
func (e *Engine) StartScheduler(ctx context.Context) error {
	sched := cron.New()
	spec := e.cfg.UpdateSchedule
	if spec == "" {
		spec = "0 3 * * *"
	}
	_, err := sched.AddFunc(spec, func() {
		syncCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if _, err := e.SyncNow(syncCtx, nil); err != nil {
			e.logger.Error("scheduled Country IP update failed", "err", err)
		}
	})
	if err != nil {
		return fmt.Errorf("invalid geoip.update_schedule %q: %w", spec, err)
	}
	sched.Start()
	e.cronSched = sched
	e.logger.Info("Country IP auto-updater scheduled", "cron", spec)
	return nil
}

func (e *Engine) Stop() {
	if e.cronSched != nil {
		e.cronSched.Stop()
	}
}

// Lookup returns the ISO-2 country code and numeric CountryID for an IPv4/IPv6 address
// in lock-free O(1) time.
func (e *Engine) Lookup(ip netip.Addr) (string, uint16, bool) {
	if !ip.IsValid() {
		return "", 0, false
	}
	ip = ip.Unmap()
	gt := e.current.Load()
	if gt == nil || gt.table == nil {
		return "", 0, false
	}
	id, ok := gt.table.Lookup(ip)
	if !ok {
		return "", 0, false
	}
	code, ok := CountryCode(id)
	return code, id, ok
}

// DatasetStats returns current loaded prefix counts per country.
func (e *Engine) DatasetStats() (totalV4, totalV6, countries int, generatedAt time.Time, source string, perCountry map[string]int) {
	gt := e.current.Load()
	perCountry = make(map[string]int)
	if gt == nil || gt.dataset == nil {
		return 0, 0, 0, time.Time{}, "", perCountry
	}
	for cc, pfxs := range gt.dataset.Countries {
		perCountry[cc] = len(pfxs)
	}
	return gt.dataset.TotalV4, gt.dataset.TotalV6, len(gt.dataset.Countries), gt.dataset.GeneratedAt, gt.dataset.Source, perCountry
}

// ApplyDataset atomically replaces the userspace bart.Table AND pushes prefixes into the
// active kernel firewall backend (eBPF double-buffered LPM_TRIE or nftables).
func (e *Engine) ApplyDataset(ctx context.Context, ds *CountryDataset) error {
	tbl := &bart.Table[uint16]{}
	var fwPrefixes []firewall.GeoPrefix

	for cc, pfxs := range ds.Countries {
		id, ok := CountryID(cc)
		if !ok {
			continue
		}
		for _, p := range pfxs {
			tbl.Insert(p, id)
			fwPrefixes = append(fwPrefixes, firewall.GeoPrefix{
				Prefix:    p,
				CountryID: id,
			})
		}
	}

	// Atomic zero-downtime swap in userspace.
	e.current.Store(&geoTable{
		table:   tbl,
		dataset: ds,
	})

	// Atomic swap in kernel eBPF/XDP or nftables backend.
	if e.fw != nil {
		if err := e.fw.SyncGeoPrefixes(ctx, fwPrefixes); err != nil {
			return fmt.Errorf("sync geo prefixes to firewall backend %s: %w", e.fw.Type(), err)
		}
	}
	return nil
}

// SyncNow fetches fresh Country IP allocations from configured free sources (RIR Delegated
// or IPdeny), validates sanity against previous snapshots, saves a new snapshot, and
// atomically hot-reloads userspace + eBPF/XDP tables.
func (e *Engine) SyncNow(ctx context.Context, targetCountries []string) (*storage.FeedSyncRun, error) {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()

	run := storage.FeedSyncRun{
		FeedName:  strings.Join(e.cfg.Sources, ","),
		Status:    "running",
		StartedAt: time.Now().UTC(),
	}

	var ds *CountryDataset
	var err error

	if e.cfg.CustomFeedDir != "" {
		ds, err = LoadFromCustomDir(e.cfg.CustomFeedDir)
	} else {
		// If explicit subset of countries is requested and ipdeny is configured, use fast ipdeny fetch;
		// otherwise download full authoritative RIR delegated registries (or fall back to IPdeny).
		for _, src := range e.cfg.Sources {
			switch strings.ToLower(src) {
			case "rir-delegated":
				ds, err = FetchRIRDataset(ctx, e.client, DefaultRIRURLs)
			case "ipdeny", "ipdeny-aggregated":
				list := targetCountries
				if len(list) == 0 {
					for _, c := range AllCountries() {
						list = append(list, c.Code)
					}
				}
				ds, err = FetchIPdenySelected(ctx, e.client, list, "")
			}
			if err == nil && ds != nil && (ds.TotalV4+ds.TotalV6) > 0 {
				break
			}
		}
	}

	now := time.Now().UTC()
	run.FinishedAt = &now

	if err != nil || ds == nil {
		run.Status = "failed"
		if err != nil {
			run.ErrorMessage = err.Error()
		} else {
			run.ErrorMessage = "no geo dataset returned"
		}
		_, _ = e.store.InsertFeedSyncRun(ctx, run)
		return &run, fmt.Errorf("country IP sync failed: %s", run.ErrorMessage)
	}

	// Pre-commit sanity check against current loaded dataset.
	prev := e.current.Load().dataset
	if err := ValidateSanity(prev, ds, e.cfg.SanityMaxDropPercent); err != nil {
		run.Status = "rejected_sanity"
		run.PrefixesV4 = ds.TotalV4
		run.PrefixesV6 = ds.TotalV6
		run.CountriesCount = len(ds.Countries)
		run.ErrorMessage = err.Error()
		_, _ = e.store.InsertFeedSyncRun(ctx, run)
		return &run, err
	}

	snapPath, err := SaveSnapshot(e.snapDir, ds)
	if err != nil {
		e.logger.Warn("failed to save geo snapshot to disk", "err", err)
	}
	if err := e.ApplyDataset(ctx, ds); err != nil {
		run.Status = "failed"
		run.ErrorMessage = err.Error()
		_, _ = e.store.InsertFeedSyncRun(ctx, run)
		return &run, err
	}

	run.FeedName = ds.Source
	run.Status = "success"
	run.PrefixesV4 = ds.TotalV4
	run.PrefixesV6 = ds.TotalV6
	run.CountriesCount = len(ds.Countries)
	run.SnapshotPath = snapPath
	id, _ := e.store.InsertFeedSyncRun(ctx, run)
	run.ID = id

	e.logger.Info("Country IP database synchronized",
		"source", ds.Source, "countries", len(ds.Countries), "v4", ds.TotalV4, "v6", ds.TotalV6)
	return &run, nil
}

// RollbackToSnapshot loads a historical snapshot by path and atomically activates it.
func (e *Engine) RollbackToSnapshot(ctx context.Context, snapshotPath string) error {
	ds, err := LoadSnapshot(snapshotPath)
	if err != nil {
		return fmt.Errorf("load snapshot %s: %w", snapshotPath, err)
	}
	return e.ApplyDataset(ctx, ds)
}

// BuildCountryCatalog merges static ISO metadata with current prefix counts for the Web UI.
type CountryCatalogItem struct {
	CountryInfo
	PrefixCount int `json:"prefix_count"`
}

func (e *Engine) CountryCatalog() []CountryCatalogItem {
	_, _, _, _, _, counts := e.DatasetStats()
	all := AllCountries()
	out := make([]CountryCatalogItem, 0, len(all))
	for _, c := range all {
		out = append(out, CountryCatalogItem{
			CountryInfo: c,
			PrefixCount: counts[c.Code],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}
