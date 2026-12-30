package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
)

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", dbPath)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite serializes writes cleanly with single connection in WAL mode
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS sites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL UNIQUE,
	upstream_url TEXT NOT NULL,
	behind_cdn INTEGER NOT NULL DEFAULT 0,
	trusted_proxies_json TEXT NOT NULL DEFAULT '[]',
	waf_mode TEXT NOT NULL DEFAULT 'enforce',
	paranoia_level INTEGER NOT NULL DEFAULT 1,
	geo_mode TEXT NOT NULL DEFAULT 'blocklist',
	admin_countries_json TEXT NOT NULL DEFAULT '[]',
	wp_hardening_json TEXT NOT NULL DEFAULT '{}',
	rate_limit_json TEXT NOT NULL DEFAULT '{}',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS geo_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	site_id INTEGER NOT NULL DEFAULT 0,
	country_code TEXT NOT NULL,
	scope_path TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL DEFAULT 'block_403',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(site_id, country_code, scope_path)
);

CREATE TABLE IF NOT EXISTS ip_entries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cidr TEXT NOT NULL,
	list_type TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT 'manual',
	reason TEXT NOT NULL DEFAULT '',
	expires_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(cidr, list_type)
);

CREATE TABLE IF NOT EXISTS custom_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	site_id INTEGER NOT NULL DEFAULT 0,
	name TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 100,
	field TEXT NOT NULL,
	operator TEXT NOT NULL,
	value TEXT NOT NULL,
	action TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	site_domain TEXT NOT NULL DEFAULT '',
	layer TEXT NOT NULL DEFAULT 'l7',
	client_ip TEXT NOT NULL,
	country_code TEXT NOT NULL DEFAULT '',
	method TEXT NOT NULL DEFAULT '',
	host TEXT NOT NULL DEFAULT '',
	uri TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	rule_id TEXT NOT NULL DEFAULT '',
	rule_msg TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	status_code INTEGER NOT NULL DEFAULT 200,
	latency_us INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(client_ip);
CREATE INDEX IF NOT EXISTS idx_events_cc ON security_events(country_code);
CREATE INDEX IF NOT EXISTS idx_events_action ON security_events(action);

CREATE TABLE IF NOT EXISTS feed_sync_runs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	feed_name TEXT NOT NULL,
	status TEXT NOT NULL,
	prefixes_v4 INTEGER NOT NULL DEFAULT 0,
	prefixes_v6 INTEGER NOT NULL DEFAULT 0,
	countries_count INTEGER NOT NULL DEFAULT 0,
	etag TEXT NOT NULL DEFAULT '',
	snapshot_path TEXT NOT NULL DEFAULT '',
	error_msg TEXT NOT NULL DEFAULT '',
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	finished_at DATETIME
);

CREATE TABLE IF NOT EXISTS pending_changes (
	id TEXT PRIMARY KEY,
	change_type TEXT NOT NULL,
	description TEXT NOT NULL,
	snapshot_json TEXT NOT NULL,
	timeout_minutes INTEGER NOT NULL DEFAULT 3,
	expires_at DATETIME NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	created_by_ip TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	resolved_at DATETIME
);

CREATE TABLE IF NOT EXISTS admin_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_sessions (
	token_hash TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	client_ip TEXT NOT NULL DEFAULT '',
	expires_at DATETIME NOT NULL,
	FOREIGN KEY(user_id) REFERENCES admin_users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS app_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

// SeedFromConfig inserts initial sites and geo rules if the database has no sites yet.
func (s *Store) SeedFromConfig(ctx context.Context, cfg *config.Config) error {
	sites, err := s.ListSites(ctx)
	if err != nil {
		return err
	}
	if len(sites) > 0 {
		return nil
	}

	// Seed kernel port scope settings from YAML on first run.
	if cfg.KernelFilter.BlockAllPorts {
		_ = s.SetSetting(ctx, "kernel_block_all_ports", "true")
	} else {
		_ = s.SetSetting(ctx, "kernel_block_all_ports", "false")
	}
	if cfg.KernelFilter.ExemptSSH {
		_ = s.SetSetting(ctx, "kernel_exempt_ssh", "true")
	} else {
		_ = s.SetSetting(ctx, "kernel_exempt_ssh", "false")
	}

	// Ensure loopback is always allowlisted by default.
	_ = s.UpsertIPEntry(ctx, IPEntry{
		CIDR:     "127.0.0.1/32",
		ListType: "allow",
		Source:   "admin_guard",
		Reason:   "Local loopback anti-lockout",
	})
	_ = s.UpsertIPEntry(ctx, IPEntry{
		CIDR:     "::1/128",
		ListType: "allow",
		Source:   "admin_guard",
		Reason:   "IPv6 loopback anti-lockout",
	})

	for _, sc := range cfg.Sites {
		site := Site{
			Domain:         sc.Domain,
			UpstreamURL:    sc.Upstream,
			BehindCDN:      sc.BehindCDN,
			TrustedProxies: sc.TrustedProxies,
			WAFMode:        sc.WAFMode,
			ParanoiaLevel:  sc.ParanoiaLevel,
			GeoMode:        sc.GeoPolicy.Mode,
			AdminCountries: sc.GeoPolicy.AdminAllowedCountries,
			WPHardening:    sc.WPHardening,
			RateLimit:      sc.RateLimit,
			Enabled:        true,
		}
		id, err := s.UpsertSite(ctx, site)
		if err != nil {
			return err
		}
		for _, cc := range sc.GeoPolicy.BlockedCountries {
			cc = strings.ToUpper(strings.TrimSpace(cc))
			if len(cc) == 2 {
				_ = s.UpsertGeoRule(ctx, GeoRule{
					SiteID:      0,
					CountryCode: cc,
					Action:      sc.GeoPolicy.DefaultBlockAction,
					Enabled:     true,
				})
			}
		}
		for _, cc := range sc.GeoPolicy.AllowedCountries {
			cc = strings.ToUpper(strings.TrimSpace(cc))
			if len(cc) == 2 {
				_ = s.UpsertGeoRule(ctx, GeoRule{
					SiteID:      id,
					CountryCode: cc,
					Action:      "allow",
					Enabled:     true,
				})
			}
		}
	}
	return nil
}

// --- Settings ---

func (s *Store) GetSetting(ctx context.Context, key, fallback string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return fallback, nil
	}
	return val, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO app_settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// --- Sites ---

func (s *Store) ListSites(ctx context.Context) ([]Site, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, domain, upstream_url, behind_cdn, trusted_proxies_json, waf_mode,
		       paranoia_level, geo_mode, admin_countries_json, wp_hardening_json,
		       rate_limit_json, enabled, updated_at
		FROM sites ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Site
	for rows.Next() {
		var site Site
		var behindCDN, enabled int
		var tpJSON, acJSON, wpJSON, rlJSON string
		if err := rows.Scan(
			&site.ID, &site.Domain, &site.UpstreamURL, &behindCDN, &tpJSON, &site.WAFMode,
			&site.ParanoiaLevel, &site.GeoMode, &acJSON, &wpJSON, &rlJSON, &enabled, &site.UpdatedAt,
		); err != nil {
			return nil, err
		}
		site.BehindCDN = behindCDN != 0
		site.Enabled = enabled != 0
		_ = json.Unmarshal([]byte(tpJSON), &site.TrustedProxies)
		_ = json.Unmarshal([]byte(acJSON), &site.AdminCountries)
		site.WPHardening = config.DefaultWPHardening()
		_ = json.Unmarshal([]byte(wpJSON), &site.WPHardening)
		_ = json.Unmarshal([]byte(rlJSON), &site.RateLimit)
		out = append(out, site)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSite(ctx context.Context, site Site) (int64, error) {
	tpJSON, _ := json.Marshal(site.TrustedProxies)
	acJSON, _ := json.Marshal(site.AdminCountries)
	wpJSON, _ := json.Marshal(site.WPHardening)
	rlJSON, _ := json.Marshal(site.RateLimit)
	if site.WAFMode == "" {
		site.WAFMode = "enforce"
	}
	if site.ParanoiaLevel <= 0 {
		site.ParanoiaLevel = 1
	}
	if site.GeoMode == "" {
		site.GeoMode = "blocklist"
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO sites (domain, upstream_url, behind_cdn, trusted_proxies_json, waf_mode,
			paranoia_level, geo_mode, admin_countries_json, wp_hardening_json, rate_limit_json, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(domain) DO UPDATE SET
			upstream_url = excluded.upstream_url,
			behind_cdn = excluded.behind_cdn,
			trusted_proxies_json = excluded.trusted_proxies_json,
			waf_mode = excluded.waf_mode,
			paranoia_level = excluded.paranoia_level,
			geo_mode = excluded.geo_mode,
			admin_countries_json = excluded.admin_countries_json,
			wp_hardening_json = excluded.wp_hardening_json,
			rate_limit_json = excluded.rate_limit_json,
			enabled = excluded.enabled,
			updated_at = CURRENT_TIMESTAMP`,
		strings.ToLower(strings.TrimSpace(site.Domain)),
		site.UpstreamURL,
		boolToInt(site.BehindCDN),
		string(tpJSON),
		site.WAFMode,
		site.ParanoiaLevel,
		site.GeoMode,
		string(acJSON),
		string(wpJSON),
		string(rlJSON),
		boolToInt(site.Enabled),
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil && id > 0 {
		return id, nil
	}
	var existingID int64
	_ = s.db.QueryRowContext(ctx, `SELECT id FROM sites WHERE domain = ?`, strings.ToLower(strings.TrimSpace(site.Domain))).Scan(&existingID)
	return existingID, nil
}

func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
	return err
}

// --- Geo Rules ---

func (s *Store) ListGeoRules(ctx context.Context) ([]GeoRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, site_id, country_code, scope_path, action, enabled, updated_at
		FROM geo_rules ORDER BY country_code ASC, scope_path ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GeoRule
	for rows.Next() {
		var r GeoRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.SiteID, &r.CountryCode, &r.ScopePath, &r.Action, &enabled, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertGeoRule(ctx context.Context, r GeoRule) error {
	cc := strings.ToUpper(strings.TrimSpace(r.CountryCode))
	if len(cc) != 2 {
		return fmt.Errorf("invalid ISO-2 country code: %q", r.CountryCode)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO geo_rules (site_id, country_code, scope_path, action, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(site_id, country_code, scope_path) DO UPDATE SET
			action = excluded.action,
			enabled = excluded.enabled,
			updated_at = CURRENT_TIMESTAMP`,
		r.SiteID, cc, strings.TrimSpace(r.ScopePath), r.Action, boolToInt(r.Enabled),
	)
	return err
}

func (s *Store) ReplaceAllGeoRules(ctx context.Context, rules []GeoRule) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM geo_rules`); err != nil {
		return err
	}
	for _, r := range rules {
		cc := strings.ToUpper(strings.TrimSpace(r.CountryCode))
		if len(cc) != 2 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO geo_rules (site_id, country_code, scope_path, action, enabled, updated_at)
			VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
			r.SiteID, cc, strings.TrimSpace(r.ScopePath), r.Action, boolToInt(r.Enabled),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteGeoRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM geo_rules WHERE id = ?`, id)
	return err
}

// --- IP Lists (Allowlist & Banlist) ---

func (s *Store) ListIPEntries(ctx context.Context, listType string) ([]IPEntry, error) {
	query := `SELECT id, cidr, list_type, source, reason, expires_at, created_at FROM ip_entries`
	var args []any
	if listType != "" {
		query += ` WHERE list_type = ? AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`
		args = append(args, listType)
	} else {
		query += ` WHERE (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IPEntry
	for rows.Next() {
		var e IPEntry
		var exp sql.NullTime
		if err := rows.Scan(&e.ID, &e.CIDR, &e.ListType, &e.Source, &e.Reason, &exp, &e.CreatedAt); err != nil {
			return nil, err
		}
		if exp.Valid {
			t := exp.Time
			e.ExpiresAt = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpsertIPEntry(ctx context.Context, e IPEntry) error {
	var exp any
	if e.ExpiresAt != nil {
		exp = e.ExpiresAt.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ip_entries (cidr, list_type, source, reason, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(cidr, list_type) DO UPDATE SET
			source = excluded.source,
			reason = excluded.reason,
			expires_at = excluded.expires_at,
			created_at = CURRENT_TIMESTAMP`,
		strings.TrimSpace(e.CIDR), e.ListType, e.Source, e.Reason, exp,
	)
	return err
}

func (s *Store) DeleteIPEntry(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ip_entries WHERE id = ?`, id)
	return err
}

func (s *Store) ReplaceAllIPEntries(ctx context.Context, entries []IPEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_entries`); err != nil {
		return err
	}
	for _, e := range entries {
		var exp any
		if e.ExpiresAt != nil {
			exp = e.ExpiresAt.UTC()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ip_entries (cidr, list_type, source, reason, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
			strings.TrimSpace(e.CIDR), e.ListType, e.Source, e.Reason, exp,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) PurgeExpiredBans(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ip_entries WHERE expires_at IS NOT NULL AND expires_at <= CURRENT_TIMESTAMP`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Custom Rules ---

func (s *Store) ListCustomRules(ctx context.Context) ([]CustomRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, site_id, name, priority, field, operator, value, action, enabled, created_at
		FROM custom_rules ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CustomRule
	for rows.Next() {
		var r CustomRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Name, &r.Priority, &r.Field, &r.Operator, &r.Value, &r.Action, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateCustomRule(ctx context.Context, r CustomRule) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO custom_rules (site_id, name, priority, field, operator, value, action, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.SiteID, r.Name, r.Priority, r.Field, r.Operator, r.Value, r.Action, boolToInt(r.Enabled),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteCustomRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM custom_rules WHERE id = ?`, id)
	return err
}

// --- Security Events & Stats ---

func (s *Store) InsertEvent(ctx context.Context, ev SecurityEvent) error {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO security_events
			(ts, site_domain, layer, client_ip, country_code, method, host, uri, user_agent, rule_id, rule_msg, action, status_code, latency_us)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.UTC(), ev.SiteDomain, ev.Layer, ev.ClientIP, ev.CountryCode, ev.Method,
		ev.Host, ev.URI, ev.UserAgent, ev.RuleID, ev.RuleMessage, ev.Action, ev.StatusCode, ev.LatencyUS,
	)
	return err
}

func (s *Store) ListEvents(ctx context.Context, limit int, actionFilter, countryFilter, ipFilter string) ([]SecurityEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var where []string
	var args []any
	if actionFilter != "" {
		where = append(where, "action = ?")
		args = append(args, actionFilter)
	}
	if countryFilter != "" {
		where = append(where, "country_code = ?")
		args = append(args, strings.ToUpper(countryFilter))
	}
	if ipFilter != "" {
		where = append(where, "client_ip LIKE ?")
		args = append(args, ipFilter+"%")
	}
	query := `SELECT id, ts, site_domain, layer, client_ip, country_code, method, host, uri, user_agent, rule_id, rule_msg, action, status_code, latency_us FROM security_events`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SecurityEvent
	for rows.Next() {
		var ev SecurityEvent
		if err := rows.Scan(
			&ev.ID, &ev.Timestamp, &ev.SiteDomain, &ev.Layer, &ev.ClientIP, &ev.CountryCode,
			&ev.Method, &ev.Host, &ev.URI, &ev.UserAgent, &ev.RuleID, &ev.RuleMessage,
			&ev.Action, &ev.StatusCode, &ev.LatencyUS,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) PruneOldEvents(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	res, err := s.db.ExecContext(ctx, `DELETE FROM security_events WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetDashboardStats(ctx context.Context) (DashboardStats, error) {
	var st DashboardStats
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events`).Scan(&st.TotalRequests)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events WHERE layer = 'l7' AND action IN ('block_403', 'drop_silent', 'rate_limit', 'xdp_ban')`).Scan(&st.BlockedL7)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events WHERE layer = 'xdp' AND action = 'xdp_drop'`).Scan(&st.BlockedXDP)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events WHERE action = 'challenge_pow'`).Scan(&st.Challenged)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_entries WHERE list_type = 'ban' AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`).Scan(&st.ActiveBans)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_entries WHERE list_type = 'allow'`).Scan(&st.ActiveAllowlist)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT country_code) FROM geo_rules WHERE enabled = 1 AND action IN ('xdp_drop', 'drop_silent', 'block_403', 'challenge_pow')`).Scan(&st.BlockedCountries)

	if emerg, err := s.GetSetting(ctx, "emergency_disabled", "false"); err == nil && emerg == "true" {
		st.EmergencyDisabled = true
	}

	// Country breakdown
	rows, err := s.db.QueryContext(ctx, `
		SELECT country_code,
		       COUNT(*) AS total,
		       SUM(CASE WHEN action IN ('block_403', 'drop_silent', 'xdp_drop', 'xdp_ban', 'rate_limit') THEN 1 ELSE 0 END) AS blocked,
		       SUM(CASE WHEN action = 'challenge_pow' THEN 1 ELSE 0 END) AS challenged
		FROM security_events
		WHERE country_code != ''
		GROUP BY country_code
		ORDER BY total DESC LIMIT 40`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var cs CountryStat
			if rows.Scan(&cs.CountryCode, &cs.Total, &cs.Blocked, &cs.Challenged) == nil {
				st.TopCountries = append(st.TopCountries, cs)
			}
		}
	}

	// Top blocked IPs
	ipRows, err := s.db.QueryContext(ctx, `
		SELECT client_ip, COUNT(*) AS cnt FROM security_events
		WHERE action IN ('block_403', 'drop_silent', 'xdp_drop', 'xdp_ban', 'rate_limit')
		GROUP BY client_ip ORDER BY cnt DESC LIMIT 10`)
	if err == nil {
		defer ipRows.Close()
		for ipRows.Next() {
			var tc TopCount
			if ipRows.Scan(&tc.Key, &tc.Count) == nil {
				st.TopBlockedIPs = append(st.TopBlockedIPs, tc)
			}
		}
	}

	// Top attacked paths
	pathRows, err := s.db.QueryContext(ctx, `
		SELECT uri, COUNT(*) AS cnt FROM security_events
		WHERE uri != '' AND action IN ('block_403', 'xdp_ban', 'rate_limit', 'challenge_pow')
		GROUP BY uri ORDER BY cnt DESC LIMIT 10`)
	if err == nil {
		defer pathRows.Close()
		for pathRows.Next() {
			var tc TopCount
			if pathRows.Scan(&tc.Key, &tc.Count) == nil {
				st.TopAttackedPaths = append(st.TopAttackedPaths, tc)
			}
		}
	}

	return st, nil
}

// --- Feed Sync History ---

func (s *Store) InsertFeedSyncRun(ctx context.Context, run FeedSyncRun) (int64, error) {
	var fin any
	if run.FinishedAt != nil {
		fin = run.FinishedAt.UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO feed_sync_runs
			(feed_name, status, prefixes_v4, prefixes_v6, countries_count, etag, snapshot_path, error_msg, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.FeedName, run.Status, run.PrefixesV4, run.PrefixesV6, run.CountriesCount,
		run.ETag, run.SnapshotPath, run.ErrorMessage, run.StartedAt.UTC(), fin,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListFeedSyncRuns(ctx context.Context, limit int) ([]FeedSyncRun, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, feed_name, status, prefixes_v4, prefixes_v6, countries_count, etag, snapshot_path, error_msg, started_at, finished_at
		FROM feed_sync_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FeedSyncRun
	for rows.Next() {
		var r FeedSyncRun
		var fin sql.NullTime
		if err := rows.Scan(&r.ID, &r.FeedName, &r.Status, &r.PrefixesV4, &r.PrefixesV6, &r.CountriesCount,
			&r.ETag, &r.SnapshotPath, &r.ErrorMessage, &r.StartedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Safe-Apply Pending Changes (Dead-Man's Switch) ---

func (s *Store) CreatePendingChange(ctx context.Context, pc PendingChange) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pending_changes
			(id, change_type, description, snapshot_json, timeout_minutes, expires_at, status, created_by_ip, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
		pc.ID, pc.ChangeType, pc.Description, pc.SnapshotJSON, pc.TimeoutMin,
		pc.ExpiresAt.UTC(), pc.CreatedByIP, pc.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) ListPendingChanges(ctx context.Context, onlyPending bool) ([]PendingChange, error) {
	q := `SELECT id, change_type, description, snapshot_json, timeout_minutes, expires_at, status, created_by_ip, created_at, resolved_at FROM pending_changes`
	if onlyPending {
		q += ` WHERE status = 'pending'`
	}
	q += ` ORDER BY created_at DESC LIMIT 20`

	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PendingChange
	for rows.Next() {
		var pc PendingChange
		var res sql.NullTime
		if err := rows.Scan(&pc.ID, &pc.ChangeType, &pc.Description, &pc.SnapshotJSON,
			&pc.TimeoutMin, &pc.ExpiresAt, &pc.Status, &pc.CreatedByIP, &pc.CreatedAt, &res); err != nil {
			return nil, err
		}
		if res.Valid {
			t := res.Time
			pc.ResolvedAt = &t
		}
		out = append(out, pc)
	}
	return out, rows.Err()
}

func (s *Store) GetPendingChange(ctx context.Context, id string) (*PendingChange, error) {
	var pc PendingChange
	var res sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, change_type, description, snapshot_json, timeout_minutes, expires_at, status, created_by_ip, created_at, resolved_at
		FROM pending_changes WHERE id = ?`, id).Scan(
		&pc.ID, &pc.ChangeType, &pc.Description, &pc.SnapshotJSON,
		&pc.TimeoutMin, &pc.ExpiresAt, &pc.Status, &pc.CreatedByIP, &pc.CreatedAt, &res,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if res.Valid {
		t := res.Time
		pc.ResolvedAt = &t
	}
	return &pc, nil
}

func (s *Store) ResolvePendingChange(ctx context.Context, id, newStatus string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE pending_changes SET status = ?, resolved_at = CURRENT_TIMESTAMP
		WHERE id = ? AND status = 'pending'`, newStatus, id)
	return err
}

// --- Admin Users & Sessions ---

func (s *Store) GetAdminUser(ctx context.Context, username string) (*AdminUser, error) {
	var u AdminUser
	var totpEnabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, totp_secret, totp_enabled, created_at
		FROM admin_users WHERE username = ?`, username).Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecret, &totpEnabled, &u.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = totpEnabled != 0
	return &u, nil
}

func (s *Store) CountAdminUsers(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&n)
	return n, err
}

func (s *Store) CreateAdminUser(ctx context.Context, u AdminUser) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_users (username, password_hash, totp_secret, totp_enabled)
		VALUES (?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.TOTPSecret, boolToInt(u.TOTPEnabled),
	)
	return err
}

func (s *Store) UpdateAdminTOTP(ctx context.Context, userID int64, secret string, enabled bool) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE admin_users SET totp_secret = ?, totp_enabled = ? WHERE id = ?`,
		secret, boolToInt(enabled), userID,
	)
	return err
}

func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, clientIP string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_sessions (token_hash, user_id, client_ip, expires_at)
		VALUES (?, ?, ?, ?)`, tokenHash, userID, clientIP, expiresAt.UTC())
	return err
}

func (s *Store) ValidateSession(ctx context.Context, tokenHash string) (int64, bool, error) {
	var userID int64
	var exp time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, expires_at FROM admin_sessions WHERE token_hash = ?`, tokenHash).Scan(&userID, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if time.Now().UTC().After(exp) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
		return 0, false, nil
	}
	return userID, true, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
