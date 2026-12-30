package storage

import (
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
)

type Site struct {
	ID             int64                    `json:"id"`
	Domain         string                   `json:"domain"`
	UpstreamURL    string                   `json:"upstream_url"`
	BehindCDN      bool                     `json:"behind_cdn"`
	TrustedProxies []string                 `json:"trusted_proxies"`
	WAFMode        string                   `json:"waf_mode"` // enforce | monitor | off
	ParanoiaLevel  int                      `json:"paranoia_level"`
	GeoMode        string                   `json:"geo_mode"` // blocklist | allowlist
	AdminCountries []string                 `json:"admin_countries"`
	WPHardening    config.WPHardeningConfig `json:"wp_hardening"`
	RateLimit      config.RateLimitConfig   `json:"rate_limit"`
	Enabled        bool                     `json:"enabled"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

type GeoRule struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"site_id"` // 0 = global rule (eligible for eBPF/XDP kernel enforcement)
	CountryCode string    `json:"country_code"`
	ScopePath   string    `json:"scope_path"` // "" = entire site, "/wp-login.php", "/wp-admin"
	Action      string    `json:"action"`     // xdp_drop | block_403 | challenge_pow | rate_limit | monitor | allow
	Enabled     bool      `json:"enabled"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type IPEntry struct {
	ID        int64      `json:"id"`
	CIDR      string     `json:"cidr"`
	ListType  string     `json:"list_type"` // allow | ban
	Source    string     `json:"source"`    // manual | autoban | threatintel | admin_guard
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type CustomRule struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"site_id"` // 0 = global
	Name      string    `json:"name"`
	Priority  int       `json:"priority"`
	Field     string    `json:"field"`    // uri | user_agent | header | query | method | ip | country
	Operator  string    `json:"operator"` // equals | contains | prefix | regex
	Value     string    `json:"value"`
	Action    string    `json:"action"` // block_403 | xdp_ban | challenge_pow | allow | monitor
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

type SecurityEvent struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	SiteDomain  string    `json:"site_domain"`
	Layer       string    `json:"layer"` // xdp | l7
	ClientIP    string    `json:"client_ip"`
	CountryCode string    `json:"country_code"`
	Method      string    `json:"method"`
	Host        string    `json:"host"`
	URI         string    `json:"uri"`
	UserAgent   string    `json:"user_agent"`
	RuleID      string    `json:"rule_id"`
	RuleMessage string    `json:"rule_message"`
	Action      string    `json:"action"` // allow | block_403 | xdp_drop | challenge_pow | rate_limit | monitor
	StatusCode  int       `json:"status_code"`
	LatencyUS   int64     `json:"latency_us"`
}

type FeedSyncRun struct {
	ID             int64      `json:"id"`
	FeedName       string     `json:"feed_name"`
	Status         string     `json:"status"` // running | success | rejected_sanity | failed
	PrefixesV4     int        `json:"prefixes_v4"`
	PrefixesV6     int        `json:"prefixes_v6"`
	CountriesCount int        `json:"countries_count"`
	ETag           string     `json:"etag,omitempty"`
	SnapshotPath   string     `json:"snapshot_path,omitempty"`
	ErrorMessage   string     `json:"error_message,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// PendingChange persists a Safe-Apply auto-rollback checkpoint so even a daemon restart
// cannot bypass automatic rollback if an admin accidentally locks themselves out.
type PendingChange struct {
	ID           string     `json:"id"`
	ChangeType   string     `json:"change_type"` // geo_policy | ip_list | site_policy | kernel_config
	Description  string     `json:"description"`
	SnapshotJSON string     `json:"snapshot_json"`
	TimeoutMin   int        `json:"timeout_minutes"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Status       string     `json:"status"` // pending | confirmed | rolled_back
	CreatedByIP  string     `json:"created_by_ip"`
	CreatedAt    time.Time  `json:"created_at"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
}

type AdminUser struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	TOTPSecret   string    `json:"-"`
	TOTPEnabled  bool      `json:"totp_enabled"`
	CreatedAt    time.Time `json:"created_at"`
}

type CountryStat struct {
	CountryCode string `json:"country_code"`
	Total       int64  `json:"total"`
	Blocked     int64  `json:"blocked"`
	Challenged  int64  `json:"challenged"`
}

type DashboardStats struct {
	TotalRequests     int64         `json:"total_requests"`
	BlockedL7         int64         `json:"blocked_l7"`
	BlockedXDP        int64         `json:"blocked_xdp"`
	Challenged        int64         `json:"challenged"`
	ActiveBans        int64         `json:"active_bans"`
	ActiveAllowlist   int64         `json:"active_allowlist"`
	BlockedCountries  int64         `json:"blocked_countries"`
	TopCountries      []CountryStat `json:"top_countries"`
	TopBlockedIPs     []TopCount    `json:"top_blocked_ips"`
	TopAttackedPaths  []TopCount    `json:"top_attacked_paths"`
	EmergencyDisabled bool          `json:"emergency_disabled"`
}

type TopCount struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}
