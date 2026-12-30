package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config is the top-level declarative configuration for wp-local-waf.
type Config struct {
	Server       ServerConfig       `yaml:"server" json:"server"`
	KernelFilter KernelFilterConfig `yaml:"kernel_filter" json:"kernel_filter"`
	GeoIP        GeoIPConfig        `yaml:"geoip" json:"geoip"`
	SafeApply    SafeApplyConfig    `yaml:"safe_apply" json:"safe_apply"`
	Sites        []SiteConfig       `yaml:"sites" json:"sites"`
}

type ServerConfig struct {
	// ProxyEnabled controls whether wp-local-waf binds HTTPAddr/HTTPSAddr as a reverse proxy.
	// Set false (Recommended for VPS Sidecar Mode) to leave Apache/Nginx & SSL certs untouched
	// while still running eBPF/XDP kernel filtering + Country IP updater + Admin API for the WP plugin.
	ProxyEnabled      bool   `yaml:"proxy_enabled" json:"proxy_enabled"`
	HTTPAddr          string `yaml:"http_addr" json:"http_addr"`
	HTTPSAddr         string `yaml:"https_addr" json:"https_addr"`
	AdminAddr         string `yaml:"admin_addr" json:"admin_addr"`
	DataDir           string `yaml:"data_dir" json:"data_dir"`
	TLSCertFile       string `yaml:"tls_cert_file,omitempty" json:"tls_cert_file,omitempty"`
	TLSKeyFile        string `yaml:"tls_key_file,omitempty" json:"tls_key_file,omitempty"`
	AdminDefaultUser  string `yaml:"admin_default_user" json:"admin_default_user"`
	AdminDefaultPass  string `yaml:"admin_default_pass,omitempty" json:"admin_default_pass,omitempty"`
	EventRetentionDay int    `yaml:"event_retention_days" json:"event_retention_days"`
}

type KernelFilterConfig struct {
	// Backend selects the L3/L4 enforcement tier:
	// auto | ebpf-xdp-native | ebpf-xdp-generic | ebpf-tc | nftables | userspace
	Backend          string          `yaml:"backend" json:"backend"`
	Interface        string          `yaml:"interface" json:"interface"`
	ProtectedPorts   []uint16        `yaml:"protected_ports" json:"protected_ports"`
	BlockAllPorts    bool            `yaml:"block_all_ports" json:"block_all_ports"`
	ExemptSSH        bool            `yaml:"exempt_ssh" json:"exempt_ssh"`
	PersistOnRestart bool            `yaml:"persist_on_restart" json:"persist_on_restart"`
	L4RateLimit      L4RateLimitConf `yaml:"l4_rate_limit" json:"l4_rate_limit"`
}

type L4RateLimitConf struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	PPSPerIP uint32 `yaml:"pps_per_ip" json:"pps_per_ip"`
	Burst    uint32 `yaml:"burst" json:"burst"`
}

type GeoIPConfig struct {
	UpdateSchedule         string   `yaml:"update_schedule" json:"update_schedule"`
	Sources                []string `yaml:"sources" json:"sources"`
	SanityMaxDropPercent   int      `yaml:"sanity_max_drop_percent" json:"sanity_max_drop_percent"`
	VerifiedGoodBotsBypass bool     `yaml:"verified_good_bots_bypass" json:"verified_good_bots_bypass"`
	AutoSyncOnStartup      bool     `yaml:"auto_sync_on_startup" json:"auto_sync_on_startup"`
	CustomFeedDir          string   `yaml:"custom_feed_dir,omitempty" json:"custom_feed_dir,omitempty"`
}

type SafeApplyConfig struct {
	EnabledByDefault bool `yaml:"enabled_by_default" json:"enabled_by_default"`
	DefaultMinutes   int  `yaml:"default_minutes" json:"default_minutes"`
	MinMinutes       int  `yaml:"min_minutes" json:"min_minutes"`
	MaxMinutes       int  `yaml:"max_minutes" json:"max_minutes"`
}

type SiteConfig struct {
	Domain         string            `yaml:"domain" json:"domain"`
	Upstream       string            `yaml:"upstream" json:"upstream"`
	BehindCDN      bool              `yaml:"behind_cdn" json:"behind_cdn"`
	TrustedProxies []string          `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
	WAFMode        string            `yaml:"waf_mode" json:"waf_mode"` // enforce | monitor | off
	ParanoiaLevel  int               `yaml:"paranoia_level" json:"paranoia_level"`
	GeoPolicy      GeoPolicyConfig   `yaml:"geo_policy" json:"geo_policy"`
	WPHardening    WPHardeningConfig `yaml:"wp_hardening" json:"wp_hardening"`
	RateLimit      RateLimitConfig   `yaml:"rate_limit" json:"rate_limit"`
}

type GeoPolicyConfig struct {
	Mode                  string   `yaml:"mode" json:"mode"` // blocklist | allowlist
	BlockedCountries      []string `yaml:"blocked_countries,omitempty" json:"blocked_countries,omitempty"`
	AllowedCountries      []string `yaml:"allowed_countries,omitempty" json:"allowed_countries,omitempty"`
	AdminAllowedCountries []string `yaml:"admin_allowed_countries,omitempty" json:"admin_allowed_countries,omitempty"`
	DefaultBlockAction    string   `yaml:"default_block_action" json:"default_block_action"` // xdp_drop | block_403 | challenge_pow | monitor
}

type WPHardeningConfig struct {
	BlockXMLRPC             bool     `yaml:"block_xmlrpc" json:"block_xmlrpc"`
	BlockUserEnumeration    bool     `yaml:"block_user_enumeration" json:"block_user_enumeration"`
	BlockSensitiveFiles     bool     `yaml:"block_sensitive_files" json:"block_sensitive_files"`
	BlockUploadsPHP         bool     `yaml:"block_uploads_php" json:"block_uploads_php"`
	LoginBruteForceProtect  bool     `yaml:"login_brute_force_protect" json:"login_brute_force_protect"`
	LoginMaxAttempts        int      `yaml:"login_max_attempts" json:"login_max_attempts"`
	LoginWindowSeconds      int      `yaml:"login_window_seconds" json:"login_window_seconds"`
	LoginBanMinutes         int      `yaml:"login_ban_minutes" json:"login_ban_minutes"`
	BannedLoginUsernames    []string `yaml:"banned_login_usernames,omitempty" json:"banned_login_usernames,omitempty"`
	InjectSecurityHeaders   bool     `yaml:"inject_security_headers" json:"inject_security_headers"`
	EnableOWASPCoraza       bool     `yaml:"enable_owasp_coraza" json:"enable_owasp_coraza"`
	EnableVirtualPatches    bool     `yaml:"enable_virtual_patches" json:"enable_virtual_patches"`
	EnablePoWChallenge      bool     `yaml:"enable_pow_challenge" json:"enable_pow_challenge"`
	PoWDifficultyBits       int      `yaml:"pow_difficulty_bits" json:"pow_difficulty_bits"`
	HoneypotPaths           []string `yaml:"honeypot_paths,omitempty" json:"honeypot_paths,omitempty"`
	AutoBanOnCriticalAttack bool     `yaml:"auto_ban_on_critical_attack" json:"auto_ban_on_critical_attack"`
	AutoBanMinutes          int      `yaml:"auto_ban_minutes" json:"auto_ban_minutes"`
}

type RateLimitConfig struct {
	Enabled        bool `yaml:"enabled" json:"enabled"`
	RequestsPerMin int  `yaml:"requests_per_min" json:"requests_per_min"`
	Burst          int  `yaml:"burst" json:"burst"`
}

// DefaultWPHardening returns sensible WordPress protection defaults.
func DefaultWPHardening() WPHardeningConfig {
	return WPHardeningConfig{
		BlockXMLRPC:             true,
		BlockUserEnumeration:    true,
		BlockSensitiveFiles:     true,
		BlockUploadsPHP:         true,
		LoginBruteForceProtect:  true,
		LoginMaxAttempts:        5,
		LoginWindowSeconds:      300,
		LoginBanMinutes:         30,
		BannedLoginUsernames:    []string{"admin", "root", "test", "administrator"},
		InjectSecurityHeaders:   true,
		EnableOWASPCoraza:       true,
		EnableVirtualPatches:    true,
		EnablePoWChallenge:      true,
		PoWDifficultyBits:       16,
		HoneypotPaths:           []string{"/wp-backup.zip", "/phpmyadmin", "/.env", "/wp-config.php.bak"},
		AutoBanOnCriticalAttack: true,
		AutoBanMinutes:          60,
	}
}

// DefaultConfig returns a safe, ready-to-run local development configuration.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			ProxyEnabled:      false,
			HTTPAddr:          ":8080",
			HTTPSAddr:         "",
			AdminAddr:         "127.0.0.1:8443",
			DataDir:           "./data",
			AdminDefaultUser:  "admin",
			EventRetentionDay: 30,
		},
		KernelFilter: KernelFilterConfig{
			Backend:          "auto",
			Interface:        "eth0",
			ProtectedPorts:   []uint16{80, 443},
			BlockAllPorts:    false,
			ExemptSSH:        true,
			PersistOnRestart: false,
			L4RateLimit: L4RateLimitConf{
				Enabled:  true,
				PPSPerIP: 150,
				Burst:    300,
			},
		},
		GeoIP: GeoIPConfig{
			UpdateSchedule:         "0 3 * * *",
			Sources:                []string{"ipdeny", "rir-delegated"},
			SanityMaxDropPercent:   50,
			VerifiedGoodBotsBypass: true,
			AutoSyncOnStartup:      false,
		},
		SafeApply: SafeApplyConfig{
			EnabledByDefault: true,
			DefaultMinutes:   3,
			MinMinutes:       1,
			MaxMinutes:       60,
		},
		Sites: []SiteConfig{
			{
				Domain:        "localhost",
				Upstream:      "http://127.0.0.1:8081",
				BehindCDN:     false,
				WAFMode:       "enforce",
				ParanoiaLevel: 1,
				GeoPolicy: GeoPolicyConfig{
					Mode:               "blocklist",
					DefaultBlockAction: "block_403",
				},
				WPHardening: DefaultWPHardening(),
				RateLimit: RateLimitConfig{
					Enabled:        true,
					RequestsPerMin: 120,
					Burst:          30,
				},
			},
		},
	}
}

// Load reads and validates a YAML configuration file. If path is empty or does not exist,
// DefaultConfig is returned.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, cfg.Validate()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, cfg.Validate()
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse yaml %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Save writes the configuration to disk atomically.
func Save(path string, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) applyDefaults() {
	if c.Server.HTTPAddr == "" {
		c.Server.HTTPAddr = ":8080"
	}
	if c.Server.AdminAddr == "" {
		c.Server.AdminAddr = "127.0.0.1:8443"
	}
	if c.Server.DataDir == "" {
		c.Server.DataDir = "./data"
	}
	if c.Server.AdminDefaultUser == "" {
		c.Server.AdminDefaultUser = "admin"
	}
	if c.Server.EventRetentionDay <= 0 {
		c.Server.EventRetentionDay = 30
	}
	if c.KernelFilter.Backend == "" {
		c.KernelFilter.Backend = "auto"
	}
	if len(c.KernelFilter.ProtectedPorts) == 0 {
		c.KernelFilter.ProtectedPorts = []uint16{80, 443}
	}
	if c.GeoIP.UpdateSchedule == "" {
		c.GeoIP.UpdateSchedule = "0 3 * * *"
	}
	if len(c.GeoIP.Sources) == 0 {
		c.GeoIP.Sources = []string{"ipdeny", "rir-delegated"}
	}
	if c.GeoIP.SanityMaxDropPercent <= 0 {
		c.GeoIP.SanityMaxDropPercent = 50
	}
	if c.SafeApply.DefaultMinutes <= 0 {
		c.SafeApply.DefaultMinutes = 3
	}
	if c.SafeApply.MinMinutes <= 0 {
		c.SafeApply.MinMinutes = 1
	}
	if c.SafeApply.MaxMinutes <= 0 {
		c.SafeApply.MaxMinutes = 60
	}
	for i := range c.Sites {
		if c.Sites[i].WAFMode == "" {
			c.Sites[i].WAFMode = "monitor"
		}
		if c.Sites[i].ParanoiaLevel <= 0 {
			c.Sites[i].ParanoiaLevel = 1
		}
		if c.Sites[i].GeoPolicy.Mode == "" {
			c.Sites[i].GeoPolicy.Mode = "blocklist"
		}
		if c.Sites[i].GeoPolicy.DefaultBlockAction == "" {
			c.Sites[i].GeoPolicy.DefaultBlockAction = "block_403"
		}
		if c.Sites[i].WPHardening.PoWDifficultyBits <= 0 {
			c.Sites[i].WPHardening.PoWDifficultyBits = 16
		}
		if c.Sites[i].WPHardening.LoginMaxAttempts <= 0 {
			c.Sites[i].WPHardening.LoginMaxAttempts = 5
		}
		if c.Sites[i].WPHardening.LoginWindowSeconds <= 0 {
			c.Sites[i].WPHardening.LoginWindowSeconds = 300
		}
		if c.Sites[i].WPHardening.LoginBanMinutes <= 0 {
			c.Sites[i].WPHardening.LoginBanMinutes = 30
		}
	}
}

func (c *Config) Validate() error {
	switch c.KernelFilter.Backend {
	case "auto", "ebpf-xdp-native", "ebpf-xdp-generic", "ebpf-tc", "nftables", "userspace":
	default:
		return fmt.Errorf("invalid kernel_filter.backend %q", c.KernelFilter.Backend)
	}
	for _, p := range c.KernelFilter.ProtectedPorts {
		if p == 22 {
			return fmt.Errorf("refusing to add SSH port 22 to kernel_filter.protected_ports (anti-lockout safety)")
		}
		if p == 0 {
			return fmt.Errorf("invalid port 0 in kernel_filter.protected_ports")
		}
	}
	if len(c.KernelFilter.ProtectedPorts) > 8 {
		return fmt.Errorf("kernel_filter.protected_ports supports at most 8 ports (got %d)", len(c.KernelFilter.ProtectedPorts))
	}
	if c.GeoIP.SanityMaxDropPercent < 5 || c.GeoIP.SanityMaxDropPercent > 100 {
		return fmt.Errorf("geoip.sanity_max_drop_percent must be between 5 and 100")
	}
	for i, s := range c.Sites {
		if s.Domain == "" {
			return fmt.Errorf("sites[%d].domain is required", i)
		}
		if s.Upstream == "" {
			return fmt.Errorf("sites[%d].upstream is required", i)
		}
		switch s.WAFMode {
		case "enforce", "monitor", "off":
		default:
			return fmt.Errorf("sites[%d].waf_mode invalid: %q", i, s.WAFMode)
		}
		switch s.GeoPolicy.Mode {
		case "blocklist", "allowlist":
		default:
			return fmt.Errorf("sites[%d].geo_policy.mode invalid: %q", i, s.GeoPolicy.Mode)
		}
	}
	return nil
}
