package firewall

import (
	"context"
	"net/netip"
	"time"
)

// BackendType identifies which L3/L4 enforcement tier is active.
type BackendType string

const (
	BackendXDPNative  BackendType = "ebpf-xdp-native"
	BackendXDPGeneric BackendType = "ebpf-xdp-generic"
	BackendTC         BackendType = "ebpf-tc"
	BackendNFTables   BackendType = "nftables"
	BackendUserspace  BackendType = "userspace"
)

// GeoMode mirrors the kernel BPF geo matching mode.
type GeoMode uint8

const (
	GeoModeBlocklist GeoMode = 0
	GeoModeAllowlist GeoMode = 1
)

// GeoAction is the action taken by the kernel filter for a country code.
type GeoAction uint8

const (
	GeoActionPass GeoAction = 0
	GeoActionDrop GeoAction = 1
)

// GeoPrefix associates an IPv4 or IPv6 CIDR prefix with a numeric country ID (1..255).
type GeoPrefix struct {
	Prefix    netip.Prefix
	CountryID uint16
}

// KernelDropEvent is emitted from the eBPF RingBuf (sampled) for live dashboard telemetry.
type KernelDropEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	SrcIP       string    `json:"src_ip"`
	DstPort     uint16    `json:"dst_port"`
	CountryID   uint16    `json:"country_id"`
	CountryCode string    `json:"country_code"`
	Reason      string    `json:"reason"`
}

// Stats holds real-time L3/L4 packet and byte counters from the active backend.
type Stats struct {
	Backend            BackendType `json:"backend"`
	Interface          string      `json:"interface"`
	Attached           bool        `json:"attached"`
	OriginLockOnly     bool        `json:"origin_lock_only"`
	ProtectedPorts     []uint16    `json:"protected_ports"`
	BlockAllPorts      bool        `json:"block_all_ports"`
	ExemptSSH          bool        `json:"exempt_ssh"`
	ActiveGeoSlot      uint32      `json:"active_geo_slot"`
	GeoPrefixesV4      int         `json:"geo_prefixes_v4"`
	GeoPrefixesV6      int         `json:"geo_prefixes_v6"`
	AllowlistCount     int         `json:"allowlist_count"`
	BanlistCount       int         `json:"banlist_count"`
	PacketsPassed      uint64      `json:"packets_passed"`
	PacketsDroppedGeo  uint64      `json:"packets_dropped_geo"`
	PacketsDroppedBan  uint64      `json:"packets_dropped_ban"`
	PacketsDroppedRate uint64      `json:"packets_dropped_rate"`
	PacketsDroppedOrig uint64      `json:"packets_dropped_origin"`
	BytesDroppedTotal  uint64      `json:"bytes_dropped_total"`
	FallbackReason     string      `json:"fallback_reason,omitempty"`
}

// Engine is the pluggable L3/L4 firewall backend interface implemented by
// eBPF/XDP, eBPF/TC, nftables, and the userspace no-op fallback.
type Engine interface {
	Type() BackendType
	SetEnabled(enabled bool) error
	SetOriginLock(originLockOnly bool) error
	SetPortScope(blockAllPorts, exemptSSH bool) error
	SetGeoMode(mode GeoMode) error
	// SyncGeoPrefixes atomically swaps the full IPv4/IPv6 country prefix table
	// (double-buffered LPM_TRIE in eBPF, atomic transaction in nftables).
	SyncGeoPrefixes(ctx context.Context, prefixes []GeoPrefix) error
	// SetCountryActions updates per-country DROP/PASS bits in O(1) without rebuilding tries.
	SetCountryActions(actions map[uint16]GeoAction) error
	// SyncAllowlist replaces the highest-priority allowlist prefixes (admin IPs, RFC1918, CDN ranges).
	SyncAllowlist(prefixes []netip.Prefix) error
	// UpsertBan inserts or updates a dynamic IP ban with optional TTL (0 = permanent until removed).
	UpsertBan(ip netip.Addr, ttl time.Duration, reasonID uint32) error
	// RemoveBan removes an IP from the active kernel banlist.
	RemoveBan(ip netip.Addr) error
	// SyncBans reconciles a full ban set (used on startup or Safe-Apply rollback).
	SyncBans(bans map[netip.Addr]time.Duration) error
	// Stats returns live kernel or backend metrics.
	Stats() Stats
	// StartTelemetry streams sampled kernel drop events until ctx is cancelled.
	StartTelemetry(ctx context.Context, onEvent func(KernelDropEvent))
	// Close detaches hooks (unless configured to persist) and releases kernel file descriptors.
	Close() error
}
