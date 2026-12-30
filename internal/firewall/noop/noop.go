package noop

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
)

// Engine is the universal userspace fallback backend (zero root/kernel privileges required).
// Geo blocking and IP bans are enforced inside the L7 reverse proxy while this engine keeps
// unified status telemetry consistent for the dashboard.
type Engine struct {
	mu             sync.RWMutex
	iface          string
	ports          []uint16
	fallbackReason string
	originLock     bool
	blockAllPorts  bool
	exemptSSH      bool
	geoV4          int
	geoV6          int
	allowCount     int
	banCount       int
}

func New(iface string, ports []uint16, fallbackReason string) *Engine {
	cp := make([]uint16, len(ports))
	copy(cp, ports)
	return &Engine{
		iface:          iface,
		ports:          cp,
		fallbackReason: fallbackReason,
		exemptSSH:      true,
	}
}

func (e *Engine) Type() firewall.BackendType { return firewall.BackendUserspace }
func (e *Engine) SetEnabled(bool) error      { return nil }

func (e *Engine) SetOriginLock(originLockOnly bool) error {
	e.mu.Lock()
	e.originLock = originLockOnly
	e.mu.Unlock()
	return nil
}

func (e *Engine) SetPortScope(blockAllPorts, exemptSSH bool) error {
	e.mu.Lock()
	e.blockAllPorts = blockAllPorts
	e.exemptSSH = exemptSSH
	e.mu.Unlock()
	return nil
}

func (e *Engine) SetGeoMode(firewall.GeoMode) error { return nil }

func (e *Engine) SyncGeoPrefixes(_ context.Context, prefixes []firewall.GeoPrefix) error {
	v4, v6 := 0, 0
	for _, p := range prefixes {
		if p.Prefix.Addr().Is4() {
			v4++
		} else {
			v6++
		}
	}
	e.mu.Lock()
	e.geoV4 = v4
	e.geoV6 = v6
	e.mu.Unlock()
	return nil
}

func (e *Engine) SetCountryActions(map[uint16]firewall.GeoAction) error { return nil }

func (e *Engine) SyncAllowlist(prefixes []netip.Prefix) error {
	e.mu.Lock()
	e.allowCount = len(prefixes)
	e.mu.Unlock()
	return nil
}

func (e *Engine) UpsertBan(netip.Addr, time.Duration, uint32) error {
	e.mu.Lock()
	e.banCount++
	e.mu.Unlock()
	return nil
}

func (e *Engine) RemoveBan(netip.Addr) error {
	e.mu.Lock()
	if e.banCount > 0 {
		e.banCount--
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) SyncBans(bans map[netip.Addr]time.Duration) error {
	e.mu.Lock()
	e.banCount = len(bans)
	e.mu.Unlock()
	return nil
}

func (e *Engine) Stats() firewall.Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return firewall.Stats{
		Backend:        firewall.BackendUserspace,
		Interface:      e.iface,
		Attached:       false,
		OriginLockOnly: e.originLock,
		ProtectedPorts: e.ports,
		BlockAllPorts:  e.blockAllPorts,
		ExemptSSH:      e.exemptSSH,
		GeoPrefixesV4:  e.geoV4,
		GeoPrefixesV6:  e.geoV6,
		AllowlistCount: e.allowCount,
		BanlistCount:   e.banCount,
		FallbackReason: e.fallbackReason,
	}
}

func (e *Engine) StartTelemetry(context.Context, func(firewall.KernelDropEvent)) {}
func (e *Engine) Close() error                                                  { return nil }
