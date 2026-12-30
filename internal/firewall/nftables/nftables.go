package nftables

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
)

// Engine implements Tier-3 kernel packet filtering via atomic `nft -f -` transactions.
// It creates an isolated `inet wp_local_waf` table strictly scoped to protected web ports
// (so SSH port 22 is never affected).
type Engine struct {
	mu             sync.Mutex
	nftBin         string
	ports          []uint16
	enabled        bool
	geoMode        firewall.GeoMode
	originLock     bool
	blockAllPorts  bool
	exemptSSH      bool
	geoPrefixes    []firewall.GeoPrefix
	countryActions map[uint16]firewall.GeoAction
	allowlist      []netip.Prefix
	bans           map[netip.Addr]time.Duration
}

func New(ports []uint16) (*Engine, error) {
	bin, err := exec.LookPath("nft")
	if err != nil {
		return nil, fmt.Errorf("nft binary not found: %w", err)
	}
	e := &Engine{
		nftBin:         bin,
		ports:          append([]uint16(nil), ports...),
		enabled:        true,
		exemptSSH:      true,
		countryActions: make(map[uint16]firewall.GeoAction),
		bans:           make(map[netip.Addr]time.Duration),
	}
	// Verify we have CAP_NET_ADMIN by checking table creation cleanly.
	if err := e.applyLocked(); err != nil {
		return nil, fmt.Errorf("nftables init failed: %w", err)
	}
	return e, nil
}

func (e *Engine) Type() firewall.BackendType { return firewall.BackendNFTables }

func (e *Engine) SetEnabled(enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = enabled
	return e.applyLocked()
}

func (e *Engine) SetOriginLock(originLockOnly bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.originLock = originLockOnly
	return e.applyLocked()
}

func (e *Engine) SetPortScope(blockAllPorts, exemptSSH bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blockAllPorts = blockAllPorts
	e.exemptSSH = exemptSSH
	return e.applyLocked()
}

func (e *Engine) SetGeoMode(mode firewall.GeoMode) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.geoMode = mode
	return e.applyLocked()
}

func (e *Engine) SyncGeoPrefixes(_ context.Context, prefixes []firewall.GeoPrefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.geoPrefixes = prefixes
	return e.applyLocked()
}

func (e *Engine) SetCountryActions(actions map[uint16]firewall.GeoAction) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.countryActions = make(map[uint16]firewall.GeoAction, len(actions))
	for k, v := range actions {
		e.countryActions[k] = v
	}
	return e.applyLocked()
}

func (e *Engine) SyncAllowlist(prefixes []netip.Prefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.allowlist = append([]netip.Prefix(nil), prefixes...)
	return e.applyLocked()
}

func (e *Engine) UpsertBan(ip netip.Addr, ttl time.Duration, _ uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bans[ip.Unmap()] = ttl
	return e.applyLocked()
}

func (e *Engine) RemoveBan(ip netip.Addr) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.bans, ip.Unmap())
	return e.applyLocked()
}

func (e *Engine) SyncBans(bans map[netip.Addr]time.Duration) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bans = make(map[netip.Addr]time.Duration, len(bans))
	for ip, ttl := range bans {
		e.bans[ip.Unmap()] = ttl
	}
	return e.applyLocked()
}

func (e *Engine) Stats() firewall.Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	v4, v6 := 0, 0
	for _, p := range e.geoPrefixes {
		if p.Prefix.Addr().Is4() {
			v4++
		} else {
			v6++
		}
	}
	return firewall.Stats{
		Backend:        firewall.BackendNFTables,
		Interface:      "all",
		Attached:       e.enabled,
		OriginLockOnly: e.originLock,
		ProtectedPorts: e.ports,
		BlockAllPorts:  e.blockAllPorts,
		ExemptSSH:      e.exemptSSH,
		GeoPrefixesV4:  v4,
		GeoPrefixesV6:  v6,
		AllowlistCount: len(e.allowlist),
		BanlistCount:   len(e.bans),
	}
}

func (e *Engine) StartTelemetry(context.Context, func(firewall.KernelDropEvent)) {}

func (e *Engine) Close() error {
	cmd := exec.Command(e.nftBin, "delete", "table", "inet", "wp_local_waf")
	_ = cmd.Run()
	return nil
}

func (e *Engine) applyLocked() error {
	var script strings.Builder
	script.WriteString("table inet wp_local_waf\n")
	script.WriteString("flush table inet wp_local_waf\n")
	if !e.enabled || len(e.ports) == 0 {
		return e.runNFT(script.String())
	}

	var allowV4, allowV6, dropV4, dropV6 []string
	for _, p := range e.allowlist {
		if p.Addr().Is4() {
			allowV4 = append(allowV4, p.String())
		} else {
			allowV6 = append(allowV6, p.String())
		}
	}
	for ip := range e.bans {
		if ip.Is4() {
			dropV4 = append(dropV4, ip.String())
		} else {
			dropV6 = append(dropV6, ip.String())
		}
	}
	for _, gp := range e.geoPrefixes {
		act := e.countryActions[gp.CountryID]
		if e.geoMode == firewall.GeoModeBlocklist && act == firewall.GeoActionDrop {
			if gp.Prefix.Addr().Is4() {
				dropV4 = append(dropV4, gp.Prefix.String())
			} else {
				dropV6 = append(dropV6, gp.Prefix.String())
			}
		}
	}

	portStrs := make([]string, len(e.ports))
	for i, p := range e.ports {
		portStrs[i] = strconv.Itoa(int(p))
	}
	portSet := "{ " + strings.Join(portStrs, ", ") + " }"

	script.WriteString("table inet wp_local_waf {\n")
	script.WriteString("  set allow_v4 { type ipv4_addr; flags interval; auto-merge;\n")
	if len(allowV4) > 0 {
		script.WriteString("    elements = { " + strings.Join(allowV4, ", ") + " }\n")
	}
	script.WriteString("  }\n")
	script.WriteString("  set allow_v6 { type ipv6_addr; flags interval; auto-merge;\n")
	if len(allowV6) > 0 {
		script.WriteString("    elements = { " + strings.Join(allowV6, ", ") + " }\n")
	}
	script.WriteString("  }\n")
	script.WriteString("  set drop_v4 { type ipv4_addr; flags interval; auto-merge;\n")
	if len(dropV4) > 0 {
		script.WriteString("    elements = { " + strings.Join(dropV4, ", ") + " }\n")
	}
	script.WriteString("  }\n")
	script.WriteString("  set drop_v6 { type ipv6_addr; flags interval; auto-merge;\n")
	if len(dropV6) > 0 {
		script.WriteString("    elements = { " + strings.Join(dropV6, ", ") + " }\n")
	}
	script.WriteString("  }\n")
	script.WriteString("  chain input {\n")
	script.WriteString("    type filter hook input priority -10; policy accept;\n")
	script.WriteString("    ct state established,related return\n")
	if e.blockAllPorts {
		if e.exemptSSH {
			script.WriteString("    tcp dport 22 return\n")
		}
	} else {
		script.WriteString("    tcp dport != " + portSet + " return\n")
	}
	script.WriteString("    ip saddr @allow_v4 return\n")
	script.WriteString("    ip6 saddr @allow_v6 return\n")
	if e.originLock {
		script.WriteString("    drop\n")
	} else {
		script.WriteString("    ip saddr @drop_v4 drop\n")
		script.WriteString("    ip6 saddr @drop_v6 drop\n")
	}
	script.WriteString("  }\n")
	script.WriteString("}\n")

	return e.runNFT(script.String())
}

func (e *Engine) runNFT(script string) error {
	cmd := exec.Command(e.nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
