package firewallfactory

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	ebpfengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/ebpf"
	nftengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/nftables"
	noopengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/noop"
)

// NewAuto selects the highest-performance L3/L4 firewall backend permitted by the host kernel
// and privileges, gracefully degrading:
//
//	ebpf-xdp-native -> ebpf-xdp-generic -> ebpf-tc -> nftables -> userspace
func NewAuto(cfg config.KernelFilterConfig, logger *slog.Logger) firewall.Engine {
	requested := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if requested == "" {
		requested = "auto"
	}

	if requested == "userspace" {
		return noopengine.New(cfg.Interface, cfg.ProtectedPorts, "explicitly configured to userspace mode")
	}

	var tiers []firewall.BackendType
	switch requested {
	case "ebpf-xdp-native":
		tiers = []firewall.BackendType{firewall.BackendXDPNative}
	case "ebpf-xdp-generic":
		tiers = []firewall.BackendType{firewall.BackendXDPGeneric}
	case "ebpf-tc":
		tiers = []firewall.BackendType{firewall.BackendTC}
	case "nftables":
		tiers = []firewall.BackendType{firewall.BackendNFTables}
	default: // "auto"
		tiers = []firewall.BackendType{
			firewall.BackendXDPNative,
			firewall.BackendXDPGeneric,
			firewall.BackendTC,
			firewall.BackendNFTables,
		}
	}

	var reasons []string
	for _, tier := range tiers {
		switch tier {
		case firewall.BackendXDPNative, firewall.BackendXDPGeneric, firewall.BackendTC:
			eng, err := ebpfengine.New(tier, cfg, logger)
			if err == nil {
				return eng
			}
			reasons = append(reasons, fmt.Sprintf("%s: %v", tier, err))
		case firewall.BackendNFTables:
			eng, err := nftengine.New(cfg.ProtectedPorts)
			if err == nil {
				logger.Info("activated nftables kernel fallback backend", "ports", cfg.ProtectedPorts)
				return eng
			}
			reasons = append(reasons, fmt.Sprintf("nftables: %v", err))
		}
	}

	reason := strings.Join(reasons, "; ")
	logger.Warn("kernel firewall tiers unavailable; running in universal userspace L7 mode",
		"requested", requested, "reason", reason)
	return noopengine.New(cfg.Interface, cfg.ProtectedPorts, reason)
}
