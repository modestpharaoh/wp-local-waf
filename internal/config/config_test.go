package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigAndSaveLoadRoundTrip(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should validate cleanly: %v", err)
	}
	if cfg.Server.ProxyEnabled {
		t.Fatalf("expected ProxyEnabled=false (sidecar default)")
	}
	if !cfg.KernelFilter.ExemptSSH || cfg.KernelFilter.BlockAllPorts {
		t.Fatalf("expected ExemptSSH=true and BlockAllPorts=false by default")
	}

	tmpPath := filepath.Join(t.TempDir(), "wp-local-waf.yaml")
	cfg.KernelFilter.BlockAllPorts = true
	cfg.KernelFilter.Interface = "ens3"
	if err := Save(tmpPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(tmpPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !loaded.KernelFilter.BlockAllPorts || loaded.KernelFilter.Interface != "ens3" {
		t.Fatalf("unexpected loaded kernel filter: %+v", loaded.KernelFilter)
	}
}

func TestConfigValidationGuardrails(t *testing.T) {
	// Refuses SSH port 22 in protected_ports
	cfg := DefaultConfig()
	cfg.KernelFilter.ProtectedPorts = []uint16{80, 443, 22}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "22") {
		t.Fatalf("expected SSH port 22 validation rejection, got: %v", err)
	}

	// Refuses >8 ports (matches MAX_PROTECTED_PORTS in BPF C)
	cfg = DefaultConfig()
	cfg.KernelFilter.ProtectedPorts = []uint16{80, 443, 8080, 8081, 8082, 8083, 8084, 8085, 8086}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected >8 ports to fail validation")
	}

	// Rejects invalid backend
	cfg = DefaultConfig()
	cfg.KernelFilter.Backend = "invalid-backend"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected invalid backend error")
	}

	// Rejects invalid site waf_mode
	cfg = DefaultConfig()
	cfg.Sites[0].WAFMode = "nope"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected invalid waf_mode error")
	}
}
