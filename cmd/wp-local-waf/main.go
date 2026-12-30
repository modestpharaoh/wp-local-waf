package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/api"
	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	ebpfengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/ebpf"
	firewallfactory "github.com/modestpharaoh/wp-local-waf/internal/firewall/factory"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
	"github.com/modestpharaoh/wp-local-waf/internal/proxy"
	"github.com/modestpharaoh/wp-local-waf/internal/safeapply"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
	"github.com/modestpharaoh/wp-local-waf/internal/version"
	"github.com/modestpharaoh/wp-local-waf/internal/waf"
	"github.com/modestpharaoh/wp-local-waf/internal/webui"
)

func main() {
	if len(os.Args) < 2 {
		runServe(os.Args[1:])
		return
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "emergency-disable":
		runEmergencyDisable(os.Args[2:])
	case "allow-ip":
		runAllowIP(os.Args[2:])
	case "check-ebpf":
		runCheckEBPF()
	case "version", "-v", "--version":
		fmt.Printf("wp-local-waf %s\n", version.ServiceVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		// Support flags directly like `wp-local-waf -config ...`
		runServe(os.Args[1:])
	}
}

func printUsage() {
	fmt.Printf(`WP-Local-WAF %s — Self-Hosted WordPress WAF with Automated Country Blocking & Optional Kernel eBPF/XDP

Usage:
  wp-local-waf serve [-config wp-local-waf.yaml]   Start L7 proxy, Country IP updater, optional eBPF/XDP, and Web Dashboard
  wp-local-waf version                             Print service version (controlled by SERVICE_VERSION)
  wp-local-waf check-ebpf                          Inspect host BTF support and embedded eBPF/XDP ELF program
  wp-local-waf emergency-disable [-config ...]     Immediately enable emergency pass-through bypass in SQLite
  wp-local-waf allow-ip [-config ...] <IP/CIDR>    Add an emergency anti-lockout allowlist IP/CIDR directly in SQLite
`, version.ServiceVersion)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "wp-local-waf.yaml", "path to YAML configuration file")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dbPath := filepath.Join(cfg.Server.DataDir, "wp-local-waf.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		logger.Error("failed to open SQLite store", "path", dbPath, "err", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	if err := store.SeedFromConfig(ctx, cfg); err != nil {
		logger.Error("failed to seed initial config", "err", err)
		os.Exit(1)
	}

	initPass, err := api.EnsureDefaultAdmin(ctx, store, cfg.Server.AdminDefaultUser, cfg.Server.AdminDefaultPass, logger)
	if err != nil {
		logger.Error("failed to initialize admin user", "err", err)
		os.Exit(1)
	}
	if initPass != "" {
		fmt.Printf("\n============================================================\n")
		fmt.Printf("  WP-Local-WAF Initial Admin Dashboard Credentials\n")
		fmt.Printf("  URL:      http://%s\n", cfg.Server.AdminAddr)
		fmt.Printf("  Username: %s\n", cfg.Server.AdminDefaultUser)
		fmt.Printf("  Password: %s\n", initPass)
		fmt.Printf("============================================================\n\n")
	}

	// 1. Initialize pluggable L3/L4 kernel firewall (eBPF XDP Native -> Generic -> TC -> nftables -> Userspace).
	fw := firewallfactory.NewAuto(cfg.KernelFilter, logger)
	defer func() { _ = fw.Close() }()

	// 2. Initialize Country IP Engine & Scheduler.
	geoEngine := geoip.NewEngine(cfg.GeoIP, cfg.Server.DataDir, store, fw, logger)
	if err := geoEngine.LoadLatestSnapshot(ctx); err != nil {
		logger.Warn("could not load cached GeoIP snapshot", "err", err)
	}
	if err := geoEngine.StartScheduler(ctx); err != nil {
		logger.Warn("failed to start GeoIP cron scheduler", "err", err)
	}
	defer geoEngine.Stop()

	if cfg.GeoIP.AutoSyncOnStartup {
		go func() {
			syncCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			if _, err := geoEngine.SyncNow(syncCtx, nil); err != nil {
				logger.Warn("startup Country IP sync skipped/failed (offline or upstream error)", "err", err)
			}
		}()
	}

	// 3. Initialize Layer 7 OWASP Coraza, WP Hardener, and PoW Bot Shield.
	corazaEngine, err := waf.NewCorazaEngine("")
	if err != nil {
		logger.Error("failed to initialize OWASP Coraza engine", "err", err)
		os.Exit(1)
	}
	hardener := waf.NewWPHardener()
	botShield := waf.NewBotShield(nil)
	wsHub := api.NewWSHub()

	wafProxy := proxy.NewWAFProxy(store, geoEngine, fw, corazaEngine, hardener, botShield, logger, func(ev storage.SecurityEvent) {
		wsHub.Broadcast("traffic", ev)
	})
	defer wafProxy.Close()

	// 4. Initialize Safe-Apply Timed Auto-Rollback Manager (dead-man's switch) and recover pending timers.
	safeMgr := safeapply.NewManager(
		store,
		wafProxy.Reconcile,
		logger,
		cfg.SafeApply.DefaultMinutes,
		cfg.SafeApply.MinMinutes,
		cfg.SafeApply.MaxMinutes,
	)
	defer safeMgr.Close()

	if err := safeMgr.RecoverPending(ctx); err != nil {
		logger.Warn("Safe-Apply startup recovery encountered error", "err", err)
	}
	if err := wafProxy.Reconcile(ctx); err != nil {
		logger.Error("initial policy reconciliation failed", "err", err)
		os.Exit(1)
	}

	// 5. Stream kernel eBPF RingBuf drops into SQLite + live WebSocket hub.
	go fw.StartTelemetry(ctx, func(ke firewall.KernelDropEvent) {
		ev := storage.SecurityEvent{
			Timestamp:   ke.Timestamp,
			Layer:       "xdp",
			ClientIP:    ke.SrcIP,
			CountryCode: ke.CountryCode,
			RuleID:      ke.Reason,
			RuleMessage: fmt.Sprintf("Kernel eBPF dropped packet to port %d", ke.DstPort),
			Action:      "xdp_drop",
			StatusCode:  0,
		}
		wsHub.Broadcast("traffic", ev)
		_ = store.InsertEvent(context.Background(), ev)
	})

	// 6. Background maintenance (expire old bans, prune old logs).
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if n, _ := store.PurgeExpiredBans(ctx); n > 0 {
					_ = wafProxy.Reconcile(ctx)
				}
				_, _ = store.PruneOldEvents(ctx, cfg.Server.EventRetentionDay)
			}
		}
	}()

	// 7. Start Admin Dashboard Server + L7 Reverse Proxy Servers.
	adminSrv := api.NewServer(cfg, store, geoEngine, fw, wafProxy, safeMgr, wsHub, webui.FS(), logger)
	adminHTTP := &http.Server{
		Addr:              cfg.Server.AdminAddr,
		Handler:           adminSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 3)
	go func() {
		logger.Info("Admin Dashboard & WP Plugin API listening", "addr", "http://"+cfg.Server.AdminAddr, "kernel_backend", fw.Type())
		if err := adminHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	var proxyHTTP, proxyHTTPS *http.Server
	if cfg.Server.ProxyEnabled {
		proxyHTTP = &http.Server{
			Addr:              cfg.Server.HTTPAddr,
			Handler:           wafProxy,
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			logger.Info("WordPress WAF Reverse Proxy listening", "addr", cfg.Server.HTTPAddr, "kernel_backend", fw.Type())
			if err := proxyHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http proxy: %w", err)
			}
		}()

		if cfg.Server.HTTPSAddr != "" && cfg.Server.TLSCertFile != "" && cfg.Server.TLSKeyFile != "" {
			proxyHTTPS = &http.Server{
				Addr:              cfg.Server.HTTPSAddr,
				Handler:           wafProxy,
				ReadHeaderTimeout: 15 * time.Second,
			}
			go func() {
				logger.Info("WordPress WAF HTTPS Proxy listening", "addr", cfg.Server.HTTPSAddr)
				if err := proxyHTTPS.ListenAndServeTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("https proxy: %w", err)
				}
			}()
		}
	} else {
		logger.Info("Running in Kernel eBPF/XDP Sidecar Mode (reverse proxy disabled; Apache/Nginx & SSL certs untouched)",
			"kernel_backend", fw.Type(), "protected_ports", cfg.KernelFilter.ProtectedPorts)
	}

	select {
	case <-ctx.Done():
		logger.Info("shutting down cleanly...")
	case err := <-errCh:
		logger.Error("fatal server error", "err", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if proxyHTTP != nil {
		_ = proxyHTTP.Shutdown(shutCtx)
	}
	if proxyHTTPS != nil {
		_ = proxyHTTPS.Shutdown(shutCtx)
	}
	_ = adminHTTP.Shutdown(shutCtx)
}

func runEmergencyDisable(args []string) {
	fs := flag.NewFlagSet("emergency-disable", flag.ExitOnError)
	cfgPath := fs.String("config", "wp-local-waf.yaml", "path to YAML configuration file")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	store, err := storage.Open(filepath.Join(cfg.Server.DataDir, "wp-local-waf.db"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()
	if err := store.SetSetting(context.Background(), "emergency_disabled", "true"); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Emergency bypass enabled in SQLite. Restart or reload daemon to pass all traffic through.")
}

func runAllowIP(args []string) {
	fs := flag.NewFlagSet("allow-ip", flag.ExitOnError)
	cfgPath := fs.String("config", "wp-local-waf.yaml", "path to YAML configuration file")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: wp-local-waf allow-ip [-config ...] <IP/CIDR>")
		os.Exit(1)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	store, err := storage.Open(filepath.Join(cfg.Server.DataDir, "wp-local-waf.db"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()
	cidr := fs.Arg(0)
	if err := store.UpsertIPEntry(context.Background(), storage.IPEntry{
		CIDR:     cidr,
		ListType: "allow",
		Source:   "admin_guard",
		Reason:   "CLI emergency allowlist",
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Added %s to top-priority allowlist.\n", cidr)
}

func runCheckEBPF() {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		fmt.Println("Host BTF:   OK (/sys/kernel/btf/vmlinux)")
	} else {
		fmt.Printf("Host BTF:   MISSING (%v)\n", err)
	}
	spec, err := ebpfengine.InspectEmbeddedSpec()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Embedded ELF: ERROR (%v)\n", err)
		os.Exit(1)
	}
	fmt.Printf("Embedded ELF: OK (%d maps, %d programs)\n", len(spec.Maps), len(spec.Programs))
	for name, prog := range spec.Programs {
		fmt.Printf("  - Program %-12s type=%s section=%s\n", name, prog.Type, prog.SectionName)
	}
	for name, m := range spec.Maps {
		fmt.Printf("  - Map     %-14s type=%s max_entries=%d\n", name, m.Type, m.MaxEntries)
	}
}
