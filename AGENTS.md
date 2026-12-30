# AGENTS.md — Contributor & AI Coding Agent Guide

This repository contains **WP-Local-WAF**, a 100% free, self-hosted WordPress WAF combining two independently versioned deliverables:

1. **Go + Kernel eBPF/XDP Daemon (`cmd/wp-local-waf`, `internal/`, `bpf/`, `web/`):**
   * Runs as a zero-downtime **Kernel eBPF/XDP Sidecar** (`proxy_enabled: false`, default) leaving Apache/Nginx/SSL untouched, OR as a full **Layer 7 OWASP Coraza Reverse Proxy** (`proxy_enabled: true`).
   * Cross-compiles cleanly as a zero-CGO static binary for both **`linux/amd64`** and **`linux/arm64`**.
2. **Uploadable WordPress Plugin (`wp-plugin/wp-local-waf/` → `dist/wp-local-waf-vX.Y.Z.zip`):**
   * Runs 100% standalone in pure PHP (7.4+ / 8.x, zero Composer dependencies) on any WordPress host, and optionally connects to the local Go + eBPF/XDP daemon over `http://127.0.0.1:8443`.

---

## Single-File Independent Version Control

Never hardcode version strings in multiple files:
* **eBPF / Go Service:** Edit **`SERVICE_VERSION`** (`vX.Y.Z`). `Makefile` injects `internal/version.ServiceVersion` via `-ldflags` and names binaries `bin/wp-local-waf-<version>-linux-{amd64,arm64}`.
* **WordPress Plugin:** Edit **`wp-plugin/PLUGIN_VERSION`** (`vX.Y.Z`). `make wp-plugin` automatically updates `Version:` and `WPLW_VERSION` inside `wp-plugin/wp-local-waf/wp-local-waf.php` and produces `dist/wp-local-waf-<version>.zip`.

---

## Build & Verification Commands

```bash
make version         # Show both independent versions and output artifact names
make bpf             # Compile bpf/xdp_waf.c -> amd64 + arm64 ELF64-BPF via Clang + bpf2go
make web             # Type-check & build React SPA into internal/webui/dist/
make build-amd64     # Static CGO_ENABLED=0 linux/amd64 binary
make build-arm64     # Static CGO_ENABLED=0 linux/arm64 binary
make build-all-arch  # Build both amd64 & arm64 binaries + SHA256SUMS
make wp-plugin       # Sync plugin version & package dist/wp-local-waf-<version>.zip
make all             # Full build: bpf + web + build-all-arch + wp-plugin
make test            # go test -race -v ./...
```

---

## Critical Engineering Invariants

1. **eBPF/XDP Kernel Verifier & Safety (`bpf/xdp_waf.c`, `bpf/headers/bpf_common.h`):**
   * Must compile with `-O2 -g -Wall -Werror` and zero external `libbpf-dev` headers (self-contained `bpf_common.h`).
   * Every packet pointer dereference must have an explicit `data + offset > data_end` check.
   * **Anti-Lockout & Outbound Reply Safety:**
     * Keep SSH port `22` exempt by default (`exempt_ssh = 1`).
     * When `block_all_ports = 1`, **never drop** return traffic to Linux ephemeral ports (`dst_port >= 32768` non-SYN TCP, UDP `src_port == 53 || 123`) or IPv6 ICMPv6 (`IPPROTO_ICMPV6` Neighbor Discovery).
   * Double-buffered Country IP `LPM_TRIE` (`geo_v4_0/1`, `geo_v6_0/1`): always populate the inactive slot completely before flipping `cfg.ActiveGeoSlot`.
   * Re-run `make bpf` whenever `bpf/*.c` or `bpf/headers/*.h` changes so both `bpf_x86_bpfel.{go,o}` and `bpf_arm64_bpfel.{go,o}` stay in sync.

2. **Safe-Apply Auto-Rollback Contract (`internal/safeapply`, `wp-plugin/.../class-safe-apply.php`):**
   * Any new high-risk policy setting (Geo rules, IP bans, Kernel port scope) **must** be included in `PolicySnapshot` (Go) and `wplw_settings` snapshot (PHP) so unconfirmed changes revert cleanly even across restarts.
   * In WordPress PHP, `WPLW_Safe_Apply::enforce_expired_rollbacks()` must always execute **before** firewall blocking rules.

3. **Zero-CGO Cross-Compilation:**
   * Keep `CGO_ENABLED=0` working for `linux/amd64` and `linux/arm64` — always use pure-Go `modernc.org/sqlite` and pure-Go `cilium/ebpf`. Do not introduce CGO-only dependencies.

4. **WordPress Plugin Standards (`wp-plugin/wp-local-waf/`):**
   * Must stay PHP 7.4+ compatible (avoid unpolyfilled PHP 8-only functions in early-boot paths) with zero external runtime dependencies.
   * All admin forms require `check_admin_referer` + `current_user_can('manage_options')`; all SQL queries must use `$wpdb->prepare(...)`; all HTML output must be escaped (`esc_html`, `esc_attr`, `esc_url`).

5. **UI Parity:**
   * Country lists in both `web/src/App.tsx` and `wp-plugin/wp-local-waf/includes/class-admin.php` sort **blocked/dropped countries first**, support **`drop_silent`** (silent drop without HTTP 403), and expose the **Kernel eBPF All-Traffic vs 80/443** toggle.
