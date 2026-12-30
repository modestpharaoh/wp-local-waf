# WP-Local-WAF

A 100% free, self-hosted, single-binary **WordPress Web Application Firewall (WAF)** delivering commercial-grade protection locally — featuring **automated Country IP blocking**, a **Timed Auto-Rollback ("Safe Apply") dead-man's switch**, **OWASP Coraza + WordPress Hardening & Virtual Patching**, and an **optional Linux Kernel eBPF/XDP (Berkeley Packet Filter) fast-path**.

## Key Features Implemented (Phases 1–3)

* **Optional Kernel Berkeley Packet Filter (`bpf/xdp_waf.c` + `cilium/ebpf`):**
  * Compiles to CO-RE ELF64-BPF (`amd64` & `arm64`) with both **XDP** (`xdp_wp_waf`) and **TC Ingress** (`tc_wp_waf`) programs.
  * **Port-Scoped Anti-Lockout Safety:** Only filters configured web ports (e.g., `80`, `443`) — SSH port `22` is permanently exempt.
  * **Double-Buffered `BPF_MAP_TYPE_LPM_TRIE`** (`geo_v4_0/1`, `geo_v6_0/1`) for atomic zero-downtime Country IP swaps, plus O(1) `geo_action_map` toggling.
  * Automatic pluggable fallback chain: `ebpf-xdp-native` → `ebpf-xdp-generic` → `ebpf-tc` → `nftables` → `userspace`.
* **Automated Country IP Blocking & Feed Updater (`internal/geoip`):**
  * Free, no-API-key feeds: Official RIR Delegated Extended files (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) & IPdeny aggregated zones.
  * IPv4/IPv6 CIDR aggregation, pre-commit sanity guard (rejects >50% sudden prefix drops), gzipped disk snapshots with rollback, and daily cron scheduling.
  * Supports **Blocklist Mode**, **Allowlist (Strict Geo-Fence) Mode**, **Admin/Login-Only Geo-Fencing** (`/wp-login.php`, `/wp-admin`), and per-country actions (`Kernel Drop`, `HTTP 403`, `JS PoW Challenge`, `Rate Limit`, `Monitor`).
* **Timed Auto-Rollback ("Safe Apply" Dead-Man's Switch, `internal/safeapply`):**
  * Snapshots policy state in SQLite before high-risk rule edits and starts a configurable `N`-minute countdown timer.
  * If you accidentally block your own country and cannot click **Confirm & Keep Changes**, the daemon automatically reverts both Layer 7 and kernel eBPF/XDP rules (even across daemon restarts).
* **Layer 7 WordPress WAF & Hardening (`internal/waf`, `internal/proxy`):**
  * **OWASP Coraza v3** with libinjection SQLi/XSS, LFI/Path Traversal, RCE, PHP Object Injection, and WordPress Gutenberg exclusions.
  * **WordPress Shield & Virtual Patching:** `xmlrpc.php` shield, `wp-login.php` dual-key brute-force protection & banned username lockouts, user enumeration blocker (`?author=N`, `/wp-json/wp/v2/users`), sensitive file blocks, disguised PHP upload detection, honeypot decoys, and built-in CVE virtual patches.
  * **Self-Hosted SHA-256 JS Proof-of-Work Bot Challenge** (zero third-party CAPTCHA tracking).
  * **Closed-Loop Auto-Ban:** Critical L7 attacks automatically push the attacker's IP into the kernel eBPF ban map.
* **Embedded React SOC Dashboard (`web/` → `internal/webui/dist/`):**
  * Live WebSocket traffic stream with 1-click Ban/Allow, Safe-Apply countdown banner, Country policy manager, WordPress site controls, IP/Custom rule managers, and Kernel eBPF telemetry.

## Quick Start

See the **[Complete Installation Guide](docs/INSTALLATION.md)** for full step-by-step instructions covering both:
1. **Method 1 — Uploadable WordPress Plugin (`dist/wp-local-waf.zip`)**: Works standalone in pure PHP on **any hosting** (including shared hosting / cPanel) via **WP Admin → Plugins → Upload Plugin**.
2. **Method 2 — Hybrid Mode (VPS Server Daemon + Optional Linux Kernel eBPF/XDP + WP Plugin)**: Runs `wp-local-waf` in front of Nginx/Apache with wire-speed eBPF/XDP packet drops and connects directly to your WordPress Admin panel.

```bash
# Build everything (eBPF/XDP ELF, embedded React UI, Go binary, AND dist/wp-local-waf.zip)
make all

# Inspect host BTF and embedded eBPF/XDP ELF object
./bin/wp-local-waf check-ebpf

# Run local server daemon + embedded Admin Dashboard
cp wp-local-waf.example.yaml wp-local-waf.yaml
./bin/wp-local-waf serve -config wp-local-waf.yaml
```

On first launch, `wp-local-waf` prints the generated admin dashboard credentials for `http://127.0.0.1:8443`.

### Independent Version Control & Build From Source

Each deliverable has its own single source-of-truth version file (`vx.x.x`), automatically embedded at build time and included in the output filename:

* **eBPF / Go Service:** edit `SERVICE_VERSION` → builds `bin/wp-local-waf-<version>` (plus `bin/wp-local-waf` symlink) and injects `wp-local-waf version` + dashboard version.
* **WordPress Plugin:** edit `wp-plugin/PLUGIN_VERSION` → syncs `wp-local-waf.php` metadata and packages `dist/wp-local-waf-<version>.zip`.

```bash
make version    # Show both independent versions and build filenames
make bpf        # Compile bpf/xdp_waf.c -> amd64 & arm64 ELF64-BPF via Clang + bpf2go
make web        # Build React + TypeScript dashboard into internal/webui/dist/
make build      # Build versioned static binary bin/wp-local-waf-vX.Y.Z
make wp-plugin  # Package versioned uploadable zip dist/wp-local-waf-vX.Y.Z.zip
make all        # Run bpf + web + build + wp-plugin
make test       # Run race-enabled unit, eBPF spec, Safe-Apply, silent-drop, and end-to-end tests
```

### Emergency Recovery CLI

```bash
# Immediately pass all traffic through (emergency bypass)
./bin/wp-local-waf emergency-disable -config wp-local-waf.yaml

# Add your IP to the highest-priority allowlist
./bin/wp-local-waf allow-ip -config wp-local-waf.yaml 203.0.113.10/32
```

### Production Linux Deployment with Kernel eBPF/XDP

See [deploy/systemd/wp-local-waf.service](deploy/systemd/wp-local-waf.service) for least-privilege systemd deployment (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_NET_BIND_SERVICE` — no full root required).
