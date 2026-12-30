# WP-Local-WAF

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/modestpharaoh/wp-local-waf/actions/workflows/ci.yml/badge.svg)](https://github.com/modestpharaoh/wp-local-waf/actions/workflows/ci.yml)

A **100% free, self-hosted** WordPress Web Application Firewall (WAF) combining an **uploadable WordPress Plugin** with an optional **Linux Kernel eBPF/XDP (Berkeley Packet Filter)** accelerator — built for both **`linux/amd64`** and **`linux/arm64`** servers.

## Key Capabilities

* **Zero-Risk Kernel eBPF/XDP Sidecar Mode (`proxy_enabled: false`, Default):**
  * Leaves **Apache, Nginx, ports `:80`/`:443`, SSL certs, and Certbot 100% untouched**.
  * Compiles CO-RE ELF64-BPF (`amd64` & `arm64`) with both **XDP** (`xdp_wp_waf`) and **TC Ingress** (`tc_wp_waf`) programs.
  * **Configurable Traffic Scope (Right from WP Admin):** Filter only web ports (`80`/`443`) **or** flip a one-click toggle to drop **ALL incoming TCP/UDP/ICMP traffic** from blocked countries & banned IPs — while preserving host outbound replies (DNS/HTTPS/WordPress.org/apt) and keeping **SSH port `22` exempt by default**.
  * **Double-Buffered `BPF_MAP_TYPE_LPM_TRIE`** (`geo_v4_0/1`, `geo_v6_0/1`) for atomic zero-downtime Country IP swaps, plus O(1) `geo_action_map` toggling.
  * Automatic pluggable fallback chain: `ebpf-xdp-native` → `ebpf-xdp-generic` → `ebpf-tc` → `nftables` → `userspace`.
* **Automated Country IP Blocking & Feed Updater:**
  * Free, zero-API-key sources: Official RIR Delegated files (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) & IPdeny aggregated IPv4/IPv6 zones.
  * IPv4/IPv6 CIDR aggregation, >50%-drop sanity validation, gzipped snapshot rollback, and daily automated updates.
  * **Blocked Countries Sorted First** in both WP Admin and the React dashboard.
  * Supports **Silent Drop (No HTTP 403 Reply)** (`drop_silent` / `xdp_drop`), HTTP 403 Page, Self-Hosted SHA-256 JS PoW Challenge, Rate Limit, Monitor Mode, Blocklist/Allowlist modes, and Admin-Only `/wp-login.php` Geo-Fencing.
* **Timed Auto-Rollback ("Safe Apply" Dead-Man's Switch):**
  * Snapshots policy state before risky changes and starts a configurable `N`-minute countdown timer (persisted in SQLite / WordPress DB so it survives restarts). If you accidentally lock yourself out and don't click **Confirm**, previous rules automatically restore.
* **WordPress Hardening, OWASP Rules & Host Security:**
  * OWASP Coraza v3 (SQLi/XSS/LFI/RCE/PHP Injection with WordPress Gutenberg exclusions), WordPress CVE Virtual Patching, `xmlrpc.php` shield, `wp-login.php` brute-force & banned username lockouts, user enumeration blocker, disguised PHP upload blocker, honeypots, Core Checksum FIM & Uploads Malware Scanner.
* **Uploadable Standalone WordPress Plugin (`dist/wp-local-waf-vX.Y.Z.zip`):**
  * Works 100% standalone in pure PHP on **any host** (including shared hosting / cPanel) via **WP Admin → Plugins → Upload Plugin**, and upgrades seamlessly to **Hybrid Kernel eBPF/XDP Mode** when connected to the local sidecar daemon.

---

## Quick Start & Installation

See the **[Complete Installation Guide](docs/INSTALLATION.md)** for full step-by-step instructions covering:
1. **Method 1 — Standalone WordPress Plugin (`dist/wp-local-waf-v1.1.0.zip`)**: 2-minute WP Admin upload for any hosting (zero SSH).
2. **Method 2 *(Recommended for VPS)* — Hybrid Kernel eBPF/XDP Sidecar (`proxy_enabled: false`) + WP Plugin**: Wire-speed `linux/amd64` or `linux/arm64` kernel drops with **zero Apache/Nginx/SSL changes**.
3. **Method 3 *(Advanced)* — Full Reverse-Proxy Mode (`proxy_enabled: true`)**: Terminate `:80`/`:443` in front of Nginx/Apache.

---

## Independent Version Control & Multi-Arch Builds

Each deliverable is controlled independently from a single `vx.x.x` file, embedded automatically at build time and included in output filenames:

* **eBPF / Go Service:** edit [`SERVICE_VERSION`](SERVICE_VERSION) → builds `bin/wp-local-waf-<version>-linux-amd64` and `bin/wp-local-waf-<version>-linux-arm64` (+ `SHA256SUMS`).
* **WordPress Plugin:** edit [`wp-plugin/PLUGIN_VERSION`](wp-plugin/PLUGIN_VERSION) → syncs `wp-local-waf.php` metadata and builds `dist/wp-local-waf-<version>.zip`.

```bash
make version         # Show both independent versions and build artifact filenames
make bpf             # Compile bpf/xdp_waf.c -> amd64 & arm64 ELF64-BPF via Clang + bpf2go
make web             # Build React + TypeScript dashboard into internal/webui/dist/
make build-amd64     # Build static linux/amd64 binary
make build-arm64     # Build static linux/arm64 binary (Graviton / Ampere / Hetzner CAX / RPi)
make build-all-arch  # Build both amd64 & arm64 static binaries + SHA256SUMS
make wp-plugin       # Package versioned uploadable zip dist/wp-local-waf-vX.Y.Z.zip
make all             # Run bpf + web + build-all-arch + wp-plugin
make test            # Run full race-enabled unit & integration test suite
```

## CI & Automated Releases

* **[.github/workflows/ci.yml](.github/workflows/ci.yml):** Compiles eBPF (`amd64` & `arm64`), builds the React UI, runs `go vet` + `go test -race`, cross-compiles both `linux/amd64` and `linux/arm64` static binaries, lints all PHP files (`php -l`), and verifies the packaged WordPress `.zip`.
* **[.github/workflows/release.yml](.github/workflows/release.yml):** Publishes GitHub Releases with `linux-amd64`, `linux-arm64`, `wp-local-waf-vX.Y.Z.zip`, `wp-local-waf.service`, `wp-local-waf.example.yaml`, and `SHA256SUMS.txt` on `v*` / `service-v*` / `plugin-v*` tags or manual workflow dispatch.

For contributor & AI agent conventions, see **[AGENTS.md](AGENTS.md)**.

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
