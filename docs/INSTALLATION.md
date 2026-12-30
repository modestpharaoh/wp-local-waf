# WP-Local-WAF — Complete Installation Guide

WP-Local-WAF supports **three installation modes**, all 100% free and self-hosted with zero paid subscriptions or required API keys:

| Mode | Best For | Apache / Nginx / SSL Changes? | Kernel eBPF / XDP? |
| :--- | :--- | :--- | :--- |
| **Method 1: Standalone WP Plugin (`dist/wp-local-waf-v1.1.0.zip`)** | Shared hosting (cPanel, Hostinger, SiteGround), Managed WP, LocalWP, or zero-SSH setups | None | No (pure PHP + optional `.htaccess`) |
| **Method 2 *(Recommended for VPS)*: Hybrid eBPF Sidecar + WP Plugin** | Linux `amd64` or `arm64` VPS / Dedicated Server (Ubuntu 22.04/24.04, Debian 12, RHEL 9+, AWS Graviton, Oracle Ampere, Hetzner CAX, Raspberry Pi) | **None!** (`proxy_enabled: false`) | **Yes** (`ebpf-xdp-native` → `generic` → `tc` → `nftables` → `userspace`) |
| **Method 3 *(Advanced)*: Full Reverse-Proxy Mode** | Dedicated proxy tier terminating `:80`/`:443` TLS in front of Nginx/Apache | Moves web server to `127.0.0.1:8080` | **Yes** + full Coraza L7 reverse proxy |

---

## Method 1: Standalone WordPress Plugin (`wp-local-waf.zip`)

Use this method if you want a **standard `.zip` WordPress plugin** you upload directly inside `/wp-admin/` — works on **any** WordPress host (PHP 7.4+ / 8.x, WordPress 6.0+).

### Step 1: Build (or Locate) the Versioned Plugin Zip Archive
Plugin version is controlled independently from the single file **`wp-plugin/PLUGIN_VERSION`** (e.g., `v1.1.0`). From the repository root, run:
```bash
make wp-plugin
```
This automatically syncs the version into `wp-local-waf.php` and creates **`dist/wp-local-waf-v1.1.0.zip`** (filename reflects `wp-plugin/PLUGIN_VERSION`).

### Step 2: Upload & Activate in WordPress Admin
1. Log in to your WordPress Dashboard (`/wp-admin/`).
2. Go to **Plugins → Add New Plugin → Upload Plugin**.
3. Click **Choose File**, select **`dist/wp-local-waf-v1.1.0.zip`**, and click **Install Now**.
4. Click **Activate Plugin**.
5. A new **🛡️ WP-Local-WAF** menu appears in the left WordPress sidebar.

On activation, the plugin automatically:
* Creates 3 lightweight tables (`wp_wplw_events`, `wp_wplw_ip_rules`, `wp_wplw_pending_changes`).
* Seeds loopback anti-lockout allowlist entries (`127.0.0.1/32`, `::1/128`).
* Schedules a **daily WP-Cron job** (`wplw_daily_geo_sync`) to keep Country IP CIDR ranges automatically updated.

### Step 3: Configure Country IP Blocking Safely (With Auto-Rollback!)
1. Go to **WP-Local-WAF → Country Blocking**.
2. Choose your **Policy Mode**:
   * **Blocklist Mode:** Block or JS-challenge specific countries you select.
   * **Allowlist Mode (Strict Geo-Fence):** Allow *only* selected countries (great for local/regional businesses).
3. *(Optional, Highly Recommended)* Enter your home country code(s) in **Admin/Login Allowed ISO-2** (e.g., `US, EG`) to keep your public site open globally while restricting `/wp-login.php`, `/wp-admin`, and `/xmlrpc.php` strictly to your country.
4. Keep **Enable Auto-Rollback ("Safe Apply")** checked (default: **3 minutes**).
   * If you accidentally block your own country, simply wait 3 minutes and refresh — WP-Local-WAF automatically rolls back to the previous working rules before running any block checks!
5. *(Optional for Apache / LiteSpeed hosts)* Check **Also write Apache `.htaccess` blocklist** so Apache drops blocked IPv4 ranges before PHP even boots.
6. Select your desired country actions (`Silent Drop (No 403 Reply)`, `Kernel Drop (eBPF/XDP Silent)`, `Block (HTTP 403 Page)`, `JS PoW Bot Challenge`, `Monitor (Log Only)`, or `Explicit Allow`) and click **Save & Sync Country Policy**. Blocked countries are automatically sorted to the top of the list.
7. The plugin automatically downloads free aggregated IPv4 & IPv6 CIDR zones from IPdeny, compiles an O(log N) binary lookup table (`wp-content/uploads/wp-local-waf-geo/geo-v4.bin`), and shows a yellow **Safe-Apply Countdown Banner** at the top of WP Admin.
8. Verify your site loads cleanly, then click **✓ Confirm & Keep Changes**!

### Step 4: Verify Behind-Cloudflare & Protection Settings
1. Go to **WP-Local-WAF → WP Shield & OWASP**.
2. If your domain sits behind Cloudflare or another reverse proxy, check **Site is behind Cloudflare / CDN** so real visitor IPs are extracted from `CF-Connecting-IP` / `X-Forwarded-For`.
3. Review enabled protections (OWASP Top 10, WordPress CVE Virtual Patching, `xmlrpc.php` block, `wp-login.php` brute-force shield, disguised PHP upload blocker, security headers).
4. *(Recommended for first 24 hours on complex WooCommerce/Elementor sites)*: Run in **Monitor (Dry-Run Log Only)** mode first, inspect **Traffic Logs**, then switch to **Enforce (Block Attacks)**.

### Step 5: Run Core File Integrity (FIM) & Malware Scan
1. Go to **WP-Local-WAF → IP Lists & FIM Scanner**.
2. Click **🔍 Run FIM & Malware Scan Now**.
   * Verifies every WordPress core file against the official `api.wordpress.org/core/checksums/` API.
   * Scans `wp-content/uploads/` for rogue `.php`/`.phtml`/`.phar` files and webshell signatures.

### Emergency Recovery (Standalone Plugin)
If you ever need an immediate bypass (e.g., before a Safe-Apply timer expires), add this single line to `wp-config.php`:
```php
define( 'WPLW_EMERGENCY_DISABLE', true );
```
Remove the line once you fix your rule in WP Admin.

---

## Method 2: Hybrid Mode — VPS / Linux Server Daemon + Kernel eBPF/XDP + WP Plugin

Use this method on a **Linux VPS or Dedicated Server** (Ubuntu 24.04 / Debian 12 / RHEL 9+) to unlock **wire-speed kernel Berkeley Packet Filter (eBPF / XDP)** drops, full **OWASP Coraza v3 + libinjection** inspection, real-time WebSocket traffic dashboard, and automatic L7-to-kernel attacker banning — while still controlling everything from WordPress Admin!

### Architecture Overview
```text
Internet ──► eth0 [eBPF/XDP Kernel Filter: drops blocked countries & banned IPs in ns]
               │ (SSH port 22 is permanently exempt!)
               ▼
        wp-local-waf Daemon (:80 / :443 — OWASP Coraza + WP Hardening + PoW Shield)
               │
               ▼
        Nginx / Apache / OpenLiteSpeed (127.0.0.1:8080) ──► WordPress PHP-FPM
                                                                ▲
        WP-Local-WAF Plugin (WP Admin) ──(localhost :8443)──────┘
```

### Step 1: Build Multi-Arch Static Binaries (`linux/amd64` + `linux/arm64`) & Verify eBPF
The Go + eBPF service version is controlled independently from **`SERVICE_VERSION`** (e.g., `v1.1.0`). On your build machine (or download prebuilt binaries from GitHub Releases):
```bash
make all   # Compiles eBPF (amd64+arm64), React UI, linux-amd64, linux-arm64 & WP plugin zip
```
Outputs:
* **`bin/wp-local-waf-v1.1.0-linux-amd64`** — x86_64 servers (DigitalOcean, Hetzner x86, AWS EC2 x86, Vultr)
* **`bin/wp-local-waf-v1.1.0-linux-arm64`** — ARM64 servers (AWS Graviton, Oracle Cloud Ampere, Hetzner CAX, Raspberry Pi 4/5)
* **`dist/wp-local-waf-v1.1.0.zip`** — Uploadable WordPress Plugin

Check kernel eBPF support on your target server:
```bash
./wp-local-waf-v1.1.0-linux-$(dpkg --print-architecture) version
./wp-local-waf-v1.1.0-linux-$(dpkg --print-architecture) check-ebpf
```
Expected output on Linux 5.10+ (Ubuntu 24.04 ships 6.8+):
```text
Host BTF:   OK (/sys/kernel/btf/vmlinux)
Embedded ELF: OK (14 maps, 2 programs)
  - Program xdp_wp_waf   type=XDP section=xdp
  - Program tc_wp_waf    type=SchedCLS section=tc
```

### Step 2: Install Binary, Dedicated User & Configuration
Run on your Linux server:
```bash
# 1. Create dedicated unprivileged service user & directories
sudo useradd --system --no-create-home --shell /usr/sbin/nologin wpwaf
sudo mkdir -p /etc/wp-local-waf /var/lib/wp-local-waf
sudo chown -R wpwaf:wpwaf /var/lib/wp-local-waf

# 2. Install versioned binary for your CPU arch (amd64 or arm64) & example config
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
sudo install -D -m 0755 "bin/wp-local-waf-v1.1.0-linux-${ARCH}" "/usr/local/bin/wp-local-waf-v1.1.0-linux-${ARCH}"
sudo ln -sf "/usr/local/bin/wp-local-waf-v1.1.0-linux-${ARCH}" /usr/local/bin/wp-local-waf
sudo install -D -m 0640 -o root -g wpwaf wp-local-waf.example.yaml /etc/wp-local-waf/wp-local-waf.yaml
```

### Step 3: Choose Sidecar Mode *(Recommended — Zero Web Server Changes)* vs. Reverse-Proxy Mode

#### Option A — Kernel eBPF/XDP Sidecar Mode *(Recommended — Default)*
Leave **Apache, Nginx, `:80`, `:443`, SSL certs, and Certbot 100% untouched**! Simply keep `proxy_enabled: false` in `/etc/wp-local-waf/wp-local-waf.yaml`:
```yaml
server:
  proxy_enabled: false            # Does NOT bind :80 or :443 — Apache/Nginx stays untouched!
  admin_addr: "127.0.0.1:8443"
  data_dir: "/var/lib/wp-local-waf"
  admin_default_user: "admin"

kernel_filter:
  backend: "auto"                 # ebpf-xdp-native -> ebpf-xdp-generic -> ebpf-tc -> nftables -> userspace
  interface: "eth0"               # Confirm via `ip -br link`
  protected_ports: [80, 443]      # SSH port 22 is permanently exempt!

geoip:
  update_schedule: "0 3 * * *"
  sources: ["ipdeny", "rir-delegated"]
  auto_sync_on_startup: true

safe_apply:
  enabled_by_default: true
  default_minutes: 3
```
Skip directly to **Step 5** (start `systemd`) and **Step 6** (connect the WordPress plugin). If `wp-local-waf` ever stops, XDP detaches cleanly and Apache/Nginx continues serving traffic with zero downtime.

#### Option B — Advanced: Full Reverse-Proxy Mode (`proxy_enabled: true`)
Only needed if you want `wp-local-waf` to terminate `:80` / `:443` TLS in front of Nginx/Apache. Move your web server to `127.0.0.1:8080`:

* **Nginx Example (`/etc/nginx/sites-available/wordpress`):**
  ```nginx
  server {
      listen 127.0.0.1:8080;
      server_name example.com www.example.com;

      # Trust real visitor IP headers passed by local wp-local-waf
      set_real_ip_from 127.0.0.1;
      real_ip_header X-Forwarded-For;

      root /var/www/wordpress;
      index index.php;
      # ... your existing PHP-FPM location blocks ...
  }
  ```
  Reload Nginx: `sudo nginx -t && sudo systemctl reload nginx`

* **Apache Example (`/etc/apache2/ports.conf` & VirtualHost):**
  Change `Listen 80` to `Listen 127.0.0.1:8080` and `<VirtualHost 127.0.0.1:8080>`, then `sudo systemctl reload apache2`.

### Step 4: Configure `/etc/wp-local-waf/wp-local-waf.yaml`
Find your public network interface name (`ip -br link`, e.g., `eth0` or `ens3`) and edit `/etc/wp-local-waf/wp-local-waf.yaml`:
```yaml
server:
  http_addr: ":80"
  https_addr: ":443"                    # Set cert/key below (or terminate TLS at Cloudflare)
  tls_cert_file: "/etc/letsencrypt/live/example.com/fullchain.pem"
  tls_key_file: "/etc/letsencrypt/live/example.com/privkey.pem"
  admin_addr: "127.0.0.1:8443"          # Kept strictly on localhost!
  data_dir: "/var/lib/wp-local-waf"

kernel_filter:
  backend: "auto"                       # Auto-selects: xdp-native -> xdp-generic -> tc -> nftables -> userspace
  interface: "eth0"                     # Replace with your public NIC name
  protected_ports: [80, 443]            # SSH port 22 is NEVER dropped

geoip:
  update_schedule: "0 3 * * *"          # Daily at 03:00 UTC from official RIR / IPdeny
  sources: ["rir-delegated", "ipdeny"]
  auto_sync_on_startup: true

safe_apply:
  enabled_by_default: true
  default_minutes: 3

sites:
  - domain: "example.com"
    upstream: "http://127.0.0.1:8080"
    behind_cdn: false                   # Set true if behind Cloudflare (see Step 6)
    waf_mode: "enforce"
```

### Step 5: Install & Start the Least-Privilege `systemd` Service
Notice [deploy/systemd/wp-local-waf.service](../deploy/systemd/wp-local-waf.service) runs as the non-root `wpwaf` user with only minimal Linux capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_NET_BIND_SERVICE`):
```bash
sudo cp deploy/systemd/wp-local-waf.service /etc/systemd/system/wp-local-waf.service
sudo systemctl daemon-reload
sudo systemctl enable --now wp-local-waf

# Check startup logs & copy the generated Admin Dashboard password printed on first boot:
sudo journalctl -u wp-local-waf -n 40 --no-pager
```
You should see:
* `attached kernel eBPF packet filter backend=ebpf-xdp-native interface=eth0 protected_ports=[80 443]`
* Your initial admin password for `http://127.0.0.1:8443` (access remotely via SSH port forwarding: `ssh -L 8443:127.0.0.1:8443 user@your-vps`).

#### Confirming Kernel eBPF/XDP Packet Drops
`journalctl` intentionally does **not** log every dropped packet (to protect disk I/O under floods). Verify live kernel drops with:
```bash
# 1. Confirm XDP is attached at the NIC driver
ip link show eth0 | grep -i xdp

# 2. Read live lock-free per-CPU eBPF packet counters from Prometheus /metrics
curl -s http://127.0.0.1:8443/metrics | grep wp_local_waf_kernel
```
Sampled kernel drop events (IP, country, port, reason) also stream live in the **React Dashboard → Live Traffic** and **WP Admin → WP-Local-WAF → Kernel eBPF / XDP**.

### Step 6: Connect the WordPress Plugin to the Kernel eBPF/XDP Daemon (Hybrid Mode)
1. Make sure you uploaded & activated **`dist/wp-local-waf.zip`** (Method 1).
2. In WordPress Admin, go to **WP-Local-WAF → Kernel eBPF / XDP**.
3. Check **Enable Kernel Daemon Sync**.
4. Set **Local Daemon Admin URL** to `http://127.0.0.1:8443`.
5. Enter the daemon username (`admin`) and password from Step 5, then click **Save & Connect Kernel Daemon**.
6. You will see **CONNECTED** along with live kernel backend telemetry (`ebpf-xdp-native` / `ebpf-xdp-generic` / `ebpf-tc`, active interface, protected ports, and real-time kernel drop counters)!
7. From now on, selecting **Kernel Drop (eBPF/XDP)** on any country in WP Admin pushes those CIDRs straight into the Linux kernel `BPF_MAP_TYPE_LPM_TRIE`!
8. *(Optional — Full-Server Traffic Blocking)* Under **WP-Local-WAF → Kernel eBPF / XDP → Kernel eBPF Traffic Scope**, you can check **Block ALL incoming traffic in eBPF/XDP (not just ports 80/443)** to silently drop port scans, MySQL/FTP/SMTP probes, and UDP/ICMP floods from blocked countries & banned IPs across all ports (outbound server replies remain safe, and **SSH port `22`** stays exempt by default).

### Step 7: Deploying Behind Cloudflare / External CDN
If your site uses Cloudflare (orange cloud proxy):
1. Set `behind_cdn: true` and add official Cloudflare IPv4/IPv6 ranges under `trusted_proxies:` in `/etc/wp-local-waf/wp-local-waf.yaml`.
2. **What happens automatically:**
   * **Kernel eBPF/XDP** switches to **Origin-Lock Mode** — dropping *all* direct origin-bypass packets to ports 80/443 unless they come from Cloudflare's IP ranges!
   * **Country IP Blocking & L7 WAF** automatically inspect the verified real visitor IP from `CF-Connecting-IP`.

---

## Emergency CLI Recovery Commands (Server Daemon)
Because eBPF/XDP is strictly port-scoped to `[80, 443]`, **SSH port `22` is never blocked**. If you ever need immediate recovery via SSH:
```bash
# 1. Immediately add your IP to the top-priority allowlist (bypasses all blocks)
sudo -u wpwaf /usr/local/bin/wp-local-waf allow-ip -config /etc/wp-local-waf/wp-local-waf.yaml YOUR.IP.ADDR/32
sudo systemctl reload-or-restart wp-local-waf

# 2. Or enable global emergency pass-through bypass
sudo -u wpwaf /usr/local/bin/wp-local-waf emergency-disable -config /etc/wp-local-waf/wp-local-waf.yaml
sudo systemctl reload-or-restart wp-local-waf
```

---

## Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| Daemon logs `kernel firewall tiers unavailable; running in universal userspace L7 mode` | Expected on unprivileged dev machines, Docker bridge mode, or WSL2 kernels without `CAP_BPF`. L7 Geo-blocking & OWASP Coraza still protect 100% of HTTP traffic; on a Linux VPS use the provided systemd unit with `CAP_BPF` + `CAP_NET_ADMIN`. |
| Country blocking blocks everyone or doesn't match visitor country behind Cloudflare | Ensure `behind_cdn: true` is enabled in both the YAML config (or WP Admin → WP Shield → **Site is behind Cloudflare / CDN**). |
| Accidentally blocked your own country | Wait for the **Safe-Apply Auto-Rollback** countdown (`N` minutes) to expire — both the standalone WP plugin and Go daemon automatically restore the previous config! |
| WordPress Admin / Gutenberg post save triggers a false positive | Switch site to **Monitor** mode briefly, inspect the triggered rule ID in **Traffic Logs**, or confirm you are logged in with a valid WordPress session cookie (Gutenberg admin exclusions apply automatically). |
