---
trigger: glob
globs:
  - "bpf/**"
  - "internal/firewall/**"
description: eBPF/XDP kernel verifier, CO-RE, anti-lockout, and outbound-reply safety rules.
---

# eBPF / XDP Kernel Safety Rules

* Compile with `-O2 -g -Wall -Werror` and zero external `libbpf-dev` headers (`bpf/headers/bpf_common.h` must remain self-contained).
* Guard every packet header read with explicit `data + offset > data_end` bounds checks so Linux kernel verifiers (5.15, 6.1, 6.8+) accept both `xdp_wp_waf` and `tc_wp_waf`.
* **Anti-Lockout & Outbound Reply Invariants:**
  * Keep SSH port `22` exempt by default (`exempt_ssh = 1`).
  * When `block_all_ports = 1`, never drop host outbound return traffic (`dst_port >= 32768` non-SYN TCP, UDP `src_port == 53 || 123`) or IPv6 ICMPv6 (`IPPROTO_ICMPV6`).
* **Atomic GeoIP Updates:** Always finish populating the inactive double-buffered `LPM_TRIE` (`geo_v4_{0,1}`, `geo_v6_{0,1}`) before flipping `cfg.ActiveGeoSlot`.
* After editing any file under `bpf/`, always run `make bpf` and `go test -race ./internal/firewall/...` so both `amd64` and `arm64` embedded `.o`/`.go` artifacts stay in sync.
