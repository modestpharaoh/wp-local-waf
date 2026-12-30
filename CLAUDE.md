# CLAUDE.md — Claude Code Instructions for WP-Local-WAF

@AGENTS.md

## Quick Reference for Claude Code
* **Single-source version files:** `SERVICE_VERSION` (Go + eBPF daemon) and `wp-plugin/PLUGIN_VERSION` (WordPress PHP plugin).
* **Full build & verification:**
  ```bash
  make all   # bpf (amd64+arm64) + web + linux-amd64 + linux-arm64 + wp-plugin zip
  make test  # go test -race -v ./...
  ```
* Keep `CGO_ENABLED=0` cross-compilation working for `linux/amd64` and `linux/arm64`.
* Never commit local `wp-local-waf.yaml`, `data/`, `.env`, TLS private keys, or `.idea/`.
