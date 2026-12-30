---
trigger: glob
globs:
  - "wp-plugin/**"
description: WordPress PHP plugin compatibility, security, and Safe-Apply auto-rollback rules.
---

# WordPress Plugin Engineering Rules

* Maintain pure PHP **7.4+ / 8.x** compatibility with zero external Composer runtime dependencies; avoid unpolyfilled PHP 8-only helpers in early-boot paths (`plugins_loaded` priority 1).
* Enforce WordPress security standards everywhere:
  * Check `current_user_can( 'manage_options' )` and `check_admin_referer(...)` on every admin POST action.
  * Use `$wpdb->prepare(...)` for all parameterized SQL queries.
  * Escape all rendered HTML/attributes/URLs with `esc_html`, `esc_attr`, and `esc_url`.
* **Safe-Apply Auto-Rollback Invariant:** `WPLW_Safe_Apply::enforce_expired_rollbacks()` must always run **before** any IP ban, country block, or OWASP check so expired unconfirmed rules unlock automatically.
* **Version Control:** Never edit version strings manually inside `wp-local-waf.php`; bump `wp-plugin/PLUGIN_VERSION` and run `make wp-plugin`.
