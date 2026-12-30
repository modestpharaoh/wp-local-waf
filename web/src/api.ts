export interface PendingChange {
  id: string;
  change_type: string;
  description: string;
  timeout_minutes: number;
  expires_at: string;
  status: string;
  created_by_ip: string;
  created_at: string;
}

export interface FirewallStats {
  backend: string;
  interface: string;
  attached: boolean;
  origin_lock_only: boolean;
  protected_ports: number[];
  block_all_ports: boolean;
  exempt_ssh: boolean;
  active_geo_slot: number;
  geo_prefixes_v4: number;
  geo_prefixes_v6: number;
  allowlist_count: number;
  banlist_count: number;
  packets_passed: number;
  packets_dropped_geo: number;
  packets_dropped_ban: number;
  packets_dropped_rate: number;
  packets_dropped_origin: number;
  bytes_dropped_total: number;
  fallback_reason?: string;
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  site_domain: string;
  layer: string;
  client_ip: string;
  country_code: string;
  method: string;
  host: string;
  uri: string;
  user_agent: string;
  rule_id: string;
  rule_message: string;
  action: string;
  status_code: number;
  latency_us: number;
}

export interface CountryRow {
  id: number;
  code: string;
  name: string;
  continent: string;
  prefix_count: number;
  action: string;
  enabled: boolean;
  total_hits: number;
  blocked_hits: number;
}

export interface Site {
  id: number;
  domain: string;
  upstream_url: string;
  behind_cdn: boolean;
  trusted_proxies: string[];
  waf_mode: string;
  paranoia_level: number;
  geo_mode: string;
  admin_countries: string[];
  wp_hardening: {
    block_xmlrpc: boolean;
    block_user_enumeration: boolean;
    block_sensitive_files: boolean;
    block_uploads_php: boolean;
    login_brute_force_protect: boolean;
    login_max_attempts: number;
    login_window_seconds: number;
    login_ban_minutes: number;
    banned_login_usernames: string[];
    inject_security_headers: boolean;
    enable_owasp_coraza: boolean;
    enable_virtual_patches: boolean;
    enable_pow_challenge: boolean;
    pow_difficulty_bits: number;
    honeypot_paths: string[];
    auto_ban_on_critical_attack: boolean;
    auto_ban_minutes: number;
  };
  rate_limit: {
    enabled: boolean;
    requests_per_min: number;
    burst: number;
  };
  enabled: boolean;
}

export interface IPEntry {
  id: number;
  cidr: string;
  list_type: 'allow' | 'ban';
  source: string;
  reason: string;
  expires_at?: string;
  created_at: string;
}

export interface CustomRule {
  id: number;
  site_id: number;
  name: string;
  priority: number;
  field: string;
  operator: string;
  value: string;
  action: string;
  enabled: boolean;
}

export interface FeedSyncRun {
  id: number;
  feed_name: string;
  status: string;
  prefixes_v4: number;
  prefixes_v6: number;
  countries_count: number;
  snapshot_path?: string;
  error_message?: string;
  started_at: string;
  finished_at?: string;
}

export interface StatusPayload {
  service_version?: string;
  uptime_seconds: number;
  global_geo_mode: string;
  admin_ip: string;
  admin_country: string;
  pending_changes: PendingChange[];
  safe_apply: {
    enabled_by_default: boolean;
    default_minutes: number;
    min_minutes: number;
    max_minutes: number;
  };
  firewall: FirewallStats;
  geoip_dataset: {
    total_v4: number;
    total_v6: number;
    countries: number;
    generated_at: string;
    source: string;
    schedule: string;
  };
  dashboard: {
    total_requests: number;
    blocked_l7: number;
    blocked_xdp: number;
    challenged: number;
    active_bans: number;
    active_allowlist: number;
    blocked_countries: number;
    emergency_disabled: boolean;
    top_countries: { country_code: string; total: number; blocked: number; challenged: number }[];
    top_blocked_ips: { key: string; count: number }[];
    top_attacked_paths: { key: string; count: number }[];
  };
}

export async function apiFetch<T>(url: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(opts?.headers ?? {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status, data });
  }
  return data as T;
}
