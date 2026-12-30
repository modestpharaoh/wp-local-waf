import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Globe,
  ListFilter,
  LogOut,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  apiFetch,
  CountryRow,
  CustomRule,
  FeedSyncRun,
  IPEntry,
  PendingChange,
  SecurityEvent,
  Site,
  StatusPayload,
} from './api';

type Tab = 'overview' | 'geo' | 'traffic' | 'sites' | 'rules' | 'kernel';

function flagEmoji(code: string): string {
  if (!code || code.length !== 2) return '🌐';
  const base = 127397;
  return String.fromCodePoint(
    code.toUpperCase().charCodeAt(0) + base,
    code.toUpperCase().charCodeAt(1) + base,
  );
}

function formatCountdown(expiresAt: string, nowMs: number): string {
  const diff = Math.max(0, Math.floor((new Date(expiresAt).getTime() - nowMs) / 1000));
  const m = Math.floor(diff / 60);
  const s = diff % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authed, setAuthed] = useState(false);
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [loginErr, setLoginErr] = useState('');

  const [tab, setTab] = useState<Tab>('overview');
  const [status, setStatus] = useState<StatusPayload | null>(null);
  const [countries, setCountries] = useState<CountryRow[]>([]);
  const [globalGeoMode, setGlobalGeoMode] = useState<'blocklist' | 'allowlist'>('blocklist');
  const [draftActions, setDraftActions] = useState<Record<string, string>>({});
  const [geoSearch, setGeoSearch] = useState('');
  const [geoContinent, setGeoContinent] = useState('ALL');
  const [geoOnlyActive, setGeoOnlyActive] = useState(false);
  const [safeApplyEnabled, setSafeApplyEnabled] = useState(true);
  const [safeApplyMinutes, setSafeApplyMinutes] = useState(3);
  const [syncingGeo, setSyncingGeo] = useState(false);
  const [syncHistory, setSyncHistory] = useState<FeedSyncRun[]>([]);

  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [sites, setSites] = useState<Site[]>([]);
  const [ipEntries, setIPEntries] = useState<IPEntry[]>([]);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [toast, setToast] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());

  // New IP form
  const [newCIDR, setNewCIDR] = useState('');
  const [newIPType, setNewIPType] = useState<'ban' | 'allow'>('ban');
  const [newIPReason, setNewIPReason] = useState('');
  const [newIPTTL, setNewIPTTL] = useState(60);

  // New Custom Rule form
  const [ruleName, setRuleName] = useState('');
  const [ruleField, setRuleField] = useState('uri');
  const [ruleOp, setRuleOp] = useState('contains');
  const [ruleVal, setRuleVal] = useState('');
  const [ruleAction, setRuleAction] = useState('block_403');

  const wsRef = useRef<WebSocket | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4500);
  };

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    apiFetch<{ authenticated: boolean }>('/api/v1/auth/me')
      .then((res) => {
        setAuthed(res.authenticated);
        setAuthChecked(true);
      })
      .catch(() => setAuthChecked(true));
  }, []);

  const refreshAll = async () => {
    try {
      const [st, geoRes, hist, evs, siteList, ips, crules] = await Promise.all([
        apiFetch<StatusPayload>('/api/v1/status'),
        apiFetch<{ global_geo_mode: string; countries: CountryRow[] }>('/api/v1/geo/catalog'),
        apiFetch<FeedSyncRun[]>('/api/v1/geo/sync-history'),
        apiFetch<SecurityEvent[]>('/api/v1/events?limit=120'),
        apiFetch<Site[]>('/api/v1/sites'),
        apiFetch<IPEntry[]>('/api/v1/ip-lists'),
        apiFetch<CustomRule[]>('/api/v1/rules/custom'),
      ]);
      setStatus(st);
      setGlobalGeoMode((geoRes.global_geo_mode as 'blocklist' | 'allowlist') || 'blocklist');
      setCountries(geoRes.countries || []);
      const map: Record<string, string> = {};
      for (const c of geoRes.countries || []) {
        if (c.enabled) map[c.code] = c.action;
      }
      setDraftActions(map);
      setSyncHistory(hist || []);
      setEvents(evs || []);
      setSites(siteList || []);
      setIPEntries(ips || []);
      setCustomRules(crules || []);
    } catch (err: any) {
      if (err?.status === 401) setAuthed(false);
    }
  };

  useEffect(() => {
    if (!authed) return;
    refreshAll();
    const poll = setInterval(() => {
      apiFetch<StatusPayload>('/api/v1/status')
        .then(setStatus)
        .catch(() => {});
    }, 5000);

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/stream/traffic`);
    wsRef.current = ws;
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'traffic' && msg.payload) {
          setEvents((prev) => [msg.payload as SecurityEvent, ...prev].slice(0, 200));
        }
      } catch {
        // ignore
      }
    };

    return () => {
      clearInterval(poll);
      ws.close();
    };
  }, [authed]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    try {
      await apiFetch('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password, totp_code: totpCode }),
      });
      setAuthed(true);
      setPassword('');
    } catch (err: any) {
      setLoginErr(err.message || 'Login failed');
    }
  };

  const handleLogout = async () => {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' }).catch(() => {});
    setAuthed(false);
  };

  const handleSaveGeoPolicy = async (forceSelfLockout = false) => {
    const rules = Object.entries(draftActions)
      .filter(([, act]) => act && act !== 'default')
      .map(([code, action]) => ({
        site_id: 0,
        country_code: code,
        scope_path: '',
        action,
        enabled: true,
      }));
    try {
      const res = await apiFetch<{ ok: boolean; pending_change?: PendingChange }>('/api/v1/geo/policy', {
        method: 'PUT',
        body: JSON.stringify({
          global_geo_mode: globalGeoMode,
          rules,
          safe_apply_enabled: safeApplyEnabled,
          safe_apply_minutes: safeApplyMinutes,
          force_self_lockout: forceSelfLockout,
        }),
      });
      if (res.pending_change) {
        showToast(`Policy applied with ${safeApplyMinutes}m auto-rollback safety timer. Click Confirm to keep!`);
      } else {
        showToast('Country policy saved & synced to L7 + kernel firewall.');
      }
      await refreshAll();
    } catch (err: any) {
      if (err?.data?.self_lockout) {
        if (window.confirm(`${err.message}\n\nProceed anyway with Safe-Apply auto-rollback enabled?`)) {
          setSafeApplyEnabled(true);
          await handleSaveGeoPolicy(true);
        }
      } else {
        showToast(`Error: ${err.message}`);
      }
    }
  };

  const handleConfirmChange = async (id: string) => {
    try {
      await apiFetch(`/api/v1/changes/${id}/confirm`, { method: 'POST' });
      showToast('Changes confirmed! Auto-rollback timer cancelled.');
      await refreshAll();
    } catch (err: any) {
      showToast(`Error: ${err.message}`);
    }
  };

  const handleRollbackChange = async (id: string) => {
    try {
      await apiFetch(`/api/v1/changes/${id}/rollback`, { method: 'POST' });
      showToast('Changes rolled back to previous known-good snapshot.');
      await refreshAll();
    } catch (err: any) {
      showToast(`Error: ${err.message}`);
    }
  };

  const handleSyncGeoNow = async () => {
    setSyncingGeo(true);
    try {
      const run = await apiFetch<FeedSyncRun>('/api/v1/geo/sync', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      showToast(`Synced ${run.countries_count} countries (${run.prefixes_v4} IPv4, ${run.prefixes_v6} IPv6 prefixes).`);
      await refreshAll();
    } catch (err: any) {
      showToast(`Geo sync failed: ${err.message}`);
    } finally {
      setSyncingGeo(false);
    }
  };

  const handleQuickIP = async (cidr: string, listType: 'ban' | 'allow', reason: string, ttlMinutes = 60) => {
    try {
      await apiFetch('/api/v1/ip-lists', {
        method: 'POST',
        body: JSON.stringify({
          cidr,
          list_type: listType,
          reason,
          ttl_minutes: listType === 'ban' ? ttlMinutes : 0,
          safe_apply_enabled: listType === 'ban' && safeApplyEnabled,
          safe_apply_minutes: safeApplyMinutes,
        }),
      });
      showToast(`${listType === 'ban' ? 'Banned' : 'Allowlisted'} ${cidr}`);
      await refreshAll();
    } catch (err: any) {
      showToast(`Error: ${err.message}`);
    }
  };

  const handleDeleteIP = async (id: number) => {
    await apiFetch(`/api/v1/ip-lists/${id}`, { method: 'DELETE' });
    await refreshAll();
  };

  const handleCreateCustomRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName || !ruleVal) return;
    await apiFetch('/api/v1/rules/custom', {
      method: 'POST',
      body: JSON.stringify({
        site_id: 0,
        name: ruleName,
        priority: 100,
        field: ruleField,
        operator: ruleOp,
        value: ruleVal,
        action: ruleAction,
      }),
    });
    setRuleName('');
    setRuleVal('');
    showToast('Custom WAF rule created.');
    await refreshAll();
  };

  const handleSaveSite = async (site: Site) => {
    await apiFetch('/api/v1/sites', { method: 'POST', body: JSON.stringify(site) });
    showToast(`Saved WordPress policy for ${site.domain}`);
    await refreshAll();
  };

  const handleEmergencyToggle = async () => {
    const next = !status?.dashboard.emergency_disabled;
    await apiFetch('/api/v1/emergency-bypass', {
      method: 'POST',
      body: JSON.stringify({ disabled: next }),
    });
    showToast(next ? 'EMERGENCY BYPASS ENABLED — all traffic passing through.' : 'WAF protection resumed.');
    await refreshAll();
  };

  const filteredCountries = useMemo(() => {
    const q = geoSearch.trim().toLowerCase();
    const actionPriority = (act?: string): number => {
      switch (act) {
        case 'xdp_drop':
        case 'drop_silent':
        case 'block_403':
          return 0; // Blocked / dropped countries always appear first
        case 'challenge_pow':
        case 'rate_limit':
        case 'monitor':
          return 1;
        case 'allow':
          return 2;
        default:
          return 3;
      }
    };
    return countries
      .filter((c) => {
        if (geoContinent !== 'ALL' && c.continent !== geoContinent) return false;
        const act = draftActions[c.code];
        if (geoOnlyActive && (!act || act === 'default')) return false;
        if (q && !c.name.toLowerCase().includes(q) && !c.code.toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => {
        const pa = actionPriority(draftActions[a.code]);
        const pb = actionPriority(draftActions[b.code]);
        if (pa !== pb) return pa - pb;
        return a.name.localeCompare(b.name);
      });
  }, [countries, geoSearch, geoContinent, geoOnlyActive, draftActions]);

  if (!authChecked) {
    return <div className="login-shell">Loading WP-Local-WAF...</div>;
  }

  if (!authed) {
    return (
      <div className="login-shell">
        <form className="login-card" onSubmit={handleLogin}>
          <div className="row" style={{ marginBottom: '1rem' }}>
            <Shield size={28} color="#38bdf8" />
            <div>
              <h2 style={{ margin: 0 }}>WP-Local-WAF</h2>
              <span style={{ fontSize: '0.78rem', color: '#94a3b8' }}>Self-Hosted WordPress WAF + eBPF/XDP</span>
            </div>
          </div>
          {loginErr && (
            <div className="badge badge-danger" style={{ width: '100%', padding: '0.55rem', marginBottom: '0.9rem', borderRadius: 8 }}>
              {loginErr}
            </div>
          )}
          <div className="field">
            <label>Username</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} required />
          </div>
          <div className="field">
            <label>Password</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </div>
          <div className="field">
            <label>2FA TOTP Code (if enabled)</label>
            <input value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="6-digit code" />
          </div>
          <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} type="submit">
            Sign In to Dashboard
          </button>
        </form>
      </div>
    );
  }

  const pendingChanges = status?.pending_changes || [];
  const fw = status?.firewall;

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <Shield size={26} color="#38bdf8" />
          <div>
            <h1>WP-Local-WAF</h1>
            <span>L7 + eBPF/XDP {status?.service_version || ''}</span>
          </div>
        </div>

        <button className={`nav-btn ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>
          <ShieldCheck size={17} /> Overview
        </button>
        <button className={`nav-btn ${tab === 'geo' ? 'active' : ''}`} onClick={() => setTab('geo')}>
          <Globe size={17} /> Country Blocking
        </button>
        <button className={`nav-btn ${tab === 'traffic' ? 'active' : ''}`} onClick={() => setTab('traffic')}>
          <Activity size={17} /> Live Traffic {wsConnected && <span className="badge badge-ok">LIVE</span>}
        </button>
        <button className={`nav-btn ${tab === 'sites' ? 'active' : ''}`} onClick={() => setTab('sites')}>
          <Server size={17} /> WordPress Sites
        </button>
        <button className={`nav-btn ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
          <ListFilter size={17} /> IP Lists &amp; Rules
        </button>
        <button className={`nav-btn ${tab === 'kernel' ? 'active' : ''}`} onClick={() => setTab('kernel')}>
          <Cpu size={17} /> Kernel eBPF / XDP
        </button>

        <div style={{ marginTop: 'auto', paddingTop: '1rem', borderTop: '1px solid var(--border)' }}>
          <div style={{ fontSize: '0.75rem', color: 'var(--muted)', marginBottom: '0.5rem' }}>
            Backend:{' '}
            <span className={`badge ${fw?.attached ? 'badge-ok' : 'badge-info'}`}>
              {fw?.backend || 'userspace'}
            </span>
          </div>
          <button className="nav-btn" onClick={handleLogout}>
            <LogOut size={16} /> Sign Out
          </button>
        </div>
      </aside>

      <main className="main">
        {/* Safe-Apply Timed Auto-Rollback Countdown Banner */}
        {pendingChanges.map((pc) => (
          <div className="rollback-banner" key={pc.id}>
            <div className="row">
              <AlertTriangle size={22} color="#fbbf24" />
              <div>
                <strong>Safe-Apply Auto-Rollback Active ({formatCountdown(pc.expires_at, nowMs)})</strong>
                <div style={{ fontSize: '0.82rem', color: 'var(--text)' }}>
                  {pc.description} — If you locked yourself out, do nothing and previous rules will restore automatically.
                </div>
              </div>
            </div>
            <div className="row">
              <button className="btn btn-ok" onClick={() => handleConfirmChange(pc.id)}>
                <CheckCircle2 size={15} /> Confirm &amp; Keep Changes
              </button>
              <button className="btn btn-danger" onClick={() => handleRollbackChange(pc.id)}>
                <RotateCcw size={15} /> Rollback Now
              </button>
            </div>
          </div>
        ))}

        {/* OVERVIEW TAB */}
        {tab === 'overview' && status && (
          <div className="grid" style={{ gap: '1.25rem' }}>
            <div className="toolbar">
              <div>
                <h2 style={{ margin: 0 }}>Security Operations Overview</h2>
                <span style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>
                  Admin IP: <code>{status.admin_ip}</code> {status.admin_country && `(${flagEmoji(status.admin_country)} ${status.admin_country})`} · Geo Mode:{' '}
                  <strong>{status.global_geo_mode}</strong>
                </span>
              </div>
              <div className="row">
                <button className="btn" onClick={refreshAll}>
                  <RefreshCw size={15} /> Refresh
                </button>
                <button
                  className={`btn ${status.dashboard.emergency_disabled ? 'btn-ok' : 'btn-danger'}`}
                  onClick={handleEmergencyToggle}
                >
                  <ShieldAlert size={15} />
                  {status.dashboard.emergency_disabled ? 'Resume WAF Protection' : 'Emergency Bypass'}
                </button>
              </div>
            </div>

            <div className="grid grid-4">
              <div className="card">
                <h3>Total Inspected Requests</h3>
                <div className="kpi">{status.dashboard.total_requests.toLocaleString()}</div>
                <div className="kpi-sub">Layer 7 + Kernel Telemetry</div>
              </div>
              <div className="card">
                <h3>Blocked (Layer 7 WAF)</h3>
                <div className="kpi" style={{ color: 'var(--danger)' }}>
                  {status.dashboard.blocked_l7.toLocaleString()}
                </div>
                <div className="kpi-sub">OWASP Coraza, WP Hardening &amp; Geo</div>
              </div>
              <div className="card">
                <h3>Dropped in Kernel (eBPF/XDP)</h3>
                <div className="kpi" style={{ color: 'var(--purple)' }}>
                  {(
                    (fw?.packets_dropped_geo || 0) +
                    (fw?.packets_dropped_ban || 0) +
                    (fw?.packets_dropped_rate || 0) +
                    (fw?.packets_dropped_origin || 0)
                  ).toLocaleString()}
                </div>
                <div className="kpi-sub">Backend: {fw?.backend}</div>
              </div>
              <div className="card">
                <h3>Blocked Countries / Bans</h3>
                <div className="kpi" style={{ color: 'var(--warn)' }}>
                  {status.dashboard.blocked_countries} / {status.dashboard.active_bans}
                </div>
                <div className="kpi-sub">
                  {status.geoip_dataset.total_v4.toLocaleString()} IPv4 · {status.geoip_dataset.total_v6.toLocaleString()} IPv6 CIDRs loaded
                </div>
              </div>
            </div>

            <div className="grid grid-2">
              <div className="card">
                <h2>Top Countries by Traffic</h2>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Country</th>
                        <th>Total</th>
                        <th>Blocked</th>
                        <th>Challenged</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(status.dashboard.top_countries || []).length === 0 ? (
                        <tr>
                          <td colSpan={4} style={{ color: 'var(--muted)' }}>
                            No geo traffic recorded yet.
                          </td>
                        </tr>
                      ) : (
                        status.dashboard.top_countries.map((c) => (
                          <tr key={c.country_code}>
                            <td>
                              {flagEmoji(c.country_code)} {c.country_code}
                            </td>
                            <td>{c.total}</td>
                            <td style={{ color: 'var(--danger)' }}>{c.blocked}</td>
                            <td style={{ color: 'var(--warn)' }}>{c.challenged}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="card">
                <h2>Top Attacked WordPress Paths</h2>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>URI Path</th>
                        <th>Blocked Hits</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(status.dashboard.top_attacked_paths || []).length === 0 ? (
                        <tr>
                          <td colSpan={2} style={{ color: 'var(--muted)' }}>
                            No attacks recorded yet.
                          </td>
                        </tr>
                      ) : (
                        status.dashboard.top_attacked_paths.map((p) => (
                          <tr key={p.key}>
                            <td>
                              <code>{p.key}</code>
                            </td>
                            <td style={{ color: 'var(--danger)' }}>{p.count}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* COUNTRY BLOCKING TAB */}
        {tab === 'geo' && (
          <div className="grid" style={{ gap: '1.25rem' }}>
            <div className="card">
              <div className="toolbar">
                <div>
                  <h2 style={{ margin: 0 }}>
                    <Globe size={18} color="#38bdf8" /> Country IP Blocking &amp; Automated Feed Updater
                  </h2>
                  <span style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                    Schedule: <code>{status?.geoip_dataset.schedule}</code> · Loaded:{' '}
                    <strong>{status?.geoip_dataset.countries || 0}</strong> countries (
                    {(status?.geoip_dataset.total_v4 || 0).toLocaleString()} IPv4, {(status?.geoip_dataset.total_v6 || 0).toLocaleString()} IPv6 prefixes)
                  </span>
                </div>
                <div className="row">
                  <button className="btn" onClick={handleSyncGeoNow} disabled={syncingGeo}>
                    <RefreshCw size={15} /> {syncingGeo ? 'Syncing RIR/IPdeny...' : 'Sync Country IPs Now'}
                  </button>
                </div>
              </div>

              <div
                className="toolbar"
                style={{
                  background: 'var(--surface-2)',
                  padding: '0.75rem 1rem',
                  borderRadius: 9,
                  border: '1px solid var(--border)',
                }}
              >
                <div className="row">
                  <label style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>Policy Mode:</label>
                  <select
                    value={globalGeoMode}
                    onChange={(e) => setGlobalGeoMode(e.target.value as 'blocklist' | 'allowlist')}
                  >
                    <option value="blocklist">Blocklist Mode (block selected countries)</option>
                    <option value="allowlist">Allowlist Mode (strict geo-fence: allow ONLY selected)</option>
                  </select>
                </div>

                <div className="row">
                  <label className="row" style={{ fontSize: '0.82rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={safeApplyEnabled}
                      onChange={(e) => setSafeApplyEnabled(e.target.checked)}
                    />
                    Auto-rollback if unconfirmed in
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={60}
                    value={safeApplyMinutes}
                    onChange={(e) => setSafeApplyMinutes(Number(e.target.value) || 3)}
                    style={{ width: 64 }}
                  />
                  <span style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>min</span>
                  <button className="btn btn-primary" onClick={() => handleSaveGeoPolicy(false)}>
                    Save &amp; Apply Policy
                  </button>
                </div>
              </div>

              <div className="toolbar">
                <div className="row">
                  <input
                    placeholder="Search country name or ISO code (e.g. US, EG, RU)..."
                    value={geoSearch}
                    onChange={(e) => setGeoSearch(e.target.value)}
                    style={{ width: 290 }}
                  />
                  <select value={geoContinent} onChange={(e) => setGeoContinent(e.target.value)}>
                    <option value="ALL">All Continents</option>
                    <option value="AF">Africa</option>
                    <option value="AS">Asia</option>
                    <option value="EU">Europe</option>
                    <option value="NA">North America</option>
                    <option value="SA">South America</option>
                    <option value="OC">Oceania</option>
                  </select>
                  <label className="row" style={{ fontSize: '0.82rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={geoOnlyActive}
                      onChange={(e) => setGeoOnlyActive(e.target.checked)}
                    />
                    Active rules only ({Object.values(draftActions).filter((v) => v && v !== 'default').length})
                  </label>
                </div>
              </div>

              <div className="country-grid">
                {filteredCountries.map((c) => {
                  const act = draftActions[c.code] || 'default';
                  const isBlocked = act === 'xdp_drop' || act === 'drop_silent' || act === 'block_403';
                  const tileCls = isBlocked
                    ? 'blocked'
                    : act === 'challenge_pow' || act === 'rate_limit'
                      ? 'challenged'
                      : act === 'allow'
                        ? 'allowed-explicit'
                        : '';
                  return (
                    <div key={c.code} className={`country-tile ${tileCls}`}>
                      <div className="row" style={{ justifyContent: 'space-between' }}>
                        <strong style={{ fontSize: '0.86rem' }}>
                          {flagEmoji(c.code)} {c.name} ({c.code})
                        </strong>
                        {isBlocked && <span className="badge badge-danger">BLOCKED</span>}
                      </div>
                      <div style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
                        CIDRs: {c.prefix_count.toLocaleString()} · Hits: {c.total_hits} ({c.blocked_hits} blocked)
                      </div>
                      <select
                        value={act}
                        onChange={(e) =>
                          setDraftActions((prev) => ({
                            ...prev,
                            [c.code]: e.target.value,
                          }))
                        }
                      >
                        <option value="default">Default ({globalGeoMode === 'allowlist' ? 'Blocked' : 'Allow'})</option>
                        <option value="drop_silent">Silent Drop (No 403 Reply)</option>
                        <option value="xdp_drop">Kernel Drop (eBPF/XDP Silent)</option>
                        <option value="block_403">HTTP 403 Block Page</option>
                        <option value="challenge_pow">JS PoW Bot Challenge</option>
                        <option value="rate_limit">Strict Rate Limit</option>
                        <option value="monitor">Monitor (Log Only)</option>
                        <option value="allow">Explicit Allow</option>
                      </select>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="card">
              <h2>Country IP Feed Sync History &amp; Snapshots</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source</th>
                      <th>Status</th>
                      <th>Countries</th>
                      <th>IPv4 / IPv6 CIDRs</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {syncHistory.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--muted)' }}>
                          No country IP sync runs recorded yet. Click "Sync Country IPs Now" above to download free RIR/IPdeny prefixes.
                        </td>
                      </tr>
                    ) : (
                      syncHistory.map((run) => (
                        <tr key={run.id}>
                          <td>{new Date(run.started_at).toLocaleString()}</td>
                          <td>{run.feed_name}</td>
                          <td>
                            <span
                              className={`badge ${
                                run.status === 'success'
                                  ? 'badge-ok'
                                  : run.status === 'rejected_sanity'
                                    ? 'badge-warn'
                                    : 'badge-danger'
                              }`}
                            >
                              {run.status}
                            </span>
                            {run.error_message && (
                              <div style={{ fontSize: '0.74rem', color: 'var(--danger)' }}>{run.error_message}</div>
                            )}
                          </td>
                          <td>{run.countries_count}</td>
                          <td>
                            {run.prefixes_v4.toLocaleString()} / {run.prefixes_v6.toLocaleString()}
                          </td>
                          <td>
                            {run.snapshot_path && (
                              <button
                                className="btn btn-sm"
                                onClick={async () => {
                                  await apiFetch('/api/v1/geo/rollback-snapshot', {
                                    method: 'POST',
                                    body: JSON.stringify({ snapshot_path: run.snapshot_path }),
                                  });
                                  showToast('Restored GeoIP snapshot.');
                                  refreshAll();
                                }}
                              >
                                <RotateCcw size={13} /> Restore
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* LIVE TRAFFIC TAB */}
        {tab === 'traffic' && (
          <div className="card">
            <div className="toolbar">
              <h2 style={{ margin: 0 }}>
                <Activity size={18} color="#38bdf8" /> Live Traffic Inspector ({events.length} recent)
              </h2>
              <button className="btn" onClick={refreshAll}>
                <RefreshCw size={14} /> Refresh
              </button>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Layer</th>
                    <th>Client IP</th>
                    <th>Country</th>
                    <th>Request</th>
                    <th>Rule / Reason</th>
                    <th>Action</th>
                    <th>Latency</th>
                    <th>Quick</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev, idx) => (
                    <tr key={`${ev.id}-${idx}`}>
                      <td style={{ whiteSpace: 'nowrap', color: 'var(--muted)' }}>
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </td>
                      <td>
                        <span className={`badge ${ev.layer === 'xdp' ? 'badge-info' : 'badge-muted'}`}>
                          {ev.layer.toUpperCase()}
                        </span>
                      </td>
                      <td>
                        <code>{ev.client_ip}</code>
                      </td>
                      <td>{ev.country_code ? `${flagEmoji(ev.country_code)} ${ev.country_code}` : '—'}</td>
                      <td>
                        <code>
                          {ev.method} {ev.uri}
                        </code>
                      </td>
                      <td style={{ maxWidth: 260 }}>
                        {ev.rule_id && <code>{ev.rule_id}</code>}{' '}
                        <span style={{ color: 'var(--muted)', fontSize: '0.77rem' }}>{ev.rule_message}</span>
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            ev.action === 'allow'
                              ? 'badge-ok'
                              : ev.action === 'challenge_pow' || ev.action === 'monitor'
                                ? 'badge-warn'
                                : 'badge-danger'
                          }`}
                        >
                          {ev.action}
                        </span>
                      </td>
                      <td>{ev.latency_us > 0 ? `${ev.latency_us}µs` : '—'}</td>
                      <td>
                        <div className="row" style={{ gap: '0.3rem', flexWrap: 'nowrap' }}>
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={() => handleQuickIP(ev.client_ip, 'ban', 'Quick-banned from Live Traffic', 60)}
                          >
                            Ban
                          </button>
                          <button
                            className="btn btn-sm btn-ok"
                            onClick={() => handleQuickIP(ev.client_ip, 'allow', 'Allowlisted from Live Traffic', 0)}
                          >
                            Allow
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* WORDPRESS SITES TAB */}
        {tab === 'sites' && (
          <div className="grid" style={{ gap: '1rem' }}>
            {sites.map((site, idx) => (
              <div className="card" key={site.id || idx}>
                <div className="toolbar">
                  <h2 style={{ margin: 0 }}>
                    <Server size={17} color="#38bdf8" /> {site.domain} → <code>{site.upstream_url}</code>
                  </h2>
                  <button className="btn btn-primary" onClick={() => handleSaveSite(site)}>
                    Save Site Policy
                  </button>
                </div>

                <div className="grid grid-4" style={{ marginBottom: '1rem' }}>
                  <div className="field">
                    <label>Upstream WordPress URL</label>
                    <input
                      value={site.upstream_url}
                      onChange={(e) => {
                        const next = [...sites];
                        next[idx] = { ...site, upstream_url: e.target.value };
                        setSites(next);
                      }}
                    />
                  </div>
                  <div className="field">
                    <label>WAF Mode</label>
                    <select
                      value={site.waf_mode}
                      onChange={(e) => {
                        const next = [...sites];
                        next[idx] = { ...site, waf_mode: e.target.value };
                        setSites(next);
                      }}
                    >
                      <option value="enforce">Enforce (Block Attacks)</option>
                      <option value="monitor">Monitor (Dry-Run Log Only)</option>
                      <option value="off">Off (Pass-Through)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>Admin/Login Allowed Countries (ISO-2 CSV)</label>
                    <input
                      placeholder="e.g. US, EG, DE (empty = any)"
                      value={(site.admin_countries || []).join(', ')}
                      onChange={(e) => {
                        const list = e.target.value
                          .split(',')
                          .map((s) => s.trim().toUpperCase())
                          .filter(Boolean);
                        const next = [...sites];
                        next[idx] = { ...site, admin_countries: list };
                        setSites(next);
                      }}
                    />
                  </div>
                  <div className="field">
                    <label>Topology</label>
                    <label className="row" style={{ marginTop: 6 }}>
                      <input
                        type="checkbox"
                        checked={site.behind_cdn}
                        onChange={(e) => {
                          const next = [...sites];
                          next[idx] = { ...site, behind_cdn: e.target.checked };
                          setSites(next);
                        }}
                      />
                      Behind CDN / Upstream Proxy
                    </label>
                  </div>
                </div>

                <h3>WordPress Shield &amp; OWASP Controls</h3>
                <div className="row" style={{ gap: '1.1rem' }}>
                  {(
                    [
                      ['enable_owasp_coraza', 'OWASP Coraza (SQLi/XSS/LFI/RCE)'],
                      ['enable_virtual_patches', 'WP CVE Virtual Patching'],
                      ['block_xmlrpc', 'Block xmlrpc.php'],
                      ['login_brute_force_protect', 'wp-login.php Brute-Force Shield'],
                      ['block_user_enumeration', 'Block User Enumeration'],
                      ['block_sensitive_files', 'Block Sensitive Files (.env/wp-config)'],
                      ['block_uploads_php', 'Block PHP in /uploads/'],
                      ['enable_pow_challenge', 'Self-Hosted JS PoW Bot Challenge'],
                      ['inject_security_headers', 'Inject Security Headers'],
                      ['auto_ban_on_critical_attack', 'Auto-Ban Critical Attacks in Kernel'],
                    ] as const
                  ).map(([key, label]) => (
                    <label key={key} className="row" style={{ fontSize: '0.83rem', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={Boolean(site.wp_hardening[key])}
                        onChange={(e) => {
                          const next = [...sites];
                          next[idx] = {
                            ...site,
                            wp_hardening: { ...site.wp_hardening, [key]: e.target.checked },
                          };
                          setSites(next);
                        }}
                      />
                      {label}
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* IP LISTS & CUSTOM RULES TAB */}
        {tab === 'rules' && (
          <div className="grid grid-2">
            <div className="card">
              <h2>IP Allowlist &amp; Banlist (Synced to eBPF/XDP)</h2>
              <div className="row" style={{ marginBottom: '0.9rem' }}>
                <input
                  placeholder="IP or CIDR (e.g. 203.0.113.5/32)"
                  value={newCIDR}
                  onChange={(e) => setNewCIDR(e.target.value)}
                />
                <select value={newIPType} onChange={(e) => setNewIPType(e.target.value as 'ban' | 'allow')}>
                  <option value="ban">Ban</option>
                  <option value="allow">Allowlist</option>
                </select>
                <input
                  placeholder="Reason"
                  value={newIPReason}
                  onChange={(e) => setNewIPReason(e.target.value)}
                  style={{ width: 150 }}
                />
                {newIPType === 'ban' && (
                  <input
                    type="number"
                    min={0}
                    value={newIPTTL}
                    onChange={(e) => setNewIPTTL(Number(e.target.value))}
                    title="TTL minutes (0 = permanent)"
                    style={{ width: 72 }}
                  />
                )}
                <button
                  className="btn btn-primary"
                  onClick={() => {
                    if (!newCIDR) return;
                    handleQuickIP(newCIDR, newIPType, newIPReason || 'Manual entry', newIPTTL);
                    setNewCIDR('');
                    setNewIPReason('');
                  }}
                >
                  Add
                </button>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>CIDR</th>
                      <th>Type</th>
                      <th>Source / Reason</th>
                      <th>Expires</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {ipEntries.map((ip) => (
                      <tr key={ip.id}>
                        <td>
                          <code>{ip.cidr}</code>
                        </td>
                        <td>
                          <span className={`badge ${ip.list_type === 'allow' ? 'badge-ok' : 'badge-danger'}`}>
                            {ip.list_type}
                          </span>
                        </td>
                        <td>
                          <span style={{ color: 'var(--muted)' }}>[{ip.source}]</span> {ip.reason}
                        </td>
                        <td>{ip.expires_at ? new Date(ip.expires_at).toLocaleString() : 'Permanent'}</td>
                        <td>
                          <button className="btn btn-sm btn-danger" onClick={() => handleDeleteIP(ip.id)}>
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <h2>Custom Layer 7 WAF Rules</h2>
              <form className="row" style={{ marginBottom: '0.9rem' }} onSubmit={handleCreateCustomRule}>
                <input placeholder="Rule Name" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
                <select value={ruleField} onChange={(e) => setRuleField(e.target.value)}>
                  <option value="uri">URI Path</option>
                  <option value="user_agent">User-Agent</option>
                  <option value="query">Query String</option>
                  <option value="country">Country ISO-2</option>
                  <option value="ip">Client IP</option>
                  <option value="header">Header (Name:Value)</option>
                </select>
                <select value={ruleOp} onChange={(e) => setRuleOp(e.target.value)}>
                  <option value="contains">contains</option>
                  <option value="equals">equals</option>
                  <option value="prefix">prefix</option>
                  <option value="regex">regex</option>
                </select>
                <input placeholder="Match value" value={ruleVal} onChange={(e) => setRuleVal(e.target.value)} />
                <select value={ruleAction} onChange={(e) => setRuleAction(e.target.value)}>
                  <option value="block_403">Block 403</option>
                  <option value="drop_silent">Silent Drop (No 403 Reply)</option>
                  <option value="xdp_ban">Kernel XDP Ban (Silent)</option>
                  <option value="challenge_pow">JS PoW Challenge</option>
                  <option value="allow">Bypass / Allow</option>
                  <option value="monitor">Log Only</option>
                </select>
                <button className="btn btn-primary" type="submit">
                  Create
                </button>
              </form>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Condition</th>
                      <th>Action</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {customRules.map((r) => (
                      <tr key={r.id}>
                        <td>{r.name}</td>
                        <td>
                          <code>
                            {r.field} {r.operator} "{r.value}"
                          </code>
                        </td>
                        <td>
                          <span className="badge badge-info">{r.action}</span>
                        </td>
                        <td>
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={async () => {
                              await apiFetch(`/api/v1/rules/custom/${r.id}`, { method: 'DELETE' });
                              refreshAll();
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* KERNEL eBPF / XDP TAB */}
        {tab === 'kernel' && fw && (
          <div className="grid" style={{ gap: '1.25rem' }}>
            <div className="card">
              <h2>
                <Cpu size={18} color="#38bdf8" /> Kernel Berkeley Packet Filter (eBPF / XDP) Status
              </h2>
              <div className="grid grid-4" style={{ marginTop: '0.75rem' }}>
                <div>
                  <h3>Active Backend</h3>
                  <span className={`badge ${fw.attached ? 'badge-ok' : 'badge-warn'}`}>{fw.backend}</span>
                </div>
                <div>
                  <h3>Interface &amp; Traffic Scope</h3>
                  <code>
                    {fw.interface} ·{' '}
                    {fw.block_all_ports
                      ? fw.exempt_ssh
                        ? 'ALL incoming traffic (SSH 22 safe)'
                        : 'ALL incoming traffic (incl. SSH 22)'
                      : `ports [${(fw.protected_ports || []).join(', ')}]`}
                  </code>
                  <div className="kpi-sub">
                    {fw.block_all_ports ? 'Host outbound DNS/HTTPS replies preserved' : 'SSH port 22 exempt'}
                  </div>
                </div>
                <div>
                  <h3>Double-Buffered Geo LPM Slot</h3>
                  <code>slot #{fw.active_geo_slot}</code>
                  <div className="kpi-sub">
                    {fw.geo_prefixes_v4.toLocaleString()} v4 · {fw.geo_prefixes_v6.toLocaleString()} v6
                  </div>
                </div>
                <div>
                  <h3>Origin-Lock Mode</h3>
                  <span className={`badge ${fw.origin_lock_only ? 'badge-info' : 'badge-muted'}`}>
                    {fw.origin_lock_only ? 'CDN Origin-Lock ON' : 'Direct-to-Origin'}
                  </span>
                </div>
              </div>
              {fw.fallback_reason && (
                <div
                  style={{
                    marginTop: '1rem',
                    padding: '0.75rem 1rem',
                    background: 'var(--surface-2)',
                    borderRadius: 8,
                    fontSize: '0.8rem',
                    color: 'var(--muted)',
                  }}
                >
                  <strong>Fallback Info:</strong> {fw.fallback_reason}
                  <div style={{ marginTop: '0.35rem' }}>
                    To enable kernel eBPF/XDP on Linux servers, grant <code>CAP_BPF</code> + <code>CAP_NET_ADMIN</code> (see{' '}
                    <code>deploy/systemd/wp-local-waf.service</code>).
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <h2>Kernel Traffic Scope Controls</h2>
              <div className="toolbar" style={{ marginBottom: 0 }}>
                <div className="row" style={{ gap: '1rem' }}>
                  <label className="row" style={{ cursor: 'pointer', fontSize: '0.86rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(fw.block_all_ports)}
                      onChange={async (e) => {
                        await apiFetch('/api/v1/kernel/scope', {
                          method: 'PUT',
                          body: JSON.stringify({
                            block_all_ports: e.target.checked,
                            exempt_ssh: fw.exempt_ssh ?? true,
                            safe_apply_enabled: safeApplyEnabled,
                            safe_apply_minutes: safeApplyMinutes,
                          }),
                        });
                        showToast(
                          e.target.checked
                            ? 'Kernel eBPF now blocks ALL incoming traffic from blocked countries & banned IPs.'
                            : 'Kernel eBPF scoped back to web ports (80/443).',
                        );
                        refreshAll();
                      }}
                    />
                    <strong>Block ALL incoming traffic (not just 80/443)</strong>
                  </label>
                  <label className="row" style={{ cursor: 'pointer', fontSize: '0.86rem' }}>
                    <input
                      type="checkbox"
                      checked={fw.exempt_ssh ?? true}
                      onChange={async (e) => {
                        await apiFetch('/api/v1/kernel/scope', {
                          method: 'PUT',
                          body: JSON.stringify({
                            block_all_ports: Boolean(fw.block_all_ports),
                            exempt_ssh: e.target.checked,
                            safe_apply_enabled: safeApplyEnabled,
                            safe_apply_minutes: safeApplyMinutes,
                          }),
                        });
                        showToast(e.target.checked ? 'SSH port 22 kept exempt.' : 'SSH port 22 now subject to eBPF blocking!');
                        refreshAll();
                      }}
                    />
                    Keep SSH port 22 exempt (Recommended)
                  </label>
                </div>
              </div>
            </div>

            <div className="grid grid-4">
              <div className="card">
                <h3>Packets Passed</h3>
                <div className="kpi" style={{ color: 'var(--ok)' }}>
                  {fw.packets_passed.toLocaleString()}
                </div>
              </div>
              <div className="card">
                <h3>Dropped: Country GeoIP</h3>
                <div className="kpi" style={{ color: 'var(--danger)' }}>
                  {fw.packets_dropped_geo.toLocaleString()}
                </div>
              </div>
              <div className="card">
                <h3>Dropped: Auto-Ban / Threat IP</h3>
                <div className="kpi" style={{ color: 'var(--danger)' }}>
                  {fw.packets_dropped_ban.toLocaleString()}
                </div>
              </div>
              <div className="card">
                <h3>Dropped: L4 Rate Limit</h3>
                <div className="kpi" style={{ color: 'var(--warn)' }}>
                  {fw.packets_dropped_rate.toLocaleString()}
                </div>
              </div>
            </div>
          </div>
        )}
      </main>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
