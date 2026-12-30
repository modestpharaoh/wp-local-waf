package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"

	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
	"github.com/modestpharaoh/wp-local-waf/internal/waf"
)

// EventSink broadcasts live security events (e.g., to WebSocket clients).
type EventSink func(ev storage.SecurityEvent)

type runtimeState struct {
	sitesByDomain     map[string]storage.Site
	defaultSite       *storage.Site
	proxiesByDomain   map[string]*httputil.ReverseProxy
	globalGeoMode     string // blocklist | allowlist
	geoRules          []storage.GeoRule
	customRules       []storage.CustomRule
	allowTable        *bart.Table[struct{}]
	banTable          *bart.Table[storage.IPEntry]
	emergencyDisabled bool
}

// WAFProxy is the Layer 7 WordPress reverse proxy + inspection pipeline.
type WAFProxy struct {
	store     *storage.Store
	geo       *geoip.Engine
	fw        firewall.Engine
	coraza    *waf.CorazaEngine
	hardener  *waf.WPHardener
	botShield *waf.BotShield
	logger    *slog.Logger
	onEvent   EventSink

	state    atomic.Pointer[runtimeState]
	eventsCh chan storage.SecurityEvent
	stopOnce sync.Once
	stopCh   chan struct{}
}

func NewWAFProxy(
	store *storage.Store,
	geo *geoip.Engine,
	fw firewall.Engine,
	coraza *waf.CorazaEngine,
	hardener *waf.WPHardener,
	botShield *waf.BotShield,
	logger *slog.Logger,
	onEvent EventSink,
) *WAFProxy {
	p := &WAFProxy{
		store:     store,
		geo:       geo,
		fw:        fw,
		coraza:    coraza,
		hardener:  hardener,
		botShield: botShield,
		logger:    logger,
		onEvent:   onEvent,
		eventsCh:  make(chan storage.SecurityEvent, 4096),
		stopCh:    make(chan struct{}),
	}
	go p.eventWriterLoop()
	return p
}

func (p *WAFProxy) Close() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
}

// Reconcile reloads all policies, sites, geo rules, IP allowlists/banlists, and custom rules
// from SQLite, atomically updates the in-memory L7 state, AND synchronizes the kernel eBPF/XDP
// firewall backend.
func (p *WAFProxy) Reconcile(ctx context.Context) error {
	sites, err := p.store.ListSites(ctx)
	if err != nil {
		return err
	}
	geoRules, err := p.store.ListGeoRules(ctx)
	if err != nil {
		return err
	}
	ipEntries, err := p.store.ListIPEntries(ctx, "")
	if err != nil {
		return err
	}
	customRules, err := p.store.ListCustomRules(ctx)
	if err != nil {
		return err
	}
	globalGeoMode, err := p.store.GetSetting(ctx, "global_geo_mode", "blocklist")
	if err != nil {
		return err
	}
	emergStr, _ := p.store.GetSetting(ctx, "emergency_disabled", "false")
	emergencyDisabled := emergStr == "true"

	st := &runtimeState{
		sitesByDomain:     make(map[string]storage.Site, len(sites)),
		proxiesByDomain:   make(map[string]*httputil.ReverseProxy, len(sites)),
		globalGeoMode:     globalGeoMode,
		geoRules:          geoRules,
		customRules:       customRules,
		allowTable:        &bart.Table[struct{}]{},
		banTable:          &bart.Table[storage.IPEntry]{},
		emergencyDisabled: emergencyDisabled,
	}

	anyBehindCDN := false
	var trustedProxyPrefixes []netip.Prefix

	for i := range sites {
		s := sites[i]
		if !s.Enabled {
			continue
		}
		domain := strings.ToLower(s.Domain)
		st.sitesByDomain[domain] = s
		if st.defaultSite == nil {
			cp := s
			st.defaultSite = &cp
		}
		if s.BehindCDN {
			anyBehindCDN = true
			for _, tp := range s.TrustedProxies {
				if pfx, ok := parseIPOrCIDR(tp); ok {
					trustedProxyPrefixes = append(trustedProxyPrefixes, pfx)
				}
			}
		}
		if u, err := url.Parse(s.UpstreamURL); err == nil {
			rp := httputil.NewSingleHostReverseProxy(u)
			origDirector := rp.Director
			rp.Director = func(req *http.Request) {
				origHost := req.Host
				origDirector(req)
				req.Host = origHost
				req.Header.Set("X-Forwarded-Host", origHost)
				if req.TLS != nil {
					req.Header.Set("X-Forwarded-Proto", "https")
				} else if req.Header.Get("X-Forwarded-Proto") == "" {
					req.Header.Set("X-Forwarded-Proto", "http")
				}
			}
			rp.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
				p.logger.Error("upstream proxy error", "domain", domain, "upstream", s.UpstreamURL, "err", err)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = fmt.Fprintf(w, "WP-Local-WAF: Upstream WordPress backend unavailable (%s)\n", domain)
			}
			st.proxiesByDomain[domain] = rp
		}
	}

	// Always allow loopback & RFC1918 private addresses to prevent self-lockout.
	defaultAllows := []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	var fwAllows []netip.Prefix
	for _, cidr := range defaultAllows {
		if pfx, err := netip.ParsePrefix(cidr); err == nil {
			st.allowTable.Insert(pfx, struct{}{})
			fwAllows = append(fwAllows, pfx)
		}
	}
	fwAllows = append(fwAllows, trustedProxyPrefixes...)

	fwBans := make(map[netip.Addr]time.Duration)
	now := time.Now().UTC()
	for _, e := range ipEntries {
		pfx, ok := parseIPOrCIDR(e.CIDR)
		if !ok {
			continue
		}
		if e.ListType == "allow" {
			st.allowTable.Insert(pfx, struct{}{})
			fwAllows = append(fwAllows, pfx)
		} else if e.ListType == "ban" {
			if e.ExpiresAt != nil && now.After(*e.ExpiresAt) {
				continue
			}
			st.banTable.Insert(pfx, e)
			if pfx.IsSingleIP() {
				var ttl time.Duration
				if e.ExpiresAt != nil {
					ttl = time.Until(*e.ExpiresAt)
					if ttl < time.Second {
						ttl = time.Second
					}
				}
				fwBans[pfx.Addr().Unmap()] = ttl
			}
		}
	}

	p.state.Store(st)

	// Synchronize kernel firewall backend (eBPF/XDP or nftables).
	if p.fw != nil {
		blockAllStr, _ := p.store.GetSetting(ctx, "kernel_block_all_ports", "false")
		exemptSSHStr, _ := p.store.GetSetting(ctx, "kernel_exempt_ssh", "true")
		_ = p.fw.SetEnabled(!emergencyDisabled)
		_ = p.fw.SetOriginLock(anyBehindCDN && len(trustedProxyPrefixes) > 0)
		_ = p.fw.SetPortScope(blockAllStr == "true", exemptSSHStr != "false")
		if globalGeoMode == "allowlist" {
			_ = p.fw.SetGeoMode(firewall.GeoModeAllowlist)
		} else {
			_ = p.fw.SetGeoMode(firewall.GeoModeBlocklist)
		}
		_ = p.fw.SyncAllowlist(fwAllows)
		_ = p.fw.SyncBans(fwBans)

		// Build O(1) country action table for kernel XDP/TC drops (only global whole-site rules).
		actions := make(map[uint16]firewall.GeoAction)
		for _, gr := range geoRules {
			if !gr.Enabled || gr.SiteID != 0 || gr.ScopePath != "" {
				continue
			}
			id, ok := geoip.CountryID(gr.CountryCode)
			if !ok {
				continue
			}
			if globalGeoMode == "allowlist" {
				if gr.Action == "allow" {
					actions[id] = firewall.GeoActionPass
				}
			} else if gr.Action == "xdp_drop" || gr.Action == "drop_silent" {
				actions[id] = firewall.GeoActionDrop
			}
		}
		_ = p.fw.SetCountryActions(actions)
	}

	return nil
}

// ServeHTTP executes the full Layer 7 WAF pipeline and proxies clean requests to WordPress.
func (p *WAFProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	st := p.state.Load()
	if st == nil || st.defaultSite == nil {
		http.Error(w, "WP-Local-WAF: no WordPress site configured", http.StatusServiceUnavailable)
		return
	}

	site, rp := p.resolveSite(st, r.Host)
	clientIP := resolveClientIP(r, site)

	// Internal PoW verification endpoint.
	if r.URL.Path == "/__wp_waf/pow-verify" && r.Method == http.MethodPost {
		p.botShield.HandlePoWVerify(w, r, clientIP.String(), site.WPHardening.PoWDifficultyBits)
		return
	}

	// Lookup country code in lock-free userspace bart table.
	cc, _, _ := p.geo.Lookup(clientIP)

	// Emergency bypass or WAF off -> straight to WordPress.
	if st.emergencyDisabled || site.WAFMode == "off" {
		p.forwardToWordPress(w, r, rp, site, clientIP, cc, start, "allow", "", "")
		return
	}

	monitorOnly := site.WAFMode == "monitor"

	// 1. Top-priority IP Allowlist check (admin anti-lockout, loopback, RFC1918).
	if clientIP.IsValid() && st.allowTable.Contains(clientIP) {
		p.forwardToWordPress(w, r, rp, site, clientIP, cc, start, "allow", "ALLOWLIST", "Allowlisted IP")
		return
	}

	// 2. Active IP Banlist check.
	if clientIP.IsValid() {
		if ban, ok := st.banTable.Lookup(clientIP); ok {
			if ban.ExpiresAt == nil || time.Now().UTC().Before(*ban.ExpiresAt) {
				if !monitorOnly {
					p.blockRequest(w, r, site, clientIP, cc, start, http.StatusForbidden, "block_403", "IP-BAN", "IP banned: "+ban.Reason)
					return
				}
				p.emitEvent(site, "l7", clientIP, cc, r, "IP-BAN", "[MONITOR] "+ban.Reason, "monitor", http.StatusOK, start)
			}
		}
	}

	// 3. Country Geo-Blocking (whole-site + Admin/Login path-scoped geo-fencing).
	if verdict, ruleID, msg := p.evaluateGeo(st, site, r, cc); verdict != "" && verdict != "allow" {
		switch verdict {
		case "monitor":
			p.emitEvent(site, "l7", clientIP, cc, r, ruleID, "[MONITOR] "+msg, "monitor", http.StatusOK, start)
		case "challenge_pow":
			if !p.botShield.HasValidClearance(r, clientIP.String()) {
				if !monitorOnly {
					p.botShield.ServePoWChallenge(w, r, clientIP.String(), site.WPHardening.PoWDifficultyBits, msg)
					p.emitEvent(site, "l7", clientIP, cc, r, ruleID, msg, "challenge_pow", http.StatusTooManyRequests, start)
					return
				}
			}
		case "rate_limit":
			if !p.botShield.AllowRate("geo:"+clientIP.String(), 20, 5) && !monitorOnly {
				p.blockRequest(w, r, site, clientIP, cc, start, http.StatusTooManyRequests, "rate_limit", ruleID, msg)
				return
			}
		case "drop_silent", "xdp_drop":
			if !monitorOnly {
				p.dropSilent(w, r, site, clientIP, cc, start, ruleID, msg)
				return
			}
			p.emitEvent(site, "l7", clientIP, cc, r, ruleID, "[MONITOR] "+msg, "monitor", http.StatusOK, start)
		default: // block_403
			if !monitorOnly {
				p.blockRequest(w, r, site, clientIP, cc, start, http.StatusForbidden, "block_403", ruleID, msg)
				return
			}
			p.emitEvent(site, "l7", clientIP, cc, r, ruleID, "[MONITOR] "+msg, "monitor", http.StatusOK, start)
		}
	}

	// 4. Custom No-Code L7 Rules.
	if rule, matched := waf.EvaluateCustomRules(st.customRules, site.ID, r, clientIP.String(), cc); matched {
		switch rule.Action {
		case "allow":
			p.forwardToWordPress(w, r, rp, site, clientIP, cc, start, "allow", fmt.Sprintf("CUSTOM-%d", rule.ID), rule.Name)
			return
		case "monitor":
			p.emitEvent(site, "l7", clientIP, cc, r, fmt.Sprintf("CUSTOM-%d", rule.ID), "[MONITOR] "+rule.Name, "monitor", http.StatusOK, start)
		case "challenge_pow":
			if !p.botShield.HasValidClearance(r, clientIP.String()) && !monitorOnly {
				p.botShield.ServePoWChallenge(w, r, clientIP.String(), site.WPHardening.PoWDifficultyBits, rule.Name)
				p.emitEvent(site, "l7", clientIP, cc, r, fmt.Sprintf("CUSTOM-%d", rule.ID), rule.Name, "challenge_pow", http.StatusTooManyRequests, start)
				return
			}
		case "drop_silent":
			if !monitorOnly {
				p.dropSilent(w, r, site, clientIP, cc, start, fmt.Sprintf("CUSTOM-%d", rule.ID), rule.Name)
				return
			}
		case "xdp_ban":
			if !monitorOnly {
				p.autoBanIP(clientIP, time.Duration(site.WPHardening.AutoBanMinutes)*time.Minute, "Custom rule: "+rule.Name)
				p.dropSilent(w, r, site, clientIP, cc, start, fmt.Sprintf("CUSTOM-%d", rule.ID), rule.Name)
				return
			}
		default:
			if !monitorOnly {
				p.blockRequest(w, r, site, clientIP, cc, start, http.StatusForbidden, "block_403", fmt.Sprintf("CUSTOM-%d", rule.ID), rule.Name)
				return
			}
		}
	}

	// 5. L7 Per-IP Rate Limit.
	if site.RateLimit.Enabled && !p.botShield.AllowRate(clientIP.String(), site.RateLimit.RequestsPerMin, site.RateLimit.Burst) {
		if site.WPHardening.EnablePoWChallenge && !p.botShield.HasValidClearance(r, clientIP.String()) {
			if !monitorOnly {
				p.botShield.ServePoWChallenge(w, r, clientIP.String(), site.WPHardening.PoWDifficultyBits, "Rate limit exceeded")
				p.emitEvent(site, "l7", clientIP, cc, r, "L7-RATELIMIT-POW", "Rate limit exceeded -> PoW challenge", "challenge_pow", http.StatusTooManyRequests, start)
				return
			}
		} else if !monitorOnly {
			p.blockRequest(w, r, site, clientIP, cc, start, http.StatusTooManyRequests, "rate_limit", "L7-RATELIMIT", "HTTP rate limit exceeded")
			return
		}
	}

	// 6. WordPress Hardening, Honeypots, Login Shield & CVE Virtual Patching.
	if res := p.hardener.Inspect(r, clientIP.String(), site.WPHardening); res.Blocked {
		if !monitorOnly {
			if res.Critical && site.WPHardening.AutoBanOnCriticalAttack {
				p.autoBanIP(clientIP, time.Duration(site.WPHardening.AutoBanMinutes)*time.Minute, res.Message)
			}
			p.blockRequest(w, r, site, clientIP, cc, start, res.Status, "block_403", res.RuleID, res.Message)
			return
		}
		p.emitEvent(site, "l7", clientIP, cc, r, res.RuleID, "[MONITOR] "+res.Message, "monitor", http.StatusOK, start)
	}

	// 7. OWASP Coraza L7 Engine (SQLi, XSS, LFI, RCE, PHP Injection).
	if site.WPHardening.EnableOWASPCoraza && p.coraza != nil {
		if res := p.coraza.InspectRequest(r, clientIP.String()); res.Blocked {
			if !monitorOnly {
				if res.Critical && site.WPHardening.AutoBanOnCriticalAttack {
					p.autoBanIP(clientIP, time.Duration(site.WPHardening.AutoBanMinutes)*time.Minute, res.Message)
				}
				p.blockRequest(w, r, site, clientIP, cc, start, res.Status, "block_403", res.RuleID, res.Message)
				return
			}
			p.emitEvent(site, "l7", clientIP, cc, r, res.RuleID, "[MONITOR] "+res.Message, "monitor", http.StatusOK, start)
		}
	}

	// Clean -> Forward to WordPress upstream with security headers & login response inspection.
	p.forwardToWordPress(w, r, rp, site, clientIP, cc, start, "allow", "", "")
}

func (p *WAFProxy) evaluateGeo(st *runtimeState, site storage.Site, r *http.Request, cc string) (action, ruleID, msg string) {
	pathLower := strings.ToLower(r.URL.Path)

	// Path-scoped Admin/Login Geo-Fencing (e.g. allow global storefront, restrict /wp-login.php & /wp-admin).
	if len(site.AdminCountries) > 0 && isWPAdminPath(pathLower) {
		if cc == "" {
			return "", "", ""
		}
		allowed := false
		for _, ac := range site.AdminCountries {
			if strings.EqualFold(ac, cc) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "block_403", "GEO-ADMIN-FENCE", fmt.Sprintf("Admin/login access denied from country %s", cc)
		}
	}

	if cc == "" {
		return "", "", ""
	}

	// Check specific path-scoped rules first, then whole-site rules.
	var matchedRule *storage.GeoRule
	for i := range st.geoRules {
		gr := &st.geoRules[i]
		if !gr.Enabled {
			continue
		}
		if gr.SiteID != 0 && gr.SiteID != site.ID {
			continue
		}
		if !strings.EqualFold(gr.CountryCode, cc) {
			continue
		}
		if gr.ScopePath != "" {
			if strings.HasPrefix(pathLower, strings.ToLower(gr.ScopePath)) {
				matchedRule = gr
				break
			}
			continue
		}
		if matchedRule == nil {
			matchedRule = gr
		}
	}

	geoMode := site.GeoMode
	if geoMode == "" {
		geoMode = st.globalGeoMode
	}

	if geoMode == "allowlist" {
		if matchedRule != nil && matchedRule.Action == "allow" {
			return "allow", "", ""
		}
		return "block_403", "GEO-ALLOWLIST", fmt.Sprintf("Country %s is not in Geo Allowlist", cc)
	}

	// Blocklist mode
	if matchedRule != nil && matchedRule.Action != "allow" {
		return matchedRule.Action, "GEO-BLOCK-" + cc, fmt.Sprintf("Country %s blocked by Geo policy (%s)", cc, matchedRule.Action)
	}
	return "", "", ""
}

func (p *WAFProxy) forwardToWordPress(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	site storage.Site,
	clientIP netip.Addr,
	cc string,
	start time.Time,
	action, ruleID, ruleMsg string,
) {
	rec := &statusRecorder{
		ResponseWriter: w,
		status:         http.StatusOK,
		injectHeaders:  site.WPHardening.InjectSecurityHeaders,
	}
	rp.ServeHTTP(rec, r)

	// Detect failed wp-login.php attempts (WP returns 200 on failed login, 302 on success).
	if r.Method == http.MethodPost && strings.HasSuffix(strings.ToLower(r.URL.Path), "/wp-login.php") {
		if p.hardener.RecordLoginOutcome(clientIP.String(), "", rec.status, site.WPHardening) {
			p.autoBanIP(clientIP, time.Duration(site.WPHardening.LoginBanMinutes)*time.Minute, "Excessive wp-login.php brute-force failures")
		}
	}

	p.emitEvent(site, "l7", clientIP, cc, r, ruleID, ruleMsg, action, rec.status, start)
}

func (p *WAFProxy) dropSilent(
	w http.ResponseWriter,
	r *http.Request,
	site storage.Site,
	clientIP netip.Addr,
	cc string,
	start time.Time,
	ruleID, msg string,
) {
	p.emitEvent(site, "l7", clientIP, cc, r, ruleID, msg, "drop_silent", 0, start)
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			return
		}
	}
	// Standard net/http silent abort for HTTP/2 (RST_STREAM) without sending any 403 status/body.
	panic(http.ErrAbortHandler)
}

func (p *WAFProxy) blockRequest(
	w http.ResponseWriter,
	r *http.Request,
	site storage.Site,
	clientIP netip.Addr,
	cc string,
	start time.Time,
	status int,
	action, ruleID, msg string,
) {
	if status < 400 {
		status = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-WAF-Block", ruleID)
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Access Denied — WP-Local-WAF</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{background:#111827;border:1px solid #334155;border-radius:12px;padding:2rem;max-width:480px;text-align:center}
h1{color:#f87171;margin-top:0}code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#38bdf8}</style></head>
<body><div class="box"><h1>Access Blocked</h1><p>This request was blocked by <strong>WP-Local-WAF</strong>.</p>
<p>Rule: <code>%s</code></p><p style="color:#94a3b8;font-size:.85rem">IP: %s %s</p></div></body></html>`,
		ruleID, clientIP.String(), cc)

	p.emitEvent(site, "l7", clientIP, cc, r, ruleID, msg, action, status, start)
}

// autoBanIP persists a dynamic attacker ban in SQLite AND pushes it into the kernel eBPF/XDP map
// so subsequent flood packets are dropped at wire speed in the kernel!
func (p *WAFProxy) autoBanIP(ip netip.Addr, dur time.Duration, reason string) {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() {
		return
	}
	if dur <= 0 {
		dur = 30 * time.Minute
	}
	exp := time.Now().UTC().Add(dur)
	cidr := ip.String() + "/32"
	if ip.Is6() {
		cidr = ip.String() + "/128"
	}

	// Push to kernel eBPF/XDP immediately (nanoseconds).
	if p.fw != nil {
		if err := p.fw.UpsertBan(ip, dur, 1); err != nil {
			p.logger.Warn("failed to push auto-ban to kernel firewall", "ip", ip, "err", err)
		}
	}

	// Persist in SQLite and refresh L7 ban table asynchronously.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = p.store.UpsertIPEntry(ctx, storage.IPEntry{
			CIDR:      cidr,
			ListType:  "ban",
			Source:    "autoban",
			Reason:    reason,
			ExpiresAt: &exp,
		})
		_ = p.Reconcile(ctx)
	}()
}

func (p *WAFProxy) emitEvent(
	site storage.Site,
	layer string,
	ip netip.Addr,
	cc string,
	r *http.Request,
	ruleID, ruleMsg, action string,
	status int,
	start time.Time,
) {
	ev := storage.SecurityEvent{
		Timestamp:   time.Now().UTC(),
		SiteDomain:  site.Domain,
		Layer:       layer,
		ClientIP:    ip.String(),
		CountryCode: cc,
		Method:      r.Method,
		Host:        r.Host,
		URI:         r.URL.RequestURI(),
		UserAgent:   r.UserAgent(),
		RuleID:      ruleID,
		RuleMessage: ruleMsg,
		Action:      action,
		StatusCode:  status,
		LatencyUS:   time.Since(start).Microseconds(),
	}
	if p.onEvent != nil {
		p.onEvent(ev)
	}
	select {
	case p.eventsCh <- ev:
	default:
		// Drop telemetry rather than stalling HTTP traffic under extreme load.
	}
}

func (p *WAFProxy) eventWriterLoop() {
	for {
		select {
		case <-p.stopCh:
			return
		case ev := <-p.eventsCh:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = p.store.InsertEvent(ctx, ev)
			cancel()
		}
	}
}

func (p *WAFProxy) resolveSite(st *runtimeState, host string) (storage.Site, *httputil.ReverseProxy) {
	h := strings.ToLower(host)
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	if s, ok := st.sitesByDomain[h]; ok {
		return s, st.proxiesByDomain[h]
	}
	return *st.defaultSite, st.proxiesByDomain[strings.ToLower(st.defaultSite.Domain)]
}

func resolveClientIP(r *http.Request, site storage.Site) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, _ := netip.ParseAddr(strings.TrimSpace(host))
	remote = remote.Unmap()

	if !site.BehindCDN {
		return remote
	}

	// Only honor forwarded headers if RemoteAddr matches a configured trusted proxy (or if none configured in behind_cdn mode).
	trusted := len(site.TrustedProxies) == 0
	for _, tp := range site.TrustedProxies {
		if pfx, ok := parseIPOrCIDR(tp); ok && remote.IsValid() && pfx.Contains(remote) {
			trusted = true
			break
		}
	}
	if !trusted {
		return remote
	}

	for _, hdr := range []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			if ip, err := netip.ParseAddr(v); err == nil {
				return ip.Unmap()
			}
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip, err := netip.ParseAddr(first); err == nil {
			return ip.Unmap()
		}
	}
	return remote
}

func parseIPOrCIDR(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), true
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		bits := 32
		if ip.Is6() {
			bits = 128
		}
		return netip.PrefixFrom(ip, bits), true
	}
	return netip.Prefix{}, false
}

func isWPAdminPath(pathLower string) bool {
	return pathLower == "/wp-login.php" ||
		strings.HasPrefix(pathLower, "/wp-admin") ||
		pathLower == "/xmlrpc.php"
}

type statusRecorder struct {
	http.ResponseWriter
	status        int
	wroteHeader   bool
	injectHeaders bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.wroteHeader = true
	sr.status = code
	if sr.injectHeaders {
		h := sr.Header()
		h.Del("X-Powered-By")
		h.Set("Server", "WP-Local-WAF")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(b)
}
