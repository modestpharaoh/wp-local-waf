package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
	"github.com/modestpharaoh/wp-local-waf/internal/proxy"
	"github.com/modestpharaoh/wp-local-waf/internal/safeapply"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
	"github.com/modestpharaoh/wp-local-waf/internal/version"
)

type Server struct {
	cfg       *config.Config
	store     *storage.Store
	geo       *geoip.Engine
	fw        firewall.Engine
	wafProxy  *proxy.WAFProxy
	safeApply *safeapply.Manager
	wsHub     *WSHub
	uiFS      fs.FS
	logger    *slog.Logger
	mux       *http.ServeMux
	startedAt time.Time
}

func NewServer(
	cfg *config.Config,
	store *storage.Store,
	geo *geoip.Engine,
	fw firewall.Engine,
	wafProxy *proxy.WAFProxy,
	safeApply *safeapply.Manager,
	wsHub *WSHub,
	uiFS fs.FS,
	logger *slog.Logger,
) *Server {
	s := &Server{
		cfg:       cfg,
		store:     store,
		geo:       geo,
		fw:        fw,
		wafProxy:  wafProxy,
		safeApply: safeApply,
		wsHub:     wsHub,
		uiFS:      uiFS,
		logger:    logger,
		mux:       http.NewServeMux(),
		startedAt: time.Now().UTC(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	// Public auth & Prometheus metrics
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Authenticated admin API endpoints
	s.mux.Handle("POST /api/v1/auth/totp/setup", s.requireAuth(http.HandlerFunc(s.handleTOTPSetup)))
	s.mux.Handle("POST /api/v1/auth/totp/enable", s.requireAuth(http.HandlerFunc(s.handleTOTPEnable)))

	s.mux.Handle("GET /api/v1/status", s.requireAuth(http.HandlerFunc(s.handleStatus)))
	s.mux.Handle("PUT /api/v1/kernel/scope", s.requireAuth(http.HandlerFunc(s.handleUpdateKernelScope)))
	s.mux.Handle("POST /api/v1/emergency-bypass", s.requireAuth(http.HandlerFunc(s.handleEmergencyBypass)))

	s.mux.Handle("GET /api/v1/sites", s.requireAuth(http.HandlerFunc(s.handleListSites)))
	s.mux.Handle("POST /api/v1/sites", s.requireAuth(http.HandlerFunc(s.handleUpsertSite)))
	s.mux.Handle("DELETE /api/v1/sites/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteSite)))

	s.mux.Handle("GET /api/v1/geo/catalog", s.requireAuth(http.HandlerFunc(s.handleGeoCatalog)))
	s.mux.Handle("GET /api/v1/geo/rules", s.requireAuth(http.HandlerFunc(s.handleListGeoRules)))
	s.mux.Handle("PUT /api/v1/geo/policy", s.requireAuth(http.HandlerFunc(s.handleUpdateGeoPolicy)))
	s.mux.Handle("POST /api/v1/geo/sync", s.requireAuth(http.HandlerFunc(s.handleGeoSync)))
	s.mux.Handle("GET /api/v1/geo/sync-history", s.requireAuth(http.HandlerFunc(s.handleGeoSyncHistory)))
	s.mux.Handle("POST /api/v1/geo/rollback-snapshot", s.requireAuth(http.HandlerFunc(s.handleGeoRollbackSnapshot)))

	s.mux.Handle("GET /api/v1/changes/pending", s.requireAuth(http.HandlerFunc(s.handleListPendingChanges)))
	s.mux.Handle("POST /api/v1/changes/{id}/confirm", s.requireAuth(http.HandlerFunc(s.handleConfirmChange)))
	s.mux.Handle("POST /api/v1/changes/{id}/rollback", s.requireAuth(http.HandlerFunc(s.handleRollbackChange)))

	s.mux.Handle("GET /api/v1/ip-lists", s.requireAuth(http.HandlerFunc(s.handleListIPs)))
	s.mux.Handle("POST /api/v1/ip-lists", s.requireAuth(http.HandlerFunc(s.handleUpsertIP)))
	s.mux.Handle("DELETE /api/v1/ip-lists/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteIP)))

	s.mux.Handle("GET /api/v1/rules/custom", s.requireAuth(http.HandlerFunc(s.handleListCustomRules)))
	s.mux.Handle("POST /api/v1/rules/custom", s.requireAuth(http.HandlerFunc(s.handleCreateCustomRule)))
	s.mux.Handle("DELETE /api/v1/rules/custom/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteCustomRule)))

	s.mux.Handle("GET /api/v1/events", s.requireAuth(http.HandlerFunc(s.handleListEvents)))
	s.mux.Handle("GET /api/v1/stream/traffic", s.requireAuth(http.HandlerFunc(s.wsHub.ServeWS)))

	// Embedded Web Dashboard SPA fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

// --- Auth Middleware & Handlers ---

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		uid, ok, err := s.store.ValidateSession(r.Context(), hashSessionToken(token))
		if err != nil || !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired session"})
			return
		}
		ctx := context.WithValue(r.Context(), ctxUserIDKey{}, uid)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type ctxUserIDKey struct{}

func extractToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	u, err := s.store.GetAdminUser(r.Context(), strings.TrimSpace(req.Username))
	if err != nil || u == nil || !VerifyPassword(req.Password, u.PasswordHash) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	if u.TOTPEnabled && !VerifyTOTP(u.TOTPSecret, req.TOTPCode, time.Now()) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid TOTP code", "totp_required": true})
		return
	}
	token := generateRandomToken(32)
	exp := time.Now().UTC().Add(12 * time.Hour)
	if err := s.store.CreateSession(r.Context(), hashSessionToken(token), u.ID, remoteHost(r), exp); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create session"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  exp,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      u.Username,
		"totp_enabled":  u.TOTPEnabled,
		"token":         token,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if token := extractToken(r); token != "" {
		_ = s.store.DeleteSession(r.Context(), hashSessionToken(token))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	if token == "" {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	_, ok, _ := s.store.ValidateSession(r.Context(), hashSessionToken(token))
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": ok,
		"admin_ip":      remoteHost(r),
	})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	uid, _ := r.Context().Value(ctxUserIDKey{}).(int64)
	secret, err := GenerateTOTPSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.store.UpdateAdminTOTP(r.Context(), uid, secret, false); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	uri := fmt.Sprintf("otpauth://totp/WP-Local-WAF:admin?secret=%s&issuer=WP-Local-WAF", secret)
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "otpauth_uri": uri})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	uid, _ := r.Context().Value(ctxUserIDKey{}).(int64)
	var req struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Username == "" {
		req.Username = s.cfg.Server.AdminDefaultUser
	}
	u, err := s.store.GetAdminUser(r.Context(), req.Username)
	if err != nil || u == nil || u.TOTPSecret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "run TOTP setup first"})
		return
	}
	if !VerifyTOTP(u.TOTPSecret, req.Code, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TOTP verification code"})
		return
	}
	_ = s.store.UpdateAdminTOTP(r.Context(), uid, u.TOTPSecret, true)
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

// --- Status & Emergency Bypass ---

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	dash, err := s.store.GetDashboardStats(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	v4, v6, countries, genAt, src, _ := s.geo.DatasetStats()
	pending, _ := s.safeApply.ListPending(r.Context())
	globalGeoMode, _ := s.store.GetSetting(r.Context(), "global_geo_mode", "blocklist")

	var fwStats firewall.Stats
	if s.fw != nil {
		fwStats = s.fw.Stats()
	}

	adminIP := remoteHost(r)
	adminCC := ""
	if ip, err := netip.ParseAddr(adminIP); err == nil {
		adminCC, _, _ = s.geo.Lookup(ip)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"service_version":  version.ServiceVersion,
		"uptime_seconds":   int64(time.Since(s.startedAt).Seconds()),
		"dashboard":        dash,
		"firewall":         fwStats,
		"global_geo_mode":  globalGeoMode,
		"pending_changes":  pending,
		"admin_ip":         adminIP,
		"admin_country":    adminCC,
		"safe_apply":       s.cfg.SafeApply,
		"geoip_dataset": map[string]any{
			"total_v4":     v4,
			"total_v6":     v6,
			"countries":    countries,
			"generated_at": genAt,
			"source":       src,
			"schedule":     s.cfg.GeoIP.UpdateSchedule,
		},
	})
}

func (s *Server) handleUpdateKernelScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BlockAllPorts    bool `json:"block_all_ports"`
		ExemptSSH        bool `json:"exempt_ssh"`
		SafeApplyEnabled bool `json:"safe_apply_enabled"`
		SafeApplyMinutes int  `json:"safe_apply_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	var pending *storage.PendingChange
	if req.SafeApplyEnabled {
		desc := "Kernel eBPF scope: web ports (80/443) only"
		if req.BlockAllPorts {
			if req.ExemptSSH {
				desc = "Kernel eBPF scope: ALL incoming traffic (SSH port 22 exempt)"
			} else {
				desc = "Kernel eBPF scope: ALL incoming traffic (INCLUDING SSH port 22!)"
			}
		}
		var err error
		pending, err = s.safeApply.Begin(r.Context(), "kernel_config", desc, remoteHost(r), req.SafeApplyMinutes)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	blockAllVal := "false"
	if req.BlockAllPorts {
		blockAllVal = "true"
	}
	exemptSSHVal := "false"
	if req.ExemptSSH {
		exemptSSHVal = "true"
	}
	_ = s.store.SetSetting(r.Context(), "kernel_block_all_ports", blockAllVal)
	_ = s.store.SetSetting(r.Context(), "kernel_exempt_ssh", exemptSSHVal)

	if err := s.wafProxy.Reconcile(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var fwStats firewall.Stats
	if s.fw != nil {
		fwStats = s.fw.Stats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"firewall":       fwStats,
		"pending_change": pending,
	})
}

func (s *Server) handleEmergencyBypass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	val := "false"
	if req.Disabled {
		val = "true"
	}
	if err := s.store.SetSetting(r.Context(), "emergency_disabled", val); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"emergency_disabled": req.Disabled})
}

// --- Sites ---

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	sites, err := s.store.ListSites(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

func (s *Server) handleUpsertSite(w http.ResponseWriter, r *http.Request) {
	var site storage.Site
	if err := json.NewDecoder(r.Body).Decode(&site); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if site.Domain == "" || site.UpstreamURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain and upstream_url are required"})
		return
	}
	id, err := s.store.UpsertSite(r.Context(), site)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	site.ID = id
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.store.DeleteSite(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// --- Country Geo Blocking & Safe-Apply ---

func (s *Server) handleGeoCatalog(w http.ResponseWriter, r *http.Request) {
	catalog := s.geo.CountryCatalog()
	rules, _ := s.store.ListGeoRules(r.Context())
	dash, _ := s.store.GetDashboardStats(r.Context())
	globalGeoMode, _ := s.store.GetSetting(r.Context(), "global_geo_mode", "blocklist")

	ruleMap := make(map[string]storage.GeoRule)
	for _, gr := range rules {
		if gr.SiteID == 0 && gr.ScopePath == "" {
			ruleMap[gr.CountryCode] = gr
		}
	}
	statMap := make(map[string]storage.CountryStat)
	for _, cs := range dash.TopCountries {
		statMap[cs.CountryCode] = cs
	}

	type catalogRow struct {
		geoip.CountryCatalogItem
		Action     string `json:"action"`
		Enabled    bool   `json:"enabled"`
		TotalHits  int64  `json:"total_hits"`
		BlockedHit int64  `json:"blocked_hits"`
	}
	rows := make([]catalogRow, 0, len(catalog))
	for _, c := range catalog {
		row := catalogRow{CountryCatalogItem: c, Action: "allow", Enabled: false}
		if gr, ok := ruleMap[c.Code]; ok && gr.Enabled {
			row.Action = gr.Action
			row.Enabled = true
		}
		if st, ok := statMap[c.Code]; ok {
			row.TotalHits = st.Total
			row.BlockedHit = st.Blocked
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"global_geo_mode": globalGeoMode,
		"countries":       rows,
		"rules":           rules,
	})
}

func (s *Server) handleListGeoRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListGeoRules(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleUpdateGeoPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GlobalGeoMode    string            `json:"global_geo_mode"` // blocklist | allowlist
		Rules            []storage.GeoRule `json:"rules"`
		SafeApplyEnabled bool              `json:"safe_apply_enabled"`
		SafeApplyMinutes int               `json:"safe_apply_minutes"`
		ForceSelfLockout bool              `json:"force_self_lockout"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.GlobalGeoMode != "" && req.GlobalGeoMode != "blocklist" && req.GlobalGeoMode != "allowlist" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "global_geo_mode must be blocklist or allowlist"})
		return
	}

	// Self-lockout guard: check whether admin's own non-private IP country would be blocked.
	adminIPStr := remoteHost(r)
	if !req.ForceSelfLockout {
		if ip, err := netip.ParseAddr(adminIPStr); err == nil && !ip.IsLoopback() && !ip.IsPrivate() {
			if adminCC, _, ok := s.geo.Lookup(ip); ok {
				wouldBlock := false
				if req.GlobalGeoMode == "allowlist" {
					allowed := false
					for _, gr := range req.Rules {
						if gr.Enabled && strings.EqualFold(gr.CountryCode, adminCC) && gr.Action == "allow" {
							allowed = true
							break
						}
					}
					wouldBlock = !allowed
				} else {
					for _, gr := range req.Rules {
						if gr.Enabled && gr.ScopePath == "" && strings.EqualFold(gr.CountryCode, adminCC) && gr.Action != "allow" && gr.Action != "monitor" {
							wouldBlock = true
							break
						}
					}
				}
				if wouldBlock {
					writeJSON(w, http.StatusConflict, map[string]any{
						"error":         fmt.Sprintf("Self-lockout guard: this policy would block your current country (%s). Enable Safe-Apply auto-rollback or set force_self_lockout=true.", adminCC),
						"admin_country": adminCC,
						"self_lockout":  true,
					})
					return
				}
			}
		}
	}

	// If Safe-Apply Timed Auto-Rollback is enabled, capture full pre-change snapshot FIRST!
	var pending *storage.PendingChange
	if req.SafeApplyEnabled {
		desc := fmt.Sprintf("Geo Policy update (%s mode, %d rules)", req.GlobalGeoMode, len(req.Rules))
		var err error
		pending, err = s.safeApply.Begin(r.Context(), "geo_policy", desc, adminIPStr, req.SafeApplyMinutes)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create Safe-Apply checkpoint: " + err.Error()})
			return
		}
	}

	if req.GlobalGeoMode != "" {
		if err := s.store.SetSetting(r.Context(), "global_geo_mode", req.GlobalGeoMode); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	if err := s.store.ReplaceAllGeoRules(r.Context(), req.Rules); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.wafProxy.Reconcile(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"pending_change": pending,
	})
}

func (s *Server) handleGeoSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Countries []string `json:"countries"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	run, err := s.geo.SyncNow(ctx, req.Countries)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "run": run})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleGeoSyncHistory(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.ListFeedSyncRuns(r.Context(), 25)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) handleGeoRollbackSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SnapshotPath string `json:"snapshot_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SnapshotPath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "snapshot_path required"})
		return
	}
	if err := s.geo.RollbackToSnapshot(r.Context(), req.SnapshotPath); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"restored": true})
}

// --- Safe-Apply Auto-Rollback Endpoints ---

func (s *Server) handleListPendingChanges(w http.ResponseWriter, r *http.Request) {
	list, err := s.safeApply.ListPending(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleConfirmChange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.safeApply.Confirm(r.Context(), id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "id": id})
}

func (s *Server) handleRollbackChange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.safeApply.Rollback(r.Context(), id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rolled_back": true, "id": id})
}

// --- IP Allowlist & Banlist ---

func (s *Server) handleListIPs(w http.ResponseWriter, r *http.Request) {
	listType := r.URL.Query().Get("type")
	entries, err := s.store.ListIPEntries(r.Context(), listType)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleUpsertIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR             string `json:"cidr"`
		ListType         string `json:"list_type"` // allow | ban
		Reason           string `json:"reason"`
		TTLMinutes       int    `json:"ttl_minutes"`
		SafeApplyEnabled bool   `json:"safe_apply_enabled"`
		SafeApplyMinutes int    `json:"safe_apply_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.ListType != "allow" && req.ListType != "ban" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "list_type must be allow or ban"})
		return
	}
	cidr := strings.TrimSpace(req.CIDR)
	if _, err := netip.ParsePrefix(cidr); err != nil {
		ip, ipErr := netip.ParseAddr(cidr)
		if ipErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid IP or CIDR"})
			return
		}
		if ip.Is4() {
			cidr = ip.String() + "/32"
		} else {
			cidr = ip.String() + "/128"
		}
	}

	var pending *storage.PendingChange
	if req.SafeApplyEnabled && req.ListType == "ban" {
		var err error
		pending, err = s.safeApply.Begin(r.Context(), "ip_list", "Ban "+cidr, remoteHost(r), req.SafeApplyMinutes)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	var exp *time.Time
	if req.TTLMinutes > 0 {
		t := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute)
		exp = &t
	}
	if err := s.store.UpsertIPEntry(r.Context(), storage.IPEntry{
		CIDR:      cidr,
		ListType:  req.ListType,
		Source:    "manual",
		Reason:    req.Reason,
		ExpiresAt: exp,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cidr": cidr, "pending_change": pending})
}

func (s *Server) handleDeleteIP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.store.DeleteIPEntry(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// --- Custom Rules ---

func (s *Server) handleListCustomRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListCustomRules(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateCustomRule(w http.ResponseWriter, r *http.Request) {
	var rule storage.CustomRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if rule.Name == "" || rule.Field == "" || rule.Operator == "" || rule.Action == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name, field, operator, and action are required"})
		return
	}
	rule.Enabled = true
	id, err := s.store.CreateCustomRule(r.Context(), rule)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	rule.ID = id
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteCustomRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.store.DeleteCustomRule(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.wafProxy.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// --- Events & Prometheus Metrics ---

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, err := s.store.ListEvents(r.Context(), limit, q.Get("action"), q.Get("country"), q.Get("ip"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	dash, _ := s.store.GetDashboardStats(r.Context())
	var fwStats firewall.Stats
	if s.fw != nil {
		fwStats = s.fw.Stats()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_requests_total counter\nwp_local_waf_requests_total %d\n", dash.TotalRequests)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_blocked_l7_total counter\nwp_local_waf_blocked_l7_total %d\n", dash.BlockedL7)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_challenged_total counter\nwp_local_waf_challenged_total %d\n", dash.Challenged)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_active_bans gauge\nwp_local_waf_active_bans %d\n", dash.ActiveBans)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_blocked_countries gauge\nwp_local_waf_blocked_countries %d\n", dash.BlockedCountries)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_kernel_packets_passed_total counter\nwp_local_waf_kernel_packets_passed_total %d\n", fwStats.PacketsPassed)
	_, _ = fmt.Fprintf(w, "# TYPE wp_local_waf_kernel_packets_dropped_total counter\n")
	_, _ = fmt.Fprintf(w, "wp_local_waf_kernel_packets_dropped_total{reason=\"geo\"} %d\n", fwStats.PacketsDroppedGeo)
	_, _ = fmt.Fprintf(w, "wp_local_waf_kernel_packets_dropped_total{reason=\"ban\"} %d\n", fwStats.PacketsDroppedBan)
	_, _ = fmt.Fprintf(w, "wp_local_waf_kernel_packets_dropped_total{reason=\"ratelimit\"} %d\n", fwStats.PacketsDroppedRate)
	_, _ = fmt.Fprintf(w, "wp_local_waf_kernel_packets_dropped_total{reason=\"origin_lock\"} %d\n", fwStats.PacketsDroppedOrig)
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.uiFS == nil {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("WP-Local-WAF Admin API is running. Build web dashboard with `make web`.\n"))
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" {
		path = "index.html"
	}
	f, err := s.uiFS.Open(path)
	if err != nil {
		// SPA client-side route fallback -> index.html
		data, rerr := fs.ReadFile(s.uiFS, "index.html")
		if rerr != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
		return
	}
	_ = f.Close()
	http.FileServer(http.FS(s.uiFS)).ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}
