package api

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	noopengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/noop"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
	"github.com/modestpharaoh/wp-local-waf/internal/proxy"
	"github.com/modestpharaoh/wp-local-waf/internal/safeapply"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
	"github.com/modestpharaoh/wp-local-waf/internal/waf"
)

func TestAdminAuthTOTPAndSafeApplyAPI(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Server.DataDir = tmpDir
	cfg.Server.AdminDefaultPass = "super-secret-pass"

	store, err := storage.Open(filepath.Join(tmpDir, "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := EnsureDefaultAdmin(ctx, store, "admin", "super-secret-pass", logger); err != nil {
		t.Fatalf("EnsureDefaultAdmin: %v", err)
	}

	fw := noopengine.New("eth0", []uint16{80, 443}, "test")
	geo := geoip.NewEngine(cfg.GeoIP, tmpDir, store, fw, logger)
	_ = geo.ApplyDataset(ctx, geoip.BuildAggregatedDataset("test", map[string][]netip.Prefix{
		"EG": {netip.MustParsePrefix("41.32.0.0/16")},
		"KP": {netip.MustParsePrefix("175.45.176.0/22")},
	}))

	coraza, _ := waf.NewCorazaEngine("")
	wafProxy := proxy.NewWAFProxy(store, geo, fw, coraza, waf.NewWPHardener(), waf.NewBotShield(nil), logger, nil)
	defer wafProxy.Close()

	safeMgr := safeapply.NewManager(store, wafProxy.Reconcile, logger, 3, 1, 60)
	defer safeMgr.Close()

	srv := NewServer(cfg, store, geo, fw, wafProxy, safeMgr, NewWSHub(), nil, logger)

	// 1. Unauthenticated /api/v1/status must return 401
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// 2. Login with Argon2id password
	loginBody := `{"username":"admin","password":"super-secret-pass"}`
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(loginBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if loginResp.Token == "" {
		t.Fatalf("expected bearer token on login")
	}

	// 3. Self-lockout guard: admin coming from EG (41.32.1.5) tries to block EG without force flag -> 409 Conflict!
	lockoutBody := `{"global_geo_mode":"blocklist","rules":[{"site_id":0,"country_code":"EG","action":"xdp_drop","enabled":true}],"safe_apply_enabled":true,"safe_apply_minutes":2}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/geo/policy", bytes.NewBufferString(lockoutBody))
	req.RemoteAddr = "41.32.1.5:50000"
	req.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 self-lockout guard, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Apply KP block with Safe-Apply enabled -> returns pending_change -> rollback immediately restores clean state!
	geoBody := `{"global_geo_mode":"blocklist","rules":[{"site_id":0,"country_code":"KP","action":"xdp_drop","enabled":true}],"safe_apply_enabled":true,"safe_apply_minutes":2}`
	req = httptest.NewRequest(http.MethodPut, "/api/v1/geo/policy", bytes.NewBufferString(geoBody))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 geo policy update, got %d: %s", rec.Code, rec.Body.String())
	}
	var geoResp struct {
		PendingChange *storage.PendingChange `json:"pending_change"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &geoResp)
	if geoResp.PendingChange == nil || geoResp.PendingChange.ID == "" {
		t.Fatalf("expected pending_change returned when safe_apply_enabled=true")
	}

	// Rollback via API
	rbReq := httptest.NewRequest(http.MethodPost, "/api/v1/changes/"+geoResp.PendingChange.ID+"/rollback", nil)
	rbReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, rbReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 rollback, got %d: %s", rec.Code, rec.Body.String())
	}
	rulesAfter, _ := store.ListGeoRules(ctx)
	if len(rulesAfter) != 0 {
		t.Fatalf("expected 0 geo rules after rollback, got %+v", rulesAfter)
	}

	// 4b. Toggle kernel eBPF all-ports scope with Safe-Apply enabled -> verify live update & rollback!
	scopeBody := `{"block_all_ports":true,"exempt_ssh":true,"safe_apply_enabled":true,"safe_apply_minutes":2}`
	scopeReq := httptest.NewRequest(http.MethodPut, "/api/v1/kernel/scope", bytes.NewBufferString(scopeBody))
	scopeReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, scopeReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 kernel scope update, got %d: %s", rec.Code, rec.Body.String())
	}
	if !fw.Stats().BlockAllPorts || !fw.Stats().ExemptSSH {
		t.Fatalf("expected firewall BlockAllPorts=true ExemptSSH=true, got %+v", fw.Stats())
	}
	var scopeResp struct {
		PendingChange *storage.PendingChange `json:"pending_change"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &scopeResp)
	if scopeResp.PendingChange == nil {
		t.Fatalf("expected pending_change for kernel scope update")
	}
	rbScope := httptest.NewRequest(http.MethodPost, "/api/v1/changes/"+scopeResp.PendingChange.ID+"/rollback", nil)
	rbScope.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, rbScope)
	if rec.Code != http.StatusOK || fw.Stats().BlockAllPorts {
		t.Fatalf("expected rollback to revert BlockAllPorts=false, got code=%d stats=%+v", rec.Code, fw.Stats())
	}

	// 5. Verify RFC 6238 TOTP generation & verification
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Now()
	if !VerifyTOTP(secret, mustGenerateTOTP(t, secret, now), now) {
		t.Fatalf("VerifyTOTP failed for valid code")
	}
	if VerifyTOTP(secret, "000000", now.Add(5*time.Minute)) && VerifyTOTP(secret, "999999", now.Add(5*time.Minute)) {
		t.Fatalf("VerifyTOTP accepted arbitrary codes")
	}
}

func mustGenerateTOTP(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	return totpCode(key, now.Unix()/30)
}
