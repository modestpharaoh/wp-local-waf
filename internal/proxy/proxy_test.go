package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	noopengine "github.com/modestpharaoh/wp-local-waf/internal/firewall/noop"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
	"github.com/modestpharaoh/wp-local-waf/internal/waf"
)

func setupTestWAF(t *testing.T) (*WAFProxy, *storage.Store, *geoip.Engine) {
	t.Helper()
	ctx := context.Background()

	// Mock WordPress upstream backend
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.3.0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("WORDPRESS_OK:" + r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	tmpDir := t.TempDir()
	store, err := storage.Open(filepath.Join(tmpDir, "waf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	wpSite := storage.Site{
		Domain:         "example.local",
		UpstreamURL:    upstream.URL,
		BehindCDN:      true, // allows testing arbitrary client IPs via CF-Connecting-IP
		WAFMode:        "enforce",
		ParanoiaLevel:  1,
		GeoMode:        "blocklist",
		AdminCountries: []string{"US"}, // only US allowed on /wp-login.php & /wp-admin
		WPHardening:    config.DefaultWPHardening(),
		RateLimit:      config.RateLimitConfig{Enabled: true, RequestsPerMin: 500, Burst: 100},
		Enabled:        true,
	}
	if _, err := store.UpsertSite(ctx, wpSite); err != nil {
		t.Fatalf("upsert site: %v", err)
	}
	// Block KP with HTTP 403 and challenge RU with JS Proof-of-Work.
	_ = store.UpsertGeoRule(ctx, storage.GeoRule{CountryCode: "KP", Action: "block_403", Enabled: true})
	_ = store.UpsertGeoRule(ctx, storage.GeoRule{CountryCode: "RU", Action: "challenge_pow", Enabled: true})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	fw := noopengine.New("eth0", []uint16{80, 443}, "test")
	geo := geoip.NewEngine(config.GeoIPConfig{SanityMaxDropPercent: 50}, tmpDir, store, fw, logger)

	ds := geoip.BuildAggregatedDataset("test", map[string][]netip.Prefix{
		"US": {netip.MustParsePrefix("198.51.100.0/24")},
		"DE": {netip.MustParsePrefix("203.0.113.0/24")},
		"KP": {netip.MustParsePrefix("175.45.176.0/22")},
		"RU": {netip.MustParsePrefix("5.45.192.0/18")},
	})
	if err := geo.ApplyDataset(ctx, ds); err != nil {
		t.Fatalf("ApplyDataset: %v", err)
	}

	coraza, err := waf.NewCorazaEngine("")
	if err != nil {
		t.Fatalf("NewCorazaEngine: %v", err)
	}
	hardener := waf.NewWPHardener()
	botShield := waf.NewBotShield([]byte("0123456789abcdef0123456789abcdef"))

	p := NewWAFProxy(store, geo, fw, coraza, hardener, botShield, logger, nil)
	t.Cleanup(p.Close)
	if err := p.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return p, store, geo
}

func doReq(p *WAFProxy, method, target, clientIP string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://example.local"+target, body)
	req.Host = "example.local"
	req.RemoteAddr = "127.0.0.1:45678"
	req.Header.Set("CF-Connecting-IP", clientIP)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Test)")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec
}

func TestWAFEndToEndProtections(t *testing.T) {
	p, _, _ := setupTestWAF(t)

	// 1. Clean WordPress visit from US -> 200 OK + security headers injected + X-Powered-By stripped
	res := doReq(p, http.MethodGet, "/hello-world/", "198.51.100.10", nil, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "WORDPRESS_OK") {
		t.Fatalf("expected 200 OK for clean WP visit, got %d (%s)", res.Code, res.Body.String())
	}
	if res.Header().Get("X-Powered-By") != "" {
		t.Fatalf("expected X-Powered-By header to be stripped")
	}
	if res.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff")
	}

	// 2. Country Blocklist (KP -> 403 Forbidden)
	res = doReq(p, http.MethodGet, "/", "175.45.176.5", nil, "")
	if res.Code != http.StatusForbidden || res.Header().Get("X-WAF-Block") != "GEO-BLOCK-KP" {
		t.Fatalf("expected GEO-BLOCK-KP 403, got %d (%s)", res.Code, res.Header().Get("X-WAF-Block"))
	}

	// 3. Country Challenge (RU -> 429 SHA-256 PoW HTML challenge)
	res = doReq(p, http.MethodGet, "/", "5.45.192.10", nil, "")
	if res.Code != http.StatusTooManyRequests || !strings.Contains(res.Body.String(), "Verifying your browser") {
		t.Fatalf("expected PoW challenge for RU, got %d", res.Code)
	}

	// 4. Admin-Only Path Geo-Fencing: DE can browse "/" (200 OK) but is blocked on "/wp-login.php" (403)
	res = doReq(p, http.MethodGet, "/", "203.0.113.5", nil, "")
	if res.Code != http.StatusOK {
		t.Fatalf("expected DE allowed on public homepage, got %d", res.Code)
	}
	res = doReq(p, http.MethodGet, "/wp-login.php", "203.0.113.5", nil, "")
	if res.Code != http.StatusForbidden || res.Header().Get("X-WAF-Block") != "GEO-ADMIN-FENCE" {
		t.Fatalf("expected DE blocked on /wp-login.php by GEO-ADMIN-FENCE, got %d (%s)", res.Code, res.Header().Get("X-WAF-Block"))
	}

	// 5. OWASP Coraza SQLi
	res = doReq(p, http.MethodGet, "/?p=1%27%20UNION%20SELECT%201,2,3--", "198.51.100.11", nil, "")
	if res.Code != http.StatusForbidden {
		t.Fatalf("expected SQLi to be blocked with 403, got %d", res.Code)
	}

	// 6. OWASP Coraza XSS
	res = doReq(p, http.MethodGet, "/?s=%3Cscript%3Ealert(1)%3C/script%3E", "198.51.100.12", nil, "")
	if res.Code != http.StatusForbidden {
		t.Fatalf("expected XSS to be blocked with 403, got %d", res.Code)
	}

	// 7. OWASP Coraza LFI
	res = doReq(p, http.MethodGet, "/?page=../../../../etc/passwd", "198.51.100.13", nil, "")
	if res.Code != http.StatusForbidden {
		t.Fatalf("expected LFI to be blocked with 403, got %d", res.Code)
	}

	// 8. WordPress xmlrpc.php & User Enumeration & Sensitive Files
	for _, tc := range []struct {
		path   string
		ruleID string
	}{
		{"/xmlrpc.php", "WP-XMLRPC"},
		{"/?author=1", "WP-USER-ENUM-AUTHOR"},
		{"/wp-json/wp/v2/users", "WP-USER-ENUM-REST"},
		{"/wp-config.php.bak", "WP-HONEYPOT"},
		{"/wp-content/uploads/2026/shell.php", "WP-UPLOADS-PHP"},
		{"/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", "VP-WP-FILEMANAGER"},
	} {
		// Use distinct IPs so auto-ban on critical attack doesn't mask subsequent rule IDs.
		ip := "198.51.100.50"
		switch tc.ruleID {
		case "WP-XMLRPC":
			ip = "198.51.100.51"
		case "WP-USER-ENUM-AUTHOR":
			ip = "198.51.100.52"
		case "WP-USER-ENUM-REST":
			ip = "198.51.100.53"
		case "WP-HONEYPOT":
			ip = "198.51.100.54"
		case "WP-UPLOADS-PHP":
			ip = "198.51.100.55"
		case "VP-WP-FILEMANAGER":
			ip = "198.51.100.56"
		}
		r := doReq(p, http.MethodGet, tc.path, ip, nil, "")
		if r.Code != http.StatusForbidden || r.Header().Get("X-WAF-Block") != tc.ruleID {
			t.Fatalf("path %s: expected 403 (%s), got %d (%s)", tc.path, tc.ruleID, r.Code, r.Header().Get("X-WAF-Block"))
		}
	}

	// 9. Disguised PHP upload inside multipart image
	mpBody := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"avatar.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nGIF89a<?php system($_GET['c']); ?>\r\n--b--\r\n"
	res = doReq(p, http.MethodPost, "/wp-admin/async-upload.php", "198.51.100.60", bytes.NewBufferString(mpBody), "multipart/form-data; boundary=b")
	if res.Code != http.StatusForbidden || res.Header().Get("X-WAF-Block") != "WP-UPLOAD-POLYGLOT-PHP" {
		t.Fatalf("expected WP-UPLOAD-POLYGLOT-PHP 403, got %d (%s)", res.Code, res.Header().Get("X-WAF-Block"))
	}

	// 10. wp-login.php banned username immediate lockout
	form := url.Values{"log": {"admin"}, "pwd": {"password123"}}.Encode()
	res = doReq(p, http.MethodPost, "/wp-login.php", "198.51.100.61", strings.NewReader(form), "application/x-www-form-urlencoded")
	if res.Code != http.StatusForbidden || res.Header().Get("X-WAF-Block") != "WP-LOGIN-BANNED-USER" {
		t.Fatalf("expected WP-LOGIN-BANNED-USER 403, got %d (%s)", res.Code, res.Header().Get("X-WAF-Block"))
	}
}

func TestSilentDropNo403Reply(t *testing.T) {
	p, store, _ := setupTestWAF(t)
	ctx := context.Background()

	// Configure KP for silent packet/connection drop (zero HTTP 403 reply).
	if err := store.UpsertGeoRule(ctx, storage.GeoRule{
		CountryCode: "KP",
		Action:      "drop_silent",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("upsert drop_silent rule: %v", err)
	}
	if err := p.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Serve over real TCP socket so http.Hijacker drops the connection cleanly.
	srv := httptest.NewServer(p)
	defer srv.Close()

	// Allowed US visitor gets 200 OK.
	reqOK, _ := http.NewRequest(http.MethodGet, srv.URL+"/hello", nil)
	reqOK.Host = "example.local"
	reqOK.Header.Set("CF-Connecting-IP", "198.51.100.10")
	respOK, err := srv.Client().Do(reqOK)
	if err != nil {
		t.Fatalf("expected US visitor to succeed, got error: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for US, got %d", respOK.StatusCode)
	}

	// Silent-dropped KP visitor must get a transport error (EOF / connection reset), NOT HTTP 403!
	reqDrop, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	reqDrop.Host = "example.local"
	reqDrop.Header.Set("CF-Connecting-IP", "175.45.176.9")
	respDrop, err := srv.Client().Do(reqDrop)
	if err == nil {
		_ = respDrop.Body.Close()
		t.Fatalf("expected silent TCP drop (transport error, no HTTP reply), but got HTTP %d", respDrop.StatusCode)
	}
}
