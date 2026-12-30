package waf

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

func TestCorazaEngineDetectionsAndCleanTraffic(t *testing.T) {
	eng, err := NewCorazaEngine("")
	if err != nil {
		t.Fatalf("NewCorazaEngine: %v", err)
	}

	// Clean WordPress page
	req := httptest.NewRequest(http.MethodGet, "http://example.com/2026/hello-world/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if res := eng.InspectRequest(req, "203.0.113.10"); res.Blocked {
		t.Fatalf("clean request should not be blocked: %+v", res)
	}

	// Attack vectors
	attacks := []struct {
		name string
		uri  string
		ua   string
	}{
		{"sqli", "http://example.com/?id=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--", "Mozilla/5.0"},
		{"xss", "http://example.com/?s=%3Cscript%3Ealert(document.cookie)%3C/script%3E", "Mozilla/5.0"},
		{"lfi", "http://example.com/?file=../../../../etc/passwd", "Mozilla/5.0"},
		{"rce", "http://example.com/?cmd=test;cat%20/etc/passwd", "Mozilla/5.0"},
		{"php_obj", "http://example.com/?data=O:8:%22stdClass%22:1:%7B%7D", "Mozilla/5.0"},
		{"scanner", "http://example.com/", "WPScan v3.8.25"},
	}
	for _, tc := range attacks {
		r := httptest.NewRequest(http.MethodGet, tc.uri, nil)
		r.Header.Set("User-Agent", tc.ua)
		if res := eng.InspectRequest(r, "203.0.113.10"); !res.Blocked {
			t.Fatalf("%s attack was NOT blocked", tc.name)
		}
	}
}

func TestWPHardenerLoginBruteForceAndVirtualPatches(t *testing.T) {
	h := NewWPHardener()
	cfg := config.DefaultWPHardening()
	cfg.LoginMaxAttempts = 3

	// 3 failed logins (HTTP 200) -> trips lockout & returns true
	for i := 0; i < 2; i++ {
		if tripped := h.RecordLoginOutcome("198.51.100.7", "editor", http.StatusOK, cfg); tripped {
			t.Fatalf("should not trip before max attempts")
		}
	}
	if tripped := h.RecordLoginOutcome("198.51.100.7", "editor", http.StatusOK, cfg); !tripped {
		t.Fatalf("expected 3rd failure to trip lockout")
	}

	// Next POST /wp-login.php from locked IP must be blocked with 429
	body := url.Values{"log": {"editor"}, "pwd": {"wrong"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/wp-login.php", strings.NewReader(body))
	res := h.Inspect(req, "198.51.100.7", cfg)
	if !res.Blocked || res.RuleID != "WP-LOGIN-LOCKOUT-IP" {
		t.Fatalf("expected WP-LOGIN-LOCKOUT-IP, got %+v", res)
	}

	// Virtual patch: Really Simple SSL auth bypass CVE-2024-10924
	vpReq := httptest.NewRequest(http.MethodPost, "http://example.com/wp-json/reallysimplessl/v1/two_fa/skip_onboarding", nil)
	if vpRes := h.Inspect(vpReq, "198.51.100.8", cfg); !vpRes.Blocked || vpRes.RuleID != "VP-REALLY-SIMPLE-SSL-AUTHBYPASS" {
		t.Fatalf("expected VP-REALLY-SIMPLE-SSL-AUTHBYPASS, got %+v", vpRes)
	}
}

func TestBotShieldRateLimitAndPoWChallenge(t *testing.T) {
	bs := NewBotShield([]byte("0123456789abcdef0123456789abcdef"))

	// Burst of 2 allowed, 3rd rejected
	if !bs.AllowRate("203.0.113.5", 60, 2) || !bs.AllowRate("203.0.113.5", 60, 2) {
		t.Fatalf("expected first 2 requests allowed")
	}
	if bs.AllowRate("203.0.113.5", 60, 2) {
		t.Fatalf("expected 3rd burst request rate-limited")
	}

	// Solve an 8-bit PoW challenge and verify clearance cookie issuance
	clientIP := "203.0.113.9"
	chal := "deadbeef01020304"
	sig := bs.sign("chal|" + clientIP + "|" + chal)
	nonce := ""
	for i := 0; i < 100000; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", chal, i)))
		if sum[0] == 0 {
			nonce = fmt.Sprintf("%d", i)
			break
		}
	}
	if nonce == "" {
		t.Fatalf("failed to mine 8-bit nonce")
	}

	form := url.Values{"challenge": {chal}, "nonce": {nonce}, "sig": {sig}, "redirect": {"/shop/"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/__wp_waf/pow-verify", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	bs.HandlePoWVerify(rec, req, clientIP, 8)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on valid PoW, got %d (%s)", rec.Code, rec.Body.String())
	}

	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != PoWCookieName {
		t.Fatalf("expected PoW clearance cookie")
	}
	checkReq := httptest.NewRequest(http.MethodGet, "http://example.com/shop/", nil)
	checkReq.AddCookie(cookies[0])
	if !bs.HasValidClearance(checkReq, clientIP) {
		t.Fatalf("expected valid PoW clearance for matching client IP")
	}
	if bs.HasValidClearance(checkReq, "203.0.113.99") {
		t.Fatalf("clearance cookie must be IP-bound and rejected for another IP")
	}
}

func TestEvaluateCustomRules(t *testing.T) {
	rules := []storage.CustomRule{
		{ID: 1, Name: "Block Bad Header", Field: "header", Operator: "equals", Value: "X-Evil:yes", Action: "drop_silent", Enabled: true},
		{ID: 2, Name: "Regex URI", Field: "uri", Operator: "regex", Value: `^/secret-\d+$`, Action: "block_403", Enabled: true},
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/secret-42", nil)
	r, ok := EvaluateCustomRules(rules, 1, req, "1.2.3.4", "US")
	if !ok || r.ID != 2 {
		t.Fatalf("expected regex rule 2 match, got ok=%v rule=%+v", ok, r)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req2.Header.Set("X-Evil", "yes")
	r, ok = EvaluateCustomRules(rules, 1, req2, "1.2.3.4", "US")
	if !ok || r.ID != 1 || r.Action != "drop_silent" {
		t.Fatalf("expected header rule 1 match, got ok=%v rule=%+v", ok, r)
	}
}
