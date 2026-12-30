package waf

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
)

// WPHardener enforces WordPress-specific security controls, login brute-force protection,
// upload inspection, honeypots, and built-in CVE virtual patches.
type WPHardener struct {
	mu              sync.Mutex
	ipLoginFails    map[string][]time.Time
	userLoginFails  map[string][]time.Time
	lockedIPs       map[string]time.Time
	lockedUsers     map[string]time.Time
	virtualPatches  []VirtualPatch
	sensitiveRe     *regexp.Regexp
	uploadsPHPRe    *regexp.Regexp
	authorQueryRe   *regexp.Regexp
	disguisedFileRe *regexp.Regexp
}

type VirtualPatch struct {
	ID          string
	CVE         string
	Description string
	Match       func(r *http.Request, bodyLower string) bool
}

func NewWPHardener() *WPHardener {
	return &WPHardener{
		ipLoginFails:    make(map[string][]time.Time),
		userLoginFails:  make(map[string][]time.Time),
		lockedIPs:       make(map[string]time.Time),
		lockedUsers:     make(map[string]time.Time),
		sensitiveRe:     regexp.MustCompile(`(?i)(^|/)(wp-config\.php(\.bak|\.old|\.swp|~|\.save)?|readme\.html|license\.txt|debug\.log|xmlrpc\.php\.bak|\.env(\.[a-z0-9]+)?|\.git(/|$)|\.htaccess|\.htpasswd|wp-admin/install\.php)$`),
		uploadsPHPRe:    regexp.MustCompile(`(?i)/wp-content/uploads/.*\.(php[0-9]?|phtml|phar|inc)$`),
		authorQueryRe:   regexp.MustCompile(`(?i)(^|&)author=\d+`),
		disguisedFileRe: regexp.MustCompile(`(?i)filename="[^"]+\.(php[0-9]?|phtml|phar|shtml|jsp|asp|aspx)(\.[^"]+)?"`),
		virtualPatches:  builtinWPVirtualPatches(),
	}
}

// Inspect evaluates WordPress-specific rules, honeypots, upload inspection, and CVE virtual patches.
func (h *WPHardener) Inspect(r *http.Request, clientIP string, cfg config.WPHardeningConfig) InspectionResult {
	pathLower := strings.ToLower(r.URL.Path)
	rawQuery := r.URL.RawQuery

	// 1. Honeypot Decoy Traps -> instant critical trigger (feeds XDP auto-ban).
	for _, hp := range cfg.HoneypotPaths {
		hp = strings.ToLower(strings.TrimSpace(hp))
		if hp != "" && (pathLower == hp || strings.HasPrefix(pathLower, hp+"/")) {
			return InspectionResult{
				Blocked:  true,
				Critical: true,
				RuleID:   "WP-HONEYPOT",
				Message:  fmt.Sprintf("Honeypot decoy path accessed: %s", r.URL.Path),
				Status:   http.StatusForbidden,
			}
		}
	}

	// 2. xmlrpc.php Shield.
	if cfg.BlockXMLRPC && (pathLower == "/xmlrpc.php" || strings.HasSuffix(pathLower, "/xmlrpc.php")) {
		return InspectionResult{
			Blocked:  true,
			Critical: false,
			RuleID:   "WP-XMLRPC",
			Message:  "WordPress xmlrpc.php endpoint blocked",
			Status:   http.StatusForbidden,
		}
	}

	// 3. Block PHP execution inside wp-content/uploads.
	if cfg.BlockUploadsPHP && h.uploadsPHPRe.MatchString(pathLower) {
		return InspectionResult{
			Blocked:  true,
			Critical: true,
			RuleID:   "WP-UPLOADS-PHP",
			Message:  "Direct PHP execution inside wp-content/uploads blocked",
			Status:   http.StatusForbidden,
		}
	}

	// 4. Sensitive WordPress & Environment files.
	if cfg.BlockSensitiveFiles && h.sensitiveRe.MatchString(pathLower) {
		return InspectionResult{
			Blocked:  true,
			Critical: true,
			RuleID:   "WP-SENSITIVE-FILE",
			Message:  fmt.Sprintf("Sensitive file probe blocked: %s", r.URL.Path),
			Status:   http.StatusForbidden,
		}
	}

	// 5. User enumeration protection (?author=N and unauthenticated /wp-json/wp/v2/users).
	if cfg.BlockUserEnumeration {
		if h.authorQueryRe.MatchString(rawQuery) {
			return InspectionResult{
				Blocked: true,
				RuleID:  "WP-USER-ENUM-AUTHOR",
				Message: "WordPress author ID enumeration blocked",
				Status:  http.StatusForbidden,
			}
		}
		if strings.HasPrefix(pathLower, "/wp-json/wp/v2/users") && !hasWPAuthCookie(r) {
			return InspectionResult{
				Blocked: true,
				RuleID:  "WP-USER-ENUM-REST",
				Message: "Unauthenticated WordPress REST users listing blocked",
				Status:  http.StatusForbidden,
			}
		}
	}

	// 6. Read bounded body snippet for login inspection, upload verification, and virtual patching.
	var bodyBytes []byte
	if r.Body != nil && r.ContentLength != 0 && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		const maxPeek = 256 << 10 // 256KB peek
		peeked, err := io.ReadAll(io.LimitReader(r.Body, maxPeek))
		if err == nil {
			bodyBytes = peeked
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
		}
	}
	bodyLower := strings.ToLower(string(bodyBytes))

	// 7. wp-login.php Brute-Force & Banned Username Shield.
	if cfg.LoginBruteForceProtect && r.Method == http.MethodPost && strings.HasSuffix(pathLower, "/wp-login.php") {
		if h.isIPLocked(clientIP) {
			return InspectionResult{
				Blocked: true,
				RuleID:  "WP-LOGIN-LOCKOUT-IP",
				Message: "IP temporarily locked out after excessive wp-login.php failures",
				Status:  http.StatusTooManyRequests,
			}
		}
		if vals, err := url.ParseQuery(string(bodyBytes)); err == nil {
			username := strings.ToLower(strings.TrimSpace(vals.Get("log")))
			if username != "" {
				for _, banned := range cfg.BannedLoginUsernames {
					if strings.EqualFold(username, strings.TrimSpace(banned)) {
						h.lockIP(clientIP, time.Duration(cfg.LoginBanMinutes)*time.Minute)
						return InspectionResult{
							Blocked:  true,
							Critical: true,
							RuleID:   "WP-LOGIN-BANNED-USER",
							Message:  fmt.Sprintf("Immediate lockout: login attempted with banned username %q", username),
							Status:   http.StatusForbidden,
						}
					}
				}
				if h.isUserLocked(username) {
					return InspectionResult{
						Blocked: true,
						RuleID:  "WP-LOGIN-LOCKOUT-USER",
						Message: fmt.Sprintf("Target username %q temporarily locked (distributed credential-stuffing shield)", username),
						Status:  http.StatusTooManyRequests,
					}
				}
			}
		}
	}

	// 8. Multipart File Upload Inspection (disguised PHP / webshell payloads).
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "multipart/form-data") && len(bodyBytes) > 0 {
		if h.disguisedFileRe.Match(bodyBytes) {
			return InspectionResult{
				Blocked:  true,
				Critical: true,
				RuleID:   "WP-UPLOAD-EXECUTABLE",
				Message:  "Blocked upload of executable script extension (.php/.phtml/.phar)",
				Status:   http.StatusForbidden,
			}
		}
		// Detect polyglot PHP code embedded inside uploaded images/documents.
		if bytes.Contains(bytes.ToLower(bodyBytes), []byte("<?php")) ||
			bytes.Contains(bytes.ToLower(bodyBytes), []byte("<?=")) {
			if strings.Contains(bodyLower, "filename=") {
				return InspectionResult{
					Blocked:  true,
					Critical: true,
					RuleID:   "WP-UPLOAD-POLYGLOT-PHP",
					Message:  "Blocked uploaded file containing embedded PHP code",
					Status:   http.StatusForbidden,
				}
			}
		}
	}

	// 9. Built-in WordPress CVE Virtual Patches.
	if cfg.EnableVirtualPatches {
		for _, vp := range h.virtualPatches {
			if vp.Match(r, bodyLower) {
				return InspectionResult{
					Blocked:  true,
					Critical: true,
					RuleID:   vp.ID,
					Message:  fmt.Sprintf("Virtual Patch [%s]: %s", vp.CVE, vp.Description),
					Status:   http.StatusForbidden,
				}
			}
		}
	}

	return InspectionResult{}
}

// RecordLoginOutcome tracks failed wp-login.php attempts (WordPress returns HTTP 200 on invalid credentials
// vs 302 redirect on successful login). Returns true if the IP should be escalated to a kernel ban.
func (h *WPHardener) RecordLoginOutcome(clientIP, username string, statusCode int, cfg config.WPHardeningConfig) bool {
	if !cfg.LoginBruteForceProtect || statusCode != http.StatusOK {
		return false
	}
	now := time.Now()
	win := time.Duration(cfg.LoginWindowSeconds) * time.Second
	banDur := time.Duration(cfg.LoginBanMinutes) * time.Minute
	maxAttempts := cfg.LoginMaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.ipLoginFails[clientIP] = pruneWindow(append(h.ipLoginFails[clientIP], now), now.Add(-win))
	ipTripped := len(h.ipLoginFails[clientIP]) >= maxAttempts
	if ipTripped {
		h.lockedIPs[clientIP] = now.Add(banDur)
		delete(h.ipLoginFails, clientIP)
	}

	if username != "" {
		u := strings.ToLower(username)
		h.userLoginFails[u] = pruneWindow(append(h.userLoginFails[u], now), now.Add(-win))
		if len(h.userLoginFails[u]) >= maxAttempts*2 {
			h.lockedUsers[u] = now.Add(banDur)
			delete(h.userLoginFails, u)
		}
	}

	return ipTripped
}

func (h *WPHardener) isIPLocked(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.lockedIPs[ip]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(h.lockedIPs, ip)
		return false
	}
	return true
}

func (h *WPHardener) isUserLocked(user string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.lockedUsers[user]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(h.lockedUsers, user)
		return false
	}
	return true
}

func (h *WPHardener) lockIP(ip string, dur time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lockedIPs[ip] = time.Now().Add(dur)
}

func pruneWindow(ts []time.Time, cutoff time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func hasWPAuthCookie(r *http.Request) bool {
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "wordpress_logged_in_") {
			return true
		}
	}
	return false
}

// builtinWPVirtualPatches provides high-value virtual patches for widely exploited WordPress CVEs.
func builtinWPVirtualPatches() []VirtualPatch {
	return []VirtualPatch{
		{
			ID:          "VP-WP-FILEMANAGER",
			CVE:         "CVE-2020-25213",
			Description: "WP File Manager unauthenticated elFinder RCE exploit",
			Match: func(r *http.Request, _ string) bool {
				return strings.Contains(strings.ToLower(r.URL.Path), "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php")
			},
		},
		{
			ID:          "VP-BRICKS-RCE",
			CVE:         "CVE-2024-25600",
			Description: "Bricks Builder unauthenticated render_element RCE attempt",
			Match: func(r *http.Request, body string) bool {
				return strings.Contains(strings.ToLower(r.URL.Path), "/wp-json/bricks/v1/render_element") &&
					(strings.Contains(body, "execute") || strings.Contains(body, "php_code") || strings.Contains(body, "queryeditor"))
			},
		},
		{
			ID:          "VP-REALLY-SIMPLE-SSL-AUTHBYPASS",
			CVE:         "CVE-2024-10924",
			Description: "Really Simple Security REST two-factor skip_onboarding auth bypass",
			Match: func(r *http.Request, _ string) bool {
				return strings.Contains(strings.ToLower(r.URL.Path), "/wp-json/reallysimplessl/v1/two_fa/skip_onboarding")
			},
		},
		{
			ID:          "VP-WP-AJAX-PRIV-ESC",
			CVE:         "WP-OPTION-TAMPER",
			Description: "Unauthenticated attempt to modify users_can_register or default_role via admin-ajax",
			Match: func(r *http.Request, body string) bool {
				if !strings.Contains(strings.ToLower(r.URL.Path), "admin-ajax.php") || hasWPAuthCookie(r) {
					return false
				}
				return strings.Contains(body, "users_can_register") || strings.Contains(body, "default_role=administrator") || strings.Contains(body, "siteurl=")
			},
		},
		{
			ID:          "VP-REVSLIDER-LFI",
			CVE:         "CVE-2014-9734",
			Description: "Slider Revolution arbitrary file download (wp-config.php)",
			Match: func(r *http.Request, _ string) bool {
				q := strings.ToLower(r.URL.RawQuery)
				return strings.Contains(q, "action=revslider_show_image") && strings.Contains(q, "wp-config")
			},
		},
		{
			ID:          "VP-LITE-SPEED-PRIV-ESC",
			CVE:         "CVE-2024-28000",
			Description: "LiteSpeed Cache role simulation header abuse",
			Match: func(r *http.Request, _ string) bool {
				for _, c := range r.Cookies() {
					if c.Name == "litespeed_hash" || c.Name == "litespeed_role" {
						return !hasWPAuthCookie(r)
					}
				}
				return false
			},
		},
	}
}
