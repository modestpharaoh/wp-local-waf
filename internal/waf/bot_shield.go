package waf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const PoWCookieName = "wp_waf_clearance"

// BotShield provides a zero-dependency self-hosted SHA-256 Proof-of-Work JS Challenge
// plus a per-IP sliding-window token bucket HTTP rate limiter.
type BotShield struct {
	secret []byte

	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

func NewBotShield(secret []byte) *BotShield {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &BotShield{
		secret:  secret,
		buckets: make(map[string]*tokenBucket),
	}
}

// AllowRate checks the per-IP L7 HTTP rate limit.
func (b *BotShield) AllowRate(ip string, reqPerMin, burst int) bool {
	if reqPerMin <= 0 {
		return true
	}
	if burst <= 0 {
		burst = reqPerMin / 4
		if burst < 5 {
			burst = 5
		}
	}
	now := time.Now()
	refillPerSec := float64(reqPerMin) / 60.0

	b.mu.Lock()
	defer b.mu.Unlock()

	tb, ok := b.buckets[ip]
	if !ok {
		b.buckets[ip] = &tokenBucket{
			tokens:   float64(burst) - 1,
			lastSeen: now,
		}
		return true
	}
	elapsed := now.Sub(tb.lastSeen).Seconds()
	tb.tokens += elapsed * refillPerSec
	if tb.tokens > float64(burst) {
		tb.tokens = float64(burst)
	}
	tb.lastSeen = now
	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

// HasValidClearance verifies the visitor's HMAC-signed, IP-bound PoW clearance cookie.
func (b *BotShield) HasValidClearance(r *http.Request, clientIP string) bool {
	c, err := r.Cookie(PoWCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return false
	}
	expected := b.sign(fmt.Sprintf("%s|%d", clientIP, expUnix))
	return hmac.Equal([]byte(parts[1]), []byte(expected))
}

// HandlePoWVerify validates a submitted SHA-256 Proof-of-Work nonce and issues a clearance cookie.
func (b *BotShield) HandlePoWVerify(w http.ResponseWriter, r *http.Request, clientIP string, difficultyBits int) {
	if difficultyBits < 8 || difficultyBits > 24 {
		difficultyBits = 16
	}
	challenge := r.FormValue("challenge")
	nonce := r.FormValue("nonce")
	sig := r.FormValue("sig")
	redirectTo := r.FormValue("redirect")
	if redirectTo == "" || !strings.HasPrefix(redirectTo, "/") || strings.HasPrefix(redirectTo, "//") {
		redirectTo = "/"
	}

	// Verify server signature on challenge to prevent precomputation/replay.
	if !hmac.Equal([]byte(sig), []byte(b.sign("chal|"+clientIP+"|"+challenge))) {
		http.Error(w, "Invalid challenge signature", http.StatusForbidden)
		return
	}

	// Verify SHA-256(challenge + ":" + nonce) has at least difficultyBits leading zero bits.
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	if !hasLeadingZeroBits(sum[:], difficultyBits) {
		http.Error(w, "Invalid Proof-of-Work solution", http.StatusForbidden)
		return
	}

	// Issue 30-minute IP-bound clearance cookie.
	exp := time.Now().Add(30 * time.Minute).Unix()
	token := fmt.Sprintf("%d.%s", exp, b.sign(fmt.Sprintf("%s|%d", clientIP, exp)))
	http.SetCookie(w, &http.Cookie{
		Name:     PoWCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   1800,
	})
	http.Redirect(w, r, redirectTo, http.StatusFound)
}

// ServePoWChallenge renders a lightweight zero-external-dependency HTML/JS SHA-256 PoW page.
func (b *BotShield) ServePoWChallenge(w http.ResponseWriter, r *http.Request, clientIP string, difficultyBits int, reason string) {
	if difficultyBits < 8 || difficultyBits > 24 {
		difficultyBits = 16
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	challenge := hex.EncodeToString(raw)
	sig := b.sign("chal|" + clientIP + "|" + challenge)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTooManyRequests)

	_ = powTemplate.Execute(w, map[string]any{
		"Challenge":  challenge,
		"Sig":        sig,
		"Difficulty": difficultyBits,
		"Redirect":   r.URL.RequestURI(),
		"Reason":     reason,
	})
}

func (b *BotShield) sign(msg string) string {
	mac := hmac.New(sha256.New, b.secret)
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

func hasLeadingZeroBits(hash []byte, bits int) bool {
	fullBytes := bits / 8
	remBits := bits % 8
	for i := 0; i < fullBytes; i++ {
		if hash[i] != 0 {
			return false
		}
	}
	if remBits > 0 {
		mask := byte(0xFF) << (8 - remBits)
		if hash[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

var powTemplate = template.Must(template.New("pow").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser — WP-Local-WAF</title>
<style>
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:#0b1120; color:#e2e8f0; display:flex; align-items:center; justify-content:center; min-height:100vh; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:14px; padding:2rem 2.5rem; max-width:440px; width:90%; text-align:center; box-shadow:0 20px 50px rgba(0,0,0,.45); }
  .spinner { width:38px; height:38px; border:3px solid #1e293b; border-top-color:#38bdf8; border-radius:50%; margin:0 auto 1.25rem; animation:spin .8s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }
  h1 { font-size:1.2rem; margin:0 0 .5rem; }
  p { color:#94a3b8; font-size:.9rem; line-height:1.5; margin:0 0 1rem; }
  .meta { font-size:.75rem; color:#64748b; }
</style>
</head>
<body>
<div class="card">
  <div class="spinner"></div>
  <h1>Verifying your browser</h1>
  <p>WP-Local-WAF is performing a quick automatic security check before redirecting you.</p>
  <p class="meta" id="status">Computing SHA-256 verification ({{.Difficulty}} bits)...</p>
  <form id="f" method="POST" action="/__wp_waf/pow-verify">
    <input type="hidden" name="challenge" value="{{.Challenge}}">
    <input type="hidden" name="sig" value="{{.Sig}}">
    <input type="hidden" name="redirect" value="{{.Redirect}}">
    <input type="hidden" name="nonce" id="nonce" value="">
  </form>
</div>
<script>
(async () => {
  const chal = {{.Challenge}};
  const bits = {{.Difficulty}};
  const enc = new TextEncoder();
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  const mask = remBits > 0 ? (0xff << (8 - remBits)) & 0xff : 0;
  function ok(buf) {
    const arr = new Uint8Array(buf);
    for (let i = 0; i < fullBytes; i++) if (arr[i] !== 0) return false;
    if (remBits > 0 && (arr[fullBytes] & mask) !== 0) return false;
    return true;
  }
  for (let n = 0; n < 5000000; n++) {
    const digest = await crypto.subtle.digest('SHA-256', enc.encode(chal + ':' + n));
    if (ok(digest)) {
      document.getElementById('status').textContent = 'Verified! Redirecting...';
      document.getElementById('nonce').value = String(n);
      document.getElementById('f').submit();
      return;
    }
  }
})();
</script>
</body>
</html>`))
