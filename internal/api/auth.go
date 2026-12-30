package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

const sessionCookieName = "wp_waf_admin_session"

// HashPassword hashes a plaintext password with Argon2id and a 16-byte random salt.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 2, 32*1024, 2, 32)
	return fmt.Sprintf("argon2id$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword compares a plaintext password against an Argon2id encoded hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 3 || parts[0] != "argon2id" {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, 2, 32*1024, 2, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// GenerateTOTPSecret creates a random base32 secret compatible with Google Authenticator / Authy.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code with ±1 30-second window tolerance.
func VerifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return false
	}
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(key, step+delta)), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func totpCode(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[off]&0x7f) << 24) |
		(uint32(sum[off+1]) << 16) |
		(uint32(sum[off+2]) << 8) |
		uint32(sum[off+3])
	otp := binCode % uint32(math.Pow10(6))
	return fmt.Sprintf("%06d", otp)
}

func hashSessionToken(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

func generateRandomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// EnsureDefaultAdmin bootstraps the initial admin account on first run.
// Returns the plaintext password if a fresh account was created (so the CLI can display it once).
func EnsureDefaultAdmin(ctx context.Context, store *storage.Store, username, defaultPass string, logger *slog.Logger) (string, error) {
	n, err := store.CountAdminUsers(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "", nil
	}
	if username == "" {
		username = "admin"
	}
	pass := defaultPass
	if pass == "" {
		pass = generateRandomToken(12)
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return "", err
	}
	if err := store.CreateAdminUser(ctx, storage.AdminUser{
		Username:     username,
		PasswordHash: hash,
	}); err != nil {
		return "", err
	}
	logger.Info("bootstrapped initial admin dashboard account", "username", username)
	return pass, nil
}
