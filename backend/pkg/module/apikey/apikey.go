// Package apikey manages generation, hashing, scope normalization, and expiry checks for API keys.
package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
)

const (
	// Prefix identifies API keys vs user JWTs in Authorization Bearer headers.
	Prefix       = "cs_"
	prefixLength = 12

	ScopeRead  = "read"
	ScopeRenew = "renew"
	ScopeAdmin = "admin"
)

// isValidScope 判断 scope 是否为受支持的权限名。
func isValidScope(scope string) bool {
	switch scope {
	case ScopeRead, ScopeRenew, ScopeAdmin:
		return true
	default:
		return false
	}
}

// IsToken reports whether raw Bearer token uses the CertShip API key prefix.
func IsToken(token string) bool {
	return strings.HasPrefix(token, Prefix)
}

// Generate creates a fresh random API key, its masked display prefix, and its SHA-256 hash.
func Generate() (string, string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate api key bytes: %w", err)
	}
	plain := Prefix + base64.RawURLEncoding.EncodeToString(buf)
	if len(plain) < prefixLength {
		return "", "", "", errors.New("generated api key unexpectedly short")
	}
	return plain, plain[:prefixLength], Hash(plain), nil
}

// Hash returns the lowercase SHA-256 hex digest of a plaintext API key.
func Hash(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// NormalizeScopes validates, deduplicates, and sorts API key scopes.
func NormalizeScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("scopes 不能为空，至少选择一个权限（read / renew / admin）")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(strings.ToLower(raw))
		if !isValidScope(s) {
			return nil, fmt.Errorf("不支持的 scope: %q（仅支持 read / renew / admin）", raw)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out, nil
}

// ValidateExpiry validates never_expires and expires_at (RFC3339 with timezone) and converts to UTC.
// 返回零值 [time.Time] 表示永不过期；否则返回晚于 now 的 UTC 时间。
func ValidateExpiry(neverExpires bool, expiresAtStr *string, now time.Time) (time.Time, error) {
	raw := ""
	if expiresAtStr != nil {
		raw = strings.TrimSpace(*expiresAtStr)
	}
	if neverExpires {
		if raw != "" {
			return time.Time{}, errors.New("never_expires 为 true 时不能同时设置 expires_at")
		}
		return time.Time{}, nil
	}
	if raw == "" {
		return time.Time{}, errors.New("未选择永不过期时必须提供 expires_at（RFC3339 带时区格式）")
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("expires_at 格式无效，请使用 RFC3339 带时区格式: %w", err)
	}
	utc := parsed.UTC()
	if !utc.After(now.UTC()) {
		return time.Time{}, errors.New("expires_at 必须晚于当前时间")
	}
	return utc, nil
}

// EffectiveStatus computes the runtime status of an API key at time now.
func EffectiveStatus(status entapikey.Status, neverExpires bool, expiresAt *time.Time, now time.Time) string {
	if status == entapikey.StatusRevoked {
		return "revoked"
	}
	if !neverExpires && (expiresAt == nil || !expiresAt.After(now)) {
		return "expired"
	}
	return "active"
}
