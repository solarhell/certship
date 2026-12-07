package apikey

import (
	"strings"
	"testing"
	"time"

	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
)

func TestGenerateAndHash(t *testing.T) {
	plain, prefix, hash, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, Prefix) || !IsToken(plain) {
		t.Fatalf("expected prefix %q, got %q", Prefix, plain)
	}
	if prefix != plain[:prefixLength] {
		t.Fatalf("prefix mismatch: %q vs %q", prefix, plain)
	}
	if hash != Hash(plain) || len(hash) != 64 {
		t.Fatalf("unexpected hash: %q", hash)
	}
	plain2, _, _, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if plain2 == plain {
		t.Fatal("generated duplicate API key")
	}
}

func TestNormalizeScopes(t *testing.T) {
	got, err := NormalizeScopes([]string{"renew", " read ", "renew", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "admin" || got[1] != "read" || got[2] != "renew" {
		t.Fatalf("unexpected normalized scopes: %v", got)
	}
	if _, err := NormalizeScopes(nil); err == nil {
		t.Fatal("expected error for empty scopes")
	}
	if _, err := NormalizeScopes([]string{"superadmin"}); err == nil {
		t.Fatal("expected error for unknown scope")
	}
}

func TestValidateExpiry(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

	if exp, err := ValidateExpiry(true, nil, now); err != nil || exp != nil {
		t.Fatalf("never_expires failed: exp=%v err=%v", exp, err)
	}
	conflict := "2027-01-01T00:00:00Z"
	if _, err := ValidateExpiry(true, &conflict, now); err == nil {
		t.Fatal("expected conflict when never_expires=true and expires_at set")
	}
	if _, err := ValidateExpiry(false, nil, now); err == nil {
		t.Fatal("expected error when never_expires=false and expires_at omitted")
	}
	past := "2026-12-07T05:59:59Z"
	if _, err := ValidateExpiry(false, &past, now); err == nil {
		t.Fatal("expected error for past expiry")
	}

	tzFuture := "2026-12-07T15:00:00+08:00" // 07:00:00 UTC > 06:00:00 UTC
	exp, err := ValidateExpiry(false, &tzFuture, now)
	if err != nil {
		t.Fatal(err)
	}
	wantUTC := time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)
	if exp == nil || !exp.Equal(wantUTC) || exp.Location() != time.UTC {
		t.Fatalf("expected UTC %v, got %v", wantUTC, exp)
	}
}

func TestEffectiveStatus(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Second)

	if s := EffectiveStatus(entapikey.StatusRevoked, true, nil, now); s != "revoked" {
		t.Fatalf("got %s, want revoked", s)
	}
	if s := EffectiveStatus(entapikey.StatusActive, false, &past, now); s != "expired" {
		t.Fatalf("got %s, want expired", s)
	}
	if s := EffectiveStatus(entapikey.StatusActive, false, &future, now); s != "active" {
		t.Fatalf("got %s, want active", s)
	}
	if s := EffectiveStatus(entapikey.StatusActive, true, nil, now); s != "active" {
		t.Fatalf("got %s, want active", s)
	}
}
