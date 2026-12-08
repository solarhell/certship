package apikey_test

import (
	"strings"
	"testing"
	"time"

	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	"github.com/solarhell/certship/pkg/module/apikey"
)

func TestGenerateAndHash(t *testing.T) {
	t.Parallel()
	plain, prefix, hash, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, apikey.Prefix) || !apikey.IsToken(plain) {
		t.Fatalf("expected prefix %q, got %q", apikey.Prefix, plain)
	}
	if len(prefix) != 12 || !strings.HasPrefix(plain, prefix) {
		t.Fatalf("prefix mismatch: %q vs %q", prefix, plain)
	}
	if hash != apikey.Hash(plain) || len(hash) != 64 {
		t.Fatalf("unexpected hash: %q", hash)
	}
	plain2, _, _, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if plain2 == plain {
		t.Fatal("generated duplicate API key")
	}
}

func TestNormalizeScopes(t *testing.T) {
	t.Parallel()
	got, err := apikey.NormalizeScopes([]string{"renew", " read ", "renew", "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "admin" || got[1] != "read" || got[2] != "renew" {
		t.Fatalf("unexpected normalized scopes: %v", got)
	}
	if _, err = apikey.NormalizeScopes(nil); err == nil {
		t.Fatal("expected error for empty scopes")
	}
	if _, err = apikey.NormalizeScopes([]string{"superadmin"}); err == nil {
		t.Fatal("expected error for unknown scope")
	}
}

func TestValidateExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

	if exp, err := apikey.ValidateExpiry(true, nil, now); err != nil || !exp.IsZero() {
		t.Fatalf("never_expires failed: exp=%v err=%v", exp, err)
	}
	conflict := "2027-01-01T00:00:00Z"
	if _, err := apikey.ValidateExpiry(true, &conflict, now); err == nil {
		t.Fatal("expected conflict when never_expires=true and expires_at set")
	}
	if _, err := apikey.ValidateExpiry(false, nil, now); err == nil {
		t.Fatal("expected error when never_expires=false and expires_at omitted")
	}
	past := "2026-12-07T05:59:59Z"
	if _, err := apikey.ValidateExpiry(false, &past, now); err == nil {
		t.Fatal("expected error for past expiry")
	}

	tzFuture := "2026-12-07T15:00:00+08:00" // 07:00:00 UTC > 06:00:00 UTC
	exp, err := apikey.ValidateExpiry(false, &tzFuture, now)
	if err != nil {
		t.Fatal(err)
	}
	wantUTC := time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)
	if !exp.Equal(wantUTC) || exp.Location() != time.UTC {
		t.Fatalf("expected UTC %v, got %v", wantUTC, exp)
	}
}

func TestEffectiveStatus(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Second)

	if s := apikey.EffectiveStatus(entapikey.StatusRevoked, true, nil, now); s != "revoked" {
		t.Fatalf("got %s, want revoked", s)
	}
	if s := apikey.EffectiveStatus(entapikey.StatusActive, false, &past, now); s != "expired" {
		t.Fatalf("got %s, want expired", s)
	}
	if s := apikey.EffectiveStatus(entapikey.StatusActive, false, &future, now); s != "active" {
		t.Fatalf("got %s, want active", s)
	}
	if s := apikey.EffectiveStatus(entapikey.StatusActive, true, nil, now); s != "active" {
		t.Fatalf("got %s, want active", s)
	}
}
