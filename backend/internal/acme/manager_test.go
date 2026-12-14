package acme_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/acme"
)

func generateTestCert(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := new(x509.Certificate)
	template.SerialNumber = big.NewInt(1)
	template.Subject = pkix.Name{
		Country:            nil,
		Organization:       nil,
		OrganizationalUnit: nil,
		Locality:           nil,
		Province:           nil,
		StreetAddress:      nil,
		PostalCode:         nil,
		SerialNumber:       "",
		CommonName:         "test",
		Names:              nil,
		ExtraNames:         nil,
	}
	template.NotBefore = time.Now()
	template.NotAfter = notAfter
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: certDER}))
}

func generateAccountKeyPEM(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(certcrypto.PEMBlock(key)))
}

func TestEnsureAccountReusesStoredRegistration(t *testing.T) {
	t.Parallel()
	key, keyPEM := generateAccountKeyPEM(t)
	const registration = `{"accountURL":"https://acme.invalid/acct/123","status":"valid","contact":["mailto:acme@certship.dev"],"orders":"https://acme.invalid/orders/123"}`

	// Existing registrations must return without contacting a CA or generating a new key.
	account, err := acme.NewManager(zap.NewNop()).EnsureAccount(t.Context(), keyPEM, registration)
	if err != nil {
		t.Fatal(err)
	}
	if account.Registered || account.RegistrationJSON != registration {
		t.Fatal("existing account was replaced or marked for re-registration")
	}
	restored, err := certcrypto.ParsePEMPrivateKey([]byte(account.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	want, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	got, err := x509.MarshalPKIXPublicKey(restored.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("stored account key changed")
	}
}

// 存量账号信息无效时必须报错，而不是悄悄重新注册（会换掉账号密钥）。
func TestEnsureAccountRejectsInvalidStoredAccount(t *testing.T) {
	t.Parallel()
	_, keyPEM := generateAccountKeyPEM(t)
	cases := []struct {
		name         string
		keyPEM       string
		registration string
	}{
		{"truncated json", keyPEM, `{`},
		{"null", keyPEM, `null`},
		{"empty object", keyPEM, `{}`},
		{"missing account url", keyPEM, `{"status":"valid"}`},
		{"wrong account url type", keyPEM, `{"accountURL":123}`},
		{"legacy lego v4 shape", keyPEM, `{"uri":"https://acme.invalid/acct/1","body":{"status":"valid"}}`},
		{"registration without its key", "", `{"accountURL":"https://acme.invalid/acct/1","status":"valid"}`},
		{"invalid stored key", "not a key", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := acme.NewManager(zap.NewNop()).EnsureAccount(t.Context(), tc.keyPEM, tc.registration); err == nil {
				t.Fatal("invalid stored account must be rejected")
			}
		})
	}
}

func TestObtainCertCanceledBeforeStarting(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	opts := acme.ObtainOptions{Domains: nil, AccessKeyID: "", AccessKeySecret: "", Resolvers: nil, Profile: "", ReplacesCertID: ""}
	if _, err := acme.NewManager(zap.NewNop()).ObtainCert(ctx, nil, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestEnsureAccountCanceledBeforeStarting(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := acme.NewManager(zap.NewNop()).EnsureAccount(ctx, "invalid key", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled before any account setup", err)
	}
}

func TestParseCertExpiryInvalid(t *testing.T) {
	t.Parallel()
	if _, err := acme.ParseCertExpiry("not a pem"); err == nil {
		t.Error("expected error for invalid PEM")
	}
	if _, err := acme.ParseCertExpiry(""); err == nil {
		t.Error("expected error for empty PEM")
	}
}

func TestParseCertExpiryValid(t *testing.T) {
	t.Parallel()
	notAfter := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	expiry, err := acme.ParseCertExpiry(generateTestCert(t, notAfter))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !expiry.Equal(notAfter) {
		t.Errorf("expected %v, got %v", notAfter, expiry)
	}
}
