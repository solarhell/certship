package password_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/solarhell/certship/pkg/module/password"
)

func TestNewHashesRemainArgon2id(t *testing.T) {
	t.Parallel()
	const plain = " fixture password with spaces "
	hash, err := password.Hash(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatal("new passwords must use Argon2id")
	}
	if err = password.Verify(hash, plain); err != nil {
		t.Fatal(err)
	}
	if err = password.Verify(hash, strings.TrimSpace(plain)); !errors.Is(err, password.ErrMismatched) {
		t.Fatalf("password was normalized or mismatch misclassified: %v", err)
	}
}

func TestBcryptHashesAreNotSupported(t *testing.T) {
	t.Parallel()
	const encoded = "$2a$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	for _, variant := range []string{"$2a$", "$2b$", "$2y$"} {
		t.Run(variant, func(t *testing.T) {
			t.Parallel()
			hash := variant + encoded[4:]
			if err := password.Verify(hash, "fixture password"); err == nil || errors.Is(err, password.ErrMismatched) {
				t.Fatalf("unsupported bcrypt hash must fail parsing: %v", err)
			}
		})
	}
}

func TestCorruptStoredCredentialsAreRejected(t *testing.T) {
	t.Parallel()
	for _, hash := range []string{"", "$2b$truncated", "$argon2id$truncated", "unsupported-format"} {
		if err := password.Verify(hash, "fixture"); err == nil || errors.Is(err, password.ErrMismatched) {
			t.Fatalf("corrupt stored credential must fail parsing: %v", err)
		}
	}
}
