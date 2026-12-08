package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"go.uber.org/zap"
)

// 复用存量注册时，解析出的注册元数据（账号 URL、状态、联系人、订单地址）必须原样保留给 lego。
// 这些字段只在 Account 的私有 user 上，没有公开入口可观察。
func TestEnsureAccountPreservesRegistrationMetadata(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(certcrypto.PEMBlock(key)))
	const registration = `{"accountURL":"https://acme.invalid/acct/123","status":"valid","contact":["mailto:acme@certship.dev"],"orders":"https://acme.invalid/orders/123"}`

	account, err := NewManager(zap.NewNop()).EnsureAccount(t.Context(), keyPEM, registration)
	if err != nil {
		t.Fatal(err)
	}
	reg := account.user.GetRegistration()
	if reg.Location != "https://acme.invalid/acct/123" || reg.Status != "valid" || reg.Orders != "https://acme.invalid/orders/123" ||
		len(reg.Contact) != 1 || reg.Contact[0] != "mailto:acme@certship.dev" {
		t.Fatalf("registration metadata was not preserved: %+v", reg)
	}
}
