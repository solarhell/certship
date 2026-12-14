package acme_test

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/pebbletest"
	"github.com/solarhell/certship/internal/renewerr"
)

func leafOf(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// pebbleSession 是注册在 Pebble 上的一个 ACME 账号。
type pebbleSession struct {
	t       *testing.T
	pebble  *pebbletest.CA
	mgr     *acme.Manager
	account *acme.Account
}

func newPebbleSession(t *testing.T) *pebbleSession {
	t.Helper()
	pebble := pebbletest.Start(t)
	mgr := acme.NewManager(zap.NewNop(), pebble.Options()...)
	account, err := mgr.EnsureAccount(t.Context(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !account.Registered {
		t.Fatal("new account was not registered")
	}
	return &pebbleSession{t: t, pebble: pebble, mgr: mgr, account: account}
}

func (p *pebbleSession) obtain(profile, replaces string) (*acme.CertResult, error) {
	return p.mgr.ObtainCert(p.t.Context(), p.account, acme.ObtainOptions{
		Domains: []string{"ari.example.test"}, AccessKeyID: "", AccessKeySecret: "", Resolvers: nil,
		Profile: profile, ReplacesCertID: replaces,
	})
}

func (p *pebbleSession) mustObtain(profile, replaces string, lifetime time.Duration) (*acme.CertResult, *x509.Certificate) {
	p.t.Helper()
	result, err := p.obtain(profile, replaces)
	if err != nil {
		p.t.Fatal(err)
	}
	leaf := leafOf(p.t, result.CertPEM)
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got.Round(time.Hour) != lifetime {
		p.t.Fatalf("%s lifetime = %s, want %s", profile, got, lifetime)
	}
	return result, leaf
}

// 经 Pebble 端到端验证按 profile 签发与查询 ARI，包括 CA 改写建议窗口。
//
//nolint:paralleltest // pebbletest.Start 设置环境变量
func TestRenewalInfoAgainstPebble(t *testing.T) {
	p := newPebbleSession(t)
	first, leaf := p.mustObtain("tlsserver", "", pebbletest.TLSServerLifetime)

	info, err := p.mgr.RenewalInfo(t.Context(), p.account, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if !info.WindowStart.After(leaf.NotBefore) || !info.WindowEnd.After(info.WindowStart) || info.WindowEnd.After(leaf.NotAfter) {
		t.Fatalf("unexpected ARI window %s ~ %s for %s ~ %s", info.WindowStart, info.WindowEnd, leaf.NotBefore, leaf.NotAfter)
	}

	start, end := time.Now().Add(-2*time.Hour).Truncate(time.Second), time.Now().Add(-time.Hour).Truncate(time.Second)
	p.pebble.SetRenewalInfo(t, first.CertPEM, start, end, "https://ca.example.test/incident")
	info, err = p.mgr.RenewalInfo(t.Context(), p.account, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if !info.WindowStart.Equal(start) || !info.WindowEnd.Equal(end) || info.ExplanationURL != "https://ca.example.test/incident" {
		t.Fatalf("overridden ARI not returned: %+v", info)
	}
}

// 经 Pebble 端到端验证声明替换旧证书：首次替换被接受；重复替换由 lego 自动降级；
// replaces 无法解析时改为普通订单并报告原因；未知 profile 归类为需人工处理的错误。
//
//nolint:paralleltest // pebbletest.Start 设置环境变量
func TestReplacementAgainstPebble(t *testing.T) {
	p := newPebbleSession(t)
	_, leaf := p.mustObtain("tlsserver", "", pebbletest.TLSServerLifetime)
	certID, err := acme.CertID(leaf)
	if err != nil {
		t.Fatal(err)
	}

	second, _ := p.mustObtain("classic", certID, pebbletest.ClassicLifetime)
	if second.ReplacesCertID != certID || second.ReplacesRejected != "" {
		t.Fatalf("replacement order not accepted: replaces=%q rejected=%q", second.ReplacesCertID, second.ReplacesRejected)
	}

	_, err = p.obtain("shortlived", "")
	if code := renewerr.Analyze(err).Code; err == nil || code != "acme_invalid_profile" {
		t.Fatalf("unknown profile: code=%s err=%v", code, err)
	}

	// 再次声明替换同一张证书时 CA 回 alreadyReplaced，lego 自动去掉 replaces 重下订单。
	if _, err = p.obtain("classic", certID); err != nil {
		t.Fatalf("already replaced certificate must not block issuance: %v", err)
	}

	rejected, err := p.obtain("classic", "not-a-cert-id")
	if err != nil {
		t.Fatalf("malformed replaces must fall back to a plain order: %v", err)
	}
	if rejected.ReplacesCertID != "" || rejected.ReplacesRejected == "" {
		t.Fatalf("rejected replacement not reported: replaces=%q rejected=%q", rejected.ReplacesCertID, rejected.ReplacesRejected)
	}
}
