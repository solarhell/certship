package management_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/internal/renewal"
	"github.com/solarhell/certship/pkg/ent"
)

const domainName = "plan.example.test"

// localDomain 返回带有效期为 [notBefore, notAfter] 的本地签发材料的域名记录。
func localDomain(t *testing.T, notBefore, notAfter time.Time) (*ent.Domain, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := new(x509.Certificate)
	template.SerialNumber = big.NewInt(7)
	template.DNSNames = []string{domainName}
	template.NotBefore, template.NotAfter = notBefore, notAfter
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dom := new(ent.Domain)
	dom.Domain = domainName
	dom.CertPem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: der}))
	dom.KeyPem = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: nil, Bytes: private}))
	return dom, leaf
}

func online(start, end time.Time) discovery.DomainInfo {
	info := new(discovery.DomainInfo)
	info.Domain, info.Origin, info.CertKnown = domainName, discovery.OriginCDN, true
	info.CDNCert = &discovery.CertInfo{ValidStartDate: start, ValidEndDate: end}
	return *info
}

// 只有线上证书就是本地签发材料时才采用 ARI；线上换成外来证书后回到寿命比例规则。
func TestPlanForUsesARIOnlyForDeployedLocalCertificate(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	dom, leaf := localDomain(t, now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))
	certID, err := acme.CertID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	start, end, renewAt := now.Add(40*24*time.Hour), now.Add(42*24*time.Hour), now.Add(41*24*time.Hour)
	checked := now.Add(-time.Hour)
	dom.AriCertID = certID
	dom.AriWindowStart, dom.AriWindowEnd, dom.AriRenewAt, dom.AriCheckedAt = &start, &end, &renewAt, &checked

	plan := management.PlanFor(online(leaf.NotBefore, leaf.NotAfter), dom, now)
	if plan.CertID != certID || plan.Basis != renewal.BasisARI || !plan.RenewAt.Equal(renewAt) {
		t.Fatalf("deployed local certificate: cert_id=%q basis=%s renew_at=%s", plan.CertID, plan.Basis, plan.RenewAt)
	}

	foreignStart, foreignEnd := now.Add(-time.Hour), now.Add(365*24*time.Hour)
	plan = management.PlanFor(online(foreignStart, foreignEnd), dom, now)
	want := renewal.LifetimeRenewAt(renewal.Validity{NotBefore: foreignStart, NotAfter: foreignEnd})
	if plan.CertID != "" || plan.ARI != nil || plan.Basis != renewal.BasisLifetime || !plan.RenewAt.Equal(want) {
		t.Fatalf("foreign certificate: cert_id=%q basis=%s renew_at=%s", plan.CertID, plan.Basis, plan.RenewAt)
	}
	if plan.Local == nil {
		t.Fatal("valid local material must still be reported")
	}
}

// 本地材料本身到续期时间（寿命三分之一以内）就不能直接复用去部署。
func TestLocalDue(t *testing.T) {
	t.Parallel()
	now := time.Now()
	fresh, freshLeaf := localDomain(t, now.Add(-time.Hour), now.Add(45*24*time.Hour))
	if management.LocalDue(fresh, freshLeaf, now) {
		t.Fatal("fresh 45-day certificate must be reusable")
	}
	old, oldLeaf := localDomain(t, now.Add(-35*24*time.Hour), now.Add(10*24*time.Hour))
	if !management.LocalDue(old, oldLeaf, now) {
		t.Fatal("45-day certificate with 10 days left must be due")
	}
}

// 本地已签出明显更新的证书、线上仍是旧证书（上次部署失败）时立即重试部署；
// 云上证书查询失败时不给出续期时间。
func TestPlanForPendingAndUnknown(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	dom, _ := localDomain(t, now.Add(-time.Hour), now.Add(45*24*time.Hour))

	plan := management.PlanFor(online(now.Add(-20*24*time.Hour), now.Add(25*24*time.Hour)), dom, now)
	if plan.Basis != renewal.BasisUndeployed || !plan.Due(now) {
		t.Fatalf("newer local certificate not deployed: basis=%s renew_at=%s", plan.Basis, plan.RenewAt)
	}

	unknown := online(time.Time{}, time.Time{})
	unknown.CDNCert, unknown.CertKnown = nil, false
	plan = management.PlanFor(unknown, dom, now)
	if plan.Basis != renewal.BasisUnknown || plan.Due(now.Add(365*24*time.Hour)) {
		t.Fatalf("unknown cloud certificate: basis=%s renew_at=%s", plan.Basis, plan.RenewAt)
	}
}

// 计划补部署（undeployed）与执行时能否复用（LocalDue）用同一套规则：
// 本地证书自己的 CA 建议已到期时不补部署，执行时也不会复用。
func TestPlanForUndeployedAgreesWithLocalDue(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	dom, leaf := localDomain(t, now.Add(-time.Hour), now.Add(45*24*time.Hour))
	older := online(now.Add(-20*24*time.Hour), now.Add(25*24*time.Hour))

	plan := management.PlanFor(older, dom, now)
	if plan.Basis != renewal.BasisUndeployed || management.LocalDue(dom, leaf, now) {
		t.Fatalf("without ARI: basis=%s local_due=%v", plan.Basis, management.LocalDue(dom, leaf, now))
	}

	certID, err := acme.CertID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	start, end, renewAt, checked := now.Add(-2*24*time.Hour), now.Add(-24*time.Hour), now.Add(-36*time.Hour), now.Add(-time.Hour)
	dom.AriCertID = certID
	dom.AriWindowStart, dom.AriWindowEnd, dom.AriRenewAt, dom.AriCheckedAt = &start, &end, &renewAt, &checked

	plan = management.PlanFor(older, dom, now)
	if plan.Basis == renewal.BasisUndeployed || !management.LocalDue(dom, leaf, now) {
		t.Fatalf("local ARI due: basis=%s local_due=%v", plan.Basis, management.LocalDue(dom, leaf, now))
	}
}
