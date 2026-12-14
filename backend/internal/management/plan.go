package management

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/renewal"
	"github.com/solarhell/certship/pkg/ent"
)

// Plan 是一个域名当前的续期计划。
type Plan struct {
	renewal.Decision

	// Local 是校验通过的本地签发材料证书,不存在或不可用时为 nil。
	Local *x509.Certificate
	// CertID 是线上证书的 ARI 证书 ID,仅当线上证书就是 Local 时非空。
	CertID string
	// ARI 是属于 CertID 的已保存 ARI 状态,没有时为 nil。
	ARI *renewal.ARI
}

// PlanFor 按 renewal 规则计算 info 的续期计划。dom 为 nil 表示没有本地状态。
// 云上证书查询失败(CertKnown 为 false)时返回 BasisUnknown,续期时间为零值。
func PlanFor(info discovery.DomainInfo, dom *ent.Domain, now time.Time) Plan {
	plan := Plan{Basis: "", RenewAt: time.Time{}, Local: nil, CertID: "", ARI: nil}
	if !info.CertKnown {
		plan.Basis = renewal.BasisUnknown
		return plan
	}
	var deployed *renewal.Validity
	if cert := info.CloudCert(); cert != nil {
		deployed = &renewal.Validity{NotBefore: cert.ValidStartDate, NotAfter: cert.ValidEndDate}
	}
	var pending *renewal.Pending
	if dom != nil {
		plan.Local, plan.CertID = matchLocal(dom, deployed)
		plan.ARI = ARIState(dom, plan.CertID)
		if plan.Local != nil && plan.CertID == "" {
			p := PendingOf(dom, plan.Local)
			pending = &p
		}
	}
	plan.Decision = renewal.Decide(renewal.Input{Now: now, Deployed: deployed, CertID: plan.CertID, ARI: plan.ARI, Pending: pending})
	return plan
}

// matchLocal 返回 dom 校验通过的本地证书;线上证书就是它时一并返回其 ARI 证书 ID。
func matchLocal(dom *ent.Domain, deployed *renewal.Validity) (*x509.Certificate, string) {
	leaf, err := LocalCertificate(dom.Domain, dom.CertPem, dom.KeyPem)
	if err != nil {
		return nil, ""
	}
	if deployed == nil || !renewal.SameCert(*deployed, leaf) {
		return leaf, ""
	}
	id, err := acme.CertID(leaf)
	if err != nil {
		return leaf, ""
	}
	return leaf, id
}

// LocalDue 报告本地签发材料 leaf 本身是否已到续期时间,用于判断能否直接复用去部署。
// 与 PlanFor 判定 BasisUndeployed 用同一套规则:计划补部署的证书,执行时一定会被复用。
func LocalDue(dom *ent.Domain, leaf *x509.Certificate, now time.Time) bool {
	return PendingOf(dom, leaf).Due(now)
}

// PendingOf 把本地签发材料 leaf 连同它自己的 ARI 状态包装成 renewal.Pending。
func PendingOf(dom *ent.Domain, leaf *x509.Certificate) renewal.Pending {
	id, err := acme.CertID(leaf)
	if err != nil {
		id = ""
	}
	return renewal.Pending{Validity: renewal.ValidityOf(leaf), CertID: id, ARI: ARIState(dom, id)}
}

// ARIState 返回 dom 上属于 certID 的 ARI 状态;没有查询成功过或属于别的证书时返回 nil。
func ARIState(dom *ent.Domain, certID string) *renewal.ARI {
	if dom == nil || certID == "" || dom.AriCertID != certID ||
		dom.AriWindowStart == nil || dom.AriWindowEnd == nil || dom.AriRenewAt == nil || dom.AriCheckedAt == nil {
		return nil
	}
	return &renewal.ARI{
		CertID:      certID,
		WindowStart: *dom.AriWindowStart,
		WindowEnd:   *dom.AriWindowEnd,
		RenewAt:     *dom.AriRenewAt,
		CheckedAt:   *dom.AriCheckedAt,
	}
}

// LocalCertificate 校验本地签发材料:证书与私钥匹配、覆盖 domain、已经生效。
// 不检查到期,到期与否交给续期规则判断。
func LocalCertificate(domain, certPEM, keyPEM string) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("invalid local certificate/key pair: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err = cert.VerifyHostname(domain); err != nil {
		return nil, err
	}
	if cert.NotBefore.After(time.Now()) {
		return nil, fmt.Errorf("local certificate is not yet valid")
	}
	return cert, nil
}
