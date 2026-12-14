package daemon

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/pkg/ent"
)

// canRedeploy reports whether checkAndRedeploy should attempt deploying local material.
// Blocked domains are skipped so permanent errors do not retry every cycle.
func canRedeploy(dom *ent.Domain, info discovery.DomainInfo, snapshot discovery.Result, now time.Time) (*x509.Certificate, bool) {
	if dom == nil || !dom.Managed || dom.BlockedReason != "" || !snapshot.Deployable(info) || !info.CertKnown {
		return nil, false
	}
	if cert := info.CloudCert(); cert != nil && cert.ValidEndDate.After(now) {
		return nil, false
	}
	cert, err := usableCertificate(dom.Domain, dom.CertPem, dom.KeyPem, now)
	if err != nil {
		return nil, false
	}
	return cert, true
}

// usableCertificate 校验本地证书材料可以部署:证书与私钥匹配、覆盖 domain、当前已生效且晚于 at 到期。
// Local material must validate independently of cloud observation dates in DB.
func usableCertificate(domain, certPEM, keyPEM string, at time.Time) (*x509.Certificate, error) {
	cert, err := management.LocalCertificate(domain, certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.NotAfter.After(at) {
		return nil, fmt.Errorf("local certificate expires at %s", cert.NotAfter.Format(time.RFC3339))
	}
	return cert, nil
}

// saveCertificate 持久保存签发材料。材料换了就清空旧证书的 ARI 状态,下一轮按新证书重新查询。
func saveCertificate(ctx context.Context, dom *ent.Domain, certPEM, keyPEM string) error {
	cert, err := usableCertificate(dom.Domain, certPEM, keyPEM, time.Now())
	if err != nil {
		return err
	}
	update := dom.Update().SetCertPem(certPEM).SetKeyPem(keyPEM).
		SetIssuedAt(cert.NotBefore).SetExpiresAt(cert.NotAfter)
	if certPEM != dom.CertPem {
		update = clearARI(update)
	}
	if err = update.Exec(ctx); err != nil {
		return fmt.Errorf("保存签发材料失败，停止部署: %w", err)
	}
	if certPEM != dom.CertPem {
		dom.AriCertID, dom.AriWindowStart, dom.AriWindowEnd, dom.AriRenewAt = "", nil, nil, nil
		dom.AriExplanationURL, dom.AriCheckedAt, dom.AriNextCheckAt, dom.AriError = "", nil, nil, ""
	}
	dom.CertPem, dom.KeyPem, dom.IssuedAt, dom.ExpiresAt = certPEM, keyPEM, &cert.NotBefore, &cert.NotAfter
	return nil
}

// clearARI 清空全部 ARI 状态。
func clearARI(update *ent.DomainUpdateOne) *ent.DomainUpdateOne {
	return clearARIWindow(update).SetAriCertID("").ClearAriNextCheckAt().SetAriError("")
}

// clearARIWindow 清空 ARI 建议窗口与选定时刻,保留证书 ID、查询节奏与错误由调用方设置。
func clearARIWindow(update *ent.DomainUpdateOne) *ent.DomainUpdateOne {
	return update.ClearAriWindowStart().ClearAriWindowEnd().ClearAriRenewAt().SetAriExplanationURL("").ClearAriCheckedAt()
}
