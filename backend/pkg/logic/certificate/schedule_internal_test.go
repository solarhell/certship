package certificate

import (
	"strings"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/renewal"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/ent"
)

func domainState(nextRetry *time.Time, blocked string) *ent.Domain {
	dom := new(ent.Domain)
	dom.NextRetryAt, dom.BlockedReason = nextRetry, blocked
	return dom
}

// 续期计划诊断不能对暂停、阻塞或退避中的域名承诺「下一轮扫描即续期」。
func TestDiagnoseRenewalScheduleHonorsHold(t *testing.T) {
	t.Parallel()
	now := time.Now()
	retry := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	cases := []struct {
		name    string
		basis   renewal.Basis
		managed bool
		state   *ent.Domain
		want    string
	}{
		{"正常托管", renewal.BasisUndeployed, true, domainState(nil, ""), "下一轮扫描即续期"},
		{"没有本地状态", renewal.BasisMissing, true, nil, "下一轮扫描即续期"},
		{"暂停托管", renewal.BasisExpired, false, domainState(nil, ""), "恢复托管后下一轮扫描即续期"},
		{"已阻塞", renewal.BasisUndeployed, true, domainState(nil, "dns"), "需手动触发 CreateRenewTask"},
		{"退避中", renewal.BasisMissing, true, domainState(&retry, ""), "退避结束（" + retry.UTC().Format(time.RFC3339) + "）"},
		{"退避已过", renewal.BasisMissing, true, domainState(&past, ""), "下一轮扫描即续期"},
		{"寿命规则遇阻塞", renewal.BasisLifetime, true, domainState(nil, "dns"), "（自动续期已阻塞，期间不会自动续期）"},
		{"ARI 遇暂停", renewal.BasisARI, false, domainState(nil, ""), "（暂停托管，期间不会自动续期）"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			item := new(certshipv1.CertificateItem)
			item.RenewBasis, item.Managed = string(tc.basis), tc.managed
			msg := diagnoseRenewalSchedule(item, tc.state, now).GetMessage()
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("message %q does not contain %q", msg, tc.want)
			}
			if tc.want != "下一轮扫描即续期" && strings.Contains(msg, "，下一轮扫描即续期") {
				t.Fatalf("message %q must not promise next-scan renewal", msg)
			}
		})
	}
}
