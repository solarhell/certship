package daemon_test

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/daemon"
	"github.com/solarhell/certship/internal/fakealiyun"
	"github.com/solarhell/certship/internal/pebbletest"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
)

// ariDomain 是 Pebble 场景新增的 CDN 域名，zone 在假阿里云账号 ak-d 上。
const ariDomain = "ari.wolo.test"

// testARIRenewalWithPebble 经三轮真实扫描验证续期闭环：
//  1. 云上无证书：按 tlsserver profile 签发 45 天证书并部署；
//  2. 线上就是 certship 签发的证书：查询并保存 ARI 窗口，未到窗口不建任务；
//  3. CA 把窗口提前到过去：按 ARI 立即续期，订单声明替换旧证书，新证书部署后旧 ARI 状态清空。
func testARIRenewalWithPebble(t *testing.T, db *ent.Client, cloud *fakealiyun.Cloud, opts []daemon.Option) {
	t.Helper()
	ctx := t.Context()
	pebble := pebbletest.Start(t)
	opts = append(append([]daemon.Option(nil), opts...), daemon.WithACMEOptions(pebble.Options()...))

	cloud.ResetDeployed()
	cloud.AddCDNDomain("ak-d", fakealiyun.CDNDomain{Domain: ariDomain, Source: "origin.example.test", CertEnd: time.Time{}})
	// 换到 Pebble：清掉此前预置的假 ACME 账号，让守护进程重新注册。
	if err := db.AppSettings.UpdateOneID(database.AppSettingsID).
		ClearAcmeAccountKey().ClearAcmeRegistration().SetAcmeProfile("tlsserver").Exec(ctx); err != nil {
		t.Fatal(err)
	}

	firstCert, firstID := ariFirstIssuance(t, db, opts)
	ariObserve(t, db, opts, firstID)
	ariIncidentRenewal(t, db, cloud, pebble, opts, firstCert, firstID)
	ariRedeployAfterFailedDeploy(t, db, cloud, opts)
}

// ariRedeployAfterFailedDeploy 第四轮：线上仍是 10 天后到期的旧证书（模拟新证书部署失败），
// 本地新证书明显更新，立即建任务复用本地证书补部署，不再签发；补部署不做 DNS-01，AliDNS 不可用也不受影响。
func ariRedeployAfterFailedDeploy(t *testing.T, db *ent.Client, cloud *fakealiyun.Cloud, opts []daemon.Option) {
	t.Helper()
	local := ariState(t, db).CertPem
	oldPEM, _ := testMaterialValidity(t, ariDomain, time.Now().Add(-35*24*time.Hour), time.Now().Add(10*24*time.Hour))
	cloud.SetCDNCert(ariDomain, oldPEM)
	cloud.SetAliDNSDown(true)
	defer cloud.SetAliDNSDown(false)
	before := len(cloud.Deployed())
	runOneCycle(t, db, opts)
	task := onlyTask(t, db, 3)
	if task.Status != renewtask.StatusSuccess || task.RenewBasis != renewtask.RenewBasisUndeployed || task.Profile != "" {
		t.Fatalf("redeploy: status=%s basis=%s profile=%q err=%q", task.Status, task.RenewBasis, task.Profile, task.ErrorMessage)
	}
	if ariState(t, db).CertPem != local {
		t.Fatal("redeploy must reuse the saved certificate instead of issuing a new one")
	}
	if deployed := cloud.Deployed()[before:]; len(deployed) != 1 || deployed[0] != ariDomain {
		t.Fatalf("saved certificate not redeployed: %v", deployed)
	}
}

// ariFirstIssuance 第一轮：云上无证书，按 tlsserver 签发并部署；证书尚未在线上观测到，不查询 ARI。
func ariFirstIssuance(t *testing.T, db *ent.Client, opts []daemon.Option) (*x509.Certificate, string) {
	t.Helper()
	runOneCycle(t, db, opts)
	first := onlyTask(t, db, 1)
	if first.Status != renewtask.StatusSuccess || first.RenewBasis != renewtask.RenewBasisMissing ||
		first.Profile != "tlsserver" || first.ReplacesCertID != "" {
		t.Fatalf("first issuance: status=%s basis=%s profile=%q replaces=%q err=%q",
			first.Status, first.RenewBasis, first.Profile, first.ReplacesCertID, first.ErrorMessage)
	}
	dom := ariState(t, db)
	firstCert := parseCertPEM(t, dom.CertPem)
	if lifetime := firstCert.NotAfter.Sub(firstCert.NotBefore); lifetime.Round(time.Hour) != pebbletest.TLSServerLifetime {
		t.Fatalf("tlsserver certificate lifetime = %s", lifetime)
	}
	if dom.AriCertID != "" {
		t.Fatalf("ARI must not be queried before the certificate is observed online, got %q", dom.AriCertID)
	}
	firstID, err := acme.CertID(firstCert)
	if err != nil {
		t.Fatal(err)
	}
	return firstCert, firstID
}

// ariObserve 第二轮：线上就是本地签发的证书，查询并保存 ARI；窗口在约 30 天后，不建任务。
// 线上是本地材料但不是 Pebble 签发的域名：查询失败被记录并退避。
func ariObserve(t *testing.T, db *ent.Client, opts []daemon.Option, firstID string) {
	t.Helper()
	ctx := t.Context()
	runOneCycle(t, db, opts)
	onlyTask(t, db, 1)
	dom := ariState(t, db)
	if dom.AriCertID != firstID || dom.AriWindowStart == nil || dom.AriWindowEnd == nil || dom.AriRenewAt == nil ||
		dom.AriCheckedAt == nil || dom.AriNextCheckAt == nil || dom.AriError != "" {
		t.Fatalf("ARI state not saved: %+v", dom)
	}
	// 线上证书是本地材料但不是 Pebble 签发的：查询失败被记录，下次查询按退避推迟，续期回到寿命规则。
	reuse, err := db.Domain.Query().Where(entdomain.DomainEQ(reuseDomain)).Only(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if reuse.AriCertID == "" || reuse.AriError == "" || reuse.AriNextCheckAt == nil || !reuse.AriNextCheckAt.After(time.Now()) || reuse.AriWindowStart != nil {
		t.Fatalf("ARI failure not recorded for %s: cert_id=%q error=%q next=%v", reuseDomain, reuse.AriCertID, reuse.AriError, reuse.AriNextCheckAt)
	}
	if dom.AriRenewAt.Before(*dom.AriWindowStart) || dom.AriRenewAt.After(*dom.AriWindowEnd) || !dom.AriWindowStart.After(time.Now()) {
		t.Fatalf("renew_at %s outside window %s ~ %s", dom.AriRenewAt, dom.AriWindowStart, dom.AriWindowEnd)
	}

	// 未到 Retry-After 给出的下次查询时间：再跑一轮不重新查询 ARI，也不建任务。
	checkedAt := *dom.AriCheckedAt
	runOneCycle(t, db, opts)
	onlyTask(t, db, 1)
	if again := ariState(t, db); again.AriCheckedAt == nil || !again.AriCheckedAt.Equal(checkedAt) {
		t.Fatalf("ARI re-queried before next_check_at: %v -> %v", checkedAt, again.AriCheckedAt)
	}
}

// ariIncidentRenewal 第三轮：CA 把窗口提前到过去（模拟吊销预警），按 ARI 立即续期并声明替换旧证书。
func ariIncidentRenewal(t *testing.T, db *ent.Client, cloud *fakealiyun.Cloud, pebble *pebbletest.CA, opts []daemon.Option, firstCert *x509.Certificate, firstID string) {
	t.Helper()
	dom := ariState(t, db)
	// 把下次查询时间拨到现在，代替等待 Retry-After。
	pebble.SetRenewalInfo(t, dom.CertPem, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), "https://ca.example.test/incident")
	if err := dom.Update().SetAriNextCheckAt(time.Now()).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	runOneCycle(t, db, opts)
	second := onlyTask(t, db, 2)
	if second.Status != renewtask.StatusSuccess || second.RenewBasis != renewtask.RenewBasisAri || second.ReplacesCertID != firstID {
		t.Fatalf("ARI renewal: status=%s basis=%s replaces=%q err=%q", second.Status, second.RenewBasis, second.ReplacesCertID, second.ErrorMessage)
	}
	dom = ariState(t, db)
	if parseCertPEM(t, dom.CertPem).SerialNumber.Cmp(firstCert.SerialNumber) == 0 {
		t.Fatal("certificate was not replaced")
	}
	if dom.AriCertID != "" || dom.AriWindowStart != nil || dom.AriRenewAt != nil || dom.AriExplanationURL != "" {
		t.Fatalf("ARI state of the replaced certificate was not cleared: %+v", dom)
	}
	if deployed := cloud.Deployed(); len(deployed) == 0 || deployed[len(deployed)-1] != ariDomain {
		t.Fatalf("renewed certificate not deployed: %v", deployed)
	}
}

// onlyTask 断言 ariDomain 共有 n 个续期任务，返回最新一个。
func onlyTask(t *testing.T, db *ent.Client, n int) *ent.RenewTask {
	t.Helper()
	tasks, err := db.RenewTask.Query().Where(renewtask.DomainEQ(ariDomain)).Order(ent.Desc(renewtask.FieldCreatedAt)).All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != n {
		t.Fatalf("%s has %d renew tasks, want %d", ariDomain, len(tasks), n)
	}
	return tasks[0]
}

func ariState(t *testing.T, db *ent.Client) *ent.Domain {
	t.Helper()
	dom, err := db.Domain.Query().Where(entdomain.DomainEQ(ariDomain)).Only(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return dom
}
