package daemon_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/daemon"
	"github.com/solarhell/certship/internal/fakealiyun"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
)

// 假阿里云账号 ak-d 上的 CDN 域名，均处于 online。
//   - wolo.test 的权威 NS 指向阿里云且 zone 在本账号；
//   - ext.test 的权威 NS 在 Cloudflare：本地证书不可复用时，任务会在定位 DNS 账号这一步失败，
//     不会访问 AliDNS 或 ACME。
const (
	reuseDomain     = "reuse.wolo.test"     // 云上无证书，本地证书可复用
	expiredDomain   = "expired.wolo.test"   // 云上证书已过期，本地证书可复用
	freshDomain     = "fresh.wolo.test"     // 云上证书 60 天后到期
	blockedDomain   = "blocked.wolo.test"   // 已阻塞待人工处理
	unmanagedDomain = "unmanaged.wolo.test" // 已暂停托管
	wrongKeyDomain  = "wrongkey.ext.test"   // 证书与私钥不匹配
	wrongHostDomain = "wronghost.ext.test"  // 证书不覆盖该域名
	soonDomain      = "soon.ext.test"       // 90 天证书 10 天后到期，已过寿命三分之一续期点
	corruptDomain   = "corrupt.ext.test"    // 证书内容损坏
)

// seedFakeAliyun 启动假阿里云，写入一个启用的云账号、递归 DNS 配置与各域名的本地证书材料，
// 返回假云与让 Daemon 访问它的选项。
func seedFakeAliyun(t *testing.T, db *ent.Client) (*fakealiyun.Cloud, []daemon.Option) {
	t.Helper()
	now := time.Now()
	cdnDomain := func(domain string, certEnd time.Time) fakealiyun.CDNDomain {
		return fakealiyun.CDNDomain{Domain: domain, Source: "origin.example.test", CertEnd: certEnd}
	}
	cloud := &fakealiyun.Cloud{
		Accounts: map[string]fakealiyun.Account{
			"ak-d": {
				Buckets: nil,
				CDNDomains: []fakealiyun.CDNDomain{
					cdnDomain(reuseDomain, time.Time{}),
					cdnDomain(expiredDomain, now.Add(-time.Hour)),
					cdnDomain(freshDomain, now.Add(60*24*time.Hour)),
					cdnDomain(blockedDomain, time.Time{}),
					cdnDomain(unmanagedDomain, time.Time{}),
					cdnDomain(wrongKeyDomain, time.Time{}),
					cdnDomain(wrongHostDomain, time.Time{}),
					cdnDomain(soonDomain, time.Time{}),
					cdnDomain(corruptDomain, time.Time{}),
				},
				FCDomains: nil,
				Zones:     []string{"wolo.test"},
			},
		},
		DNSZones: map[string][]string{
			"wolo.test": {"dns9.hichina.com", "dns10.hichina.com"},
			"ext.test":  {"ns1.cloudflare.com"},
		},
	}
	endpoints := cloud.Start(t)

	ctx := t.Context()
	if err := db.CloudAccount.Create().SetName("阿里云 D").SetAccessKeyID("ak-d").SetAccessKeySecret("secret-d").SetEnabled(true).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.AppSettings.UpdateOneID(database.AppSettingsID).SetDNSResolvers(endpoints.Resolver).Exec(ctx); err != nil {
		t.Fatal(err)
	}

	valid := func(domain string) (string, string) { return testMaterial(t, domain, now.Add(90*24*time.Hour)) }
	_, otherKey := valid(wrongKeyDomain)
	material := map[string][2]string{}
	for _, domain := range []string{reuseDomain, expiredDomain, blockedDomain, unmanagedDomain} {
		cert, key := valid(domain)
		material[domain] = [2]string{cert, key}
	}
	// 本地证书与云上证书同时到期：不比线上新，不触发补部署
	freshCert, freshKey := testMaterial(t, freshDomain, now.Add(60*24*time.Hour))
	material[freshDomain] = [2]string{freshCert, freshKey}
	wrongKeyCert, _ := valid(wrongKeyDomain)
	material[wrongKeyDomain] = [2]string{wrongKeyCert, otherKey}
	otherHostCert, otherHostKey := valid("other.ext.test")
	material[wrongHostDomain] = [2]string{otherHostCert, otherHostKey}
	soonCert, soonKey := testMaterialValidity(t, soonDomain, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	material[soonDomain] = [2]string{soonCert, soonKey}
	_, corruptKey := valid(corruptDomain)
	material[corruptDomain] = [2]string{"invalid", corruptKey}

	for domain, pair := range material {
		create := db.Domain.Create().SetDomain(domain).SetCertPem(pair[0]).SetKeyPem(pair[1])
		switch domain {
		case blockedDomain:
			create.SetBlockedReason("permanent AccessDenied")
		case unmanagedDomain:
			create.SetManaged(false)
		default:
		}
		if err := create.Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}

	return cloud, []daemon.Option{
		daemon.WithDiscoveryOptions(endpoints.Discovery()...),
		daemon.WithTargetOptions(endpoints.OSS, endpoints.CDN),
		daemon.WithFCOptions(endpoints.FC...),
		daemon.WithAliDNSOptions(endpoints.AliDNS...),
	}
}

// testReusableCertificate 经 ExecuteTaskByID 验证本地证书复用判定：
// 可用的证书直接部署；私钥不匹配、不覆盖域名、已到续期时间或内容损坏的证书不会被部署，
// 任务转去签发新证书（在定位 DNS 账号时失败）。
func testReusableCertificate(t *testing.T, db *ent.Client, cloud *fakealiyun.Cloud, opts []daemon.Option) {
	t.Helper()
	ctx := t.Context()
	d := daemon.New(zap.NewNop(), opts...)
	run := func(domain string) *ent.RenewTask {
		task, err := db.RenewTask.Create().SetDomain(domain).Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = d.ExecuteTaskByID(ctx, task.ID); err != nil {
			t.Fatal(err)
		}
		finished, err := db.RenewTask.Get(ctx, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return finished
	}

	cloud.ResetDeployed()
	if task := run(reuseDomain); task.Status != renewtask.StatusSuccess {
		t.Fatalf("reusable certificate: task %s: %s", task.Status, task.ErrorMessage)
	}
	if got := cloud.Deployed(); !slices.Equal(got, []string{reuseDomain}) {
		t.Fatalf("reusable certificate deployed to %v", got)
	}
	dom, err := db.Domain.Query().Where(entdomain.DomainEQ(reuseDomain)).Only(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dom.Status != entdomain.StatusActive {
		t.Fatalf("domain status after deploy: %s", dom.Status)
	}

	for _, domain := range []string{wrongKeyDomain, wrongHostDomain, soonDomain, corruptDomain} {
		task := run(domain)
		if task.Status != renewtask.StatusFailed || !strings.Contains(task.ErrorMessage, "定位 DNS 账号失败") {
			t.Errorf("%s: unusable certificate was not rejected: %s %q", domain, task.Status, task.ErrorMessage)
		}
	}
	if got := cloud.Deployed(); !slices.Equal(got, []string{reuseDomain}) {
		t.Fatalf("unusable certificates were deployed: %v", got)
	}
}

// runOneCycle 经 Run 跑完一轮完整扫描（盘点、补部署、ARI、建任务、执行任务）后停止。
func runOneCycle(t *testing.T, db *ent.Client, opts []daemon.Option) {
	t.Helper()
	runFirstCycle(t, db, pruneMarker(t, db), opts)
}

// pruneMarker 写入一条超期审计日志；首轮扫描最后一步清理过期审计日志，它被删掉即表示首轮扫描已跑完。
func pruneMarker(t *testing.T, db *ent.Client) string {
	t.Helper()
	marker, err := db.APIAuditLog.Create().
		SetActorType(apiauditlog.ActorTypeUser).
		SetActorID("u").
		SetActorName("u").
		SetMethod("m").
		SetAction("a").
		SetStatusCode("ok").
		SetCreatedAt(time.Now().Add(-100 * 24 * time.Hour)).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return marker.ID
}

func runFirstCycle(t *testing.T, db *ent.Client, markerID string, opts []daemon.Option) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- daemon.New(zap.NewNop(), opts...).Run(ctx) }()
	waitForPrune(t, db, markerID)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// testRedeployInScanCycle 经 Run 的首轮扫描验证补部署条件：
// 云上无证书或证书已过期、本地证书可用的域名会补部署；
// 阻塞、暂停托管、云上证书仍有效或本地证书不可用的域名不会补部署。
func testRedeployInScanCycle(t *testing.T, db *ent.Client, cloud *fakealiyun.Cloud, opts []daemon.Option) {
	t.Helper()
	cloud.ResetDeployed()
	runOneCycle(t, db, opts)

	deployed := cloud.Deployed()
	for _, domain := range []string{reuseDomain, expiredDomain} {
		if !slices.Contains(deployed, domain) {
			t.Errorf("%s was not redeployed: %v", domain, deployed)
		}
	}
	for _, domain := range []string{blockedDomain, unmanagedDomain, freshDomain, wrongKeyDomain, wrongHostDomain, corruptDomain} {
		if slices.Contains(deployed, domain) {
			t.Errorf("%s must not be redeployed: %v", domain, deployed)
		}
	}
}

// waitForPrune 轮询直到指定审计日志被清理。
func waitForPrune(t *testing.T, db *ent.Client, id string) {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(time.Minute)
	for {
		select {
		case <-ticker.C:
			exists, err := db.APIAuditLog.Query().Where(apiauditlog.IDEQ(id)).Exist(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !exists {
				return
			}
		case <-timeout:
			t.Fatal("first scan cycle did not finish")
		}
	}
}
