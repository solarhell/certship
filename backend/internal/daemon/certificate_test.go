package daemon_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sync"
	"testing"
	"time"

	pgx "github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/config"
	"github.com/solarhell/certship/internal/daemon"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/renewtask"
)

func testMaterial(t *testing.T, domain string, expiry time.Time) (string, string) {
	t.Helper()
	return testMaterialValidity(t, domain, time.Now().Add(-time.Hour), expiry)
}

// testMaterialValidity 生成覆盖 domain、有效期为 [notBefore, notAfter] 的自签证书与私钥 PEM。
func testMaterialValidity(t *testing.T, domain string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := new(x509.Certificate)
	template.SerialNumber = big.NewInt(1)
	template.Subject.CommonName = domain
	template.DNSNames = []string{domain}
	template.NotBefore = notBefore
	template.NotAfter = notAfter
	template.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: nil, Bytes: private})
	return string(certPEM), string(keyPEM)
}

// cdnDomainInfo 返回一个证书已知、尚未绑定云上证书的纯 CDN 域名观测。
func cdnDomainInfo(domain string) discovery.DomainInfo {
	return discovery.DomainInfo{
		Domain:          domain,
		Bucket:          "",
		Region:          "",
		Account:         nil,
		Origin:          discovery.OriginCDN,
		OSSAccount:      nil,
		CDNAccount:      nil,
		FCAccount:       nil,
		DNSAccount:      nil,
		DNSZone:         "",
		DNSStatus:       "",
		DNSNameservers:  nil,
		OwnershipIssues: nil,
		OSSBucket:       "",
		OSSRegion:       "",
		FCProtocol:      "",
		CertKnown:       true,
		Ambiguous:       false,
		OSSCert:         nil,
		CDNCert:         nil,
		FCCert:          nil,
	}
}

// Run with CERTSHIP_TEST_POSTGRES_DSN pointing to an expendable local server.
// This creates and removes its own database; Alibaba Cloud is faked and ACME runs against in-process Pebble.
//
// database 是进程级单例（Setup 只生效一次），各场景共用同一个库与同一组云账号，按顺序执行。
//
//nolint:paralleltest // Pebble 场景经 t.Setenv 配置测试 CA
func TestDaemonWithDatabase(t *testing.T) {
	dsn := os.Getenv("CERTSHIP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("CERTSHIP_TEST_POSTGRES_DSN not set")
	}
	ctx := t.Context()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	name := fmt.Sprintf("certship_test_%d", os.Getpid())
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)") })
	database.Setup(config.DatabaseConfig{Host: cfg.Host, Port: uint(cfg.Port), Username: cfg.User, Password: cfg.Password, DB: name})
	db := database.GetClient()
	defer func() { _ = db.Close() }()

	testManagementAndDeploymentRetry(t, db)

	cloud, opts := seedFakeAliyun(t, db)
	testReusableCertificate(t, db, cloud, opts)
	testRedeployInScanCycle(t, db, cloud, opts)
	testARIRenewalWithPebble(t, db, cloud, opts)
}

// testManagementAndDeploymentRetry 验证托管意图在刷新后保留，且同一任务并发执行只会领取一次。
// 此时库里还没有云账号，任务在定位云资源时失败。
func testManagementAndDeploymentRetry(t *testing.T, db *ent.Client) {
	t.Helper()
	ctx := t.Context()

	info := cdnDomainInfo("test.example.com")
	info.Origin = discovery.OriginOSS
	info.Bucket = "cloud-bucket"
	account := new(ent.CloudAccount)
	account.Name = "cloud-account"
	info.Account = account
	snapshot := discovery.Result{Domains: []discovery.DomainInfo{info}, Coverage: discovery.Coverage{}, ObservedAt: time.Now()}
	states, err := management.Load(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	local := states["test.example.com"]
	if err = local.Update().SetManaged(false).SetRetryCount(3).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	states, err = management.Load(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if states["test.example.com"].Managed || states["test.example.com"].RetryCount != 3 {
		t.Fatal("refresh lost management intent")
	}
	local = states["test.example.com"]
	cert, key := testMaterial(t, local.Domain, time.Now().Add(90*24*time.Hour))
	parsed := parseCertPEM(t, cert)
	if err = local.Update().SetCertPem(cert).SetKeyPem(key).SetIssuedAt(parsed.NotBefore).SetExpiresAt(parsed.NotAfter).
		SetStatus("error").SetErrorMessage("simulated deployment failure").Exec(ctx); err != nil {
		t.Fatal(err)
	}
	reloaded, err := db.Domain.Get(ctx, local.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 签发材料须原样持久化，部署重试才能复用而不再向 CA 下单（复用判定见 testReusableCertificate）。
	if reloaded.CertPem != cert || reloaded.KeyPem != key {
		t.Fatal("durable certificate material was not persisted")
	}

	// 预置一个已注册的 ACME 账号，执行任务时不会访问 CA。
	if err = database.SaveACMEAccount(ctx, accountKeyPEM(t), `{"accountURL":"https://acme.invalid/acct/1"}`); err != nil {
		t.Fatal(err)
	}
	task, err := db.RenewTask.Create().SetDomain(local.Domain).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 12 {
		// 只有一个调用能领取任务，其余返回“非 pending”错误，忽略即可。
		group.Go(func() { _ = daemon.New(zap.NewNop()).ExecuteTaskByID(ctx, task.ID) })
	}
	group.Wait()
	after, err := db.Domain.Get(ctx, local.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.RetryCount != 4 {
		t.Fatalf("same task executed repeatedly: retry_count=%d", after.RetryCount)
	}
	finished, err := db.RenewTask.Get(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finished.Status != renewtask.StatusFailed {
		t.Fatalf("task not finalized: %v", finished.Status)
	}
}

func parseCertPEM(t *testing.T, certPEM string) *x509.Certificate {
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

// accountKeyPEM 生成一把 ACME 账号私钥（EC PRIVATE KEY PEM）。
func accountKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: nil, Bytes: der}))
}
