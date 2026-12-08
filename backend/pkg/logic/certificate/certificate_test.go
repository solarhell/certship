package certificate_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	entdialect "entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	pgx "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/logic/certificate"
)

// newClient 经 Connect HTTP 入口挂载 CertificateService，返回调用它的客户端。
func newClient(t *testing.T, opts ...certificate.Option) certshipv1connect.CertificateServiceClient {
	t.Helper()
	rpcServer := connect.NewServer()
	certshipv1connect.RegisterCertificateServiceHandler(rpcServer, certificate.NewServer(opts...))
	mux := http.NewServeMux()
	connecthttp.Mount(mux, rpcServer)
	server := httptest.NewTestServer(t, mux)
	httpClient := server.Client()
	return certshipv1connect.NewCertificateServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, server.URL)))
}

// setupIsolatedSchemaDB 在 CERTSHIP_TEST_POSTGRES_DSN 指向的库里建独立 schema，
// 并把全局 database client 指向它；测试结束后删除 schema 并恢复。
func setupIsolatedSchemaDB(t *testing.T) *ent.Client {
	t.Helper()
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
	t.Cleanup(func() { _ = admin.Close(context.WithoutCancel(ctx)) })

	schema := fmt.Sprintf("certship_cert_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.WithoutCancel(ctx), "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})

	scopedCfg := cfg.Copy()
	if scopedCfg.RuntimeParams == nil {
		scopedCfg.RuntimeParams = make(map[string]string)
	}
	scopedCfg.RuntimeParams["search_path"] = schema

	sqlDB := stdlib.OpenDB(*scopedCfg)
	t.Cleanup(func() { _ = sqlDB.Close() })

	client := ent.NewClient(ent.Driver(entsql.OpenDB(entdialect.Postgres, sqlDB)))
	t.Cleanup(func() { _ = client.Close() })

	if err = client.Schema.Create(ctx); err != nil {
		t.Fatalf("schema create: %v", err)
	}
	if err = client.AppSettings.Create().SetID(database.AppSettingsID).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	restore := database.SetClientForTest(client)
	t.Cleanup(restore)
	return client
}

func listRequest() *certshipv1.ListCertificatesRequest {
	return &certshipv1.ListCertificatesRequest{
		Limit:              0,
		Cursor:             nil,
		AccountName:        nil,
		Query:              nil,
		IssuesOnly:         nil,
		OwnershipIssues:    nil,
		ExpiringWithinDays: nil,
		Managed:            nil,
		ForceRefresh:       nil,
		Status:             nil,
		BlockedOnly:        nil,
		UnissuedOnly:       nil,
	}
}

func assertCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if connect.CodeOf(err) != want {
		t.Fatalf("got %v, want code %s", err, want)
	}
}

// 参数校验发生在读取云端观测与数据库之前，不需要数据库。
func TestRequestValidation(t *testing.T) {
	t.Parallel()
	client := newClient(t)

	t.Run("list rejects unknown status", func(t *testing.T) {
		t.Parallel()
		req := listRequest()
		req.Status = new("expired")
		_, err := client.ListCertificates(t.Context(), req)
		assertCode(t, err, connect.CodeInvalidArgument)
	})
	t.Run("get requires domain", func(t *testing.T) {
		t.Parallel()
		_, err := client.GetCertificate(t.Context(), &certshipv1.GetCertificateRequest{Domain: "  ", ForceRefresh: nil})
		assertCode(t, err, connect.CodeInvalidArgument)
	})
	t.Run("diagnose requires domain", func(t *testing.T) {
		t.Parallel()
		_, err := client.DiagnoseDomain(t.Context(), &certshipv1.DiagnoseDomainRequest{Domain: ""})
		assertCode(t, err, connect.CodeInvalidArgument)
	})
	t.Run("set managed requires id or domain", func(t *testing.T) {
		t.Parallel()
		_, err := client.SetCertificateManaged(t.Context(), &certshipv1.SetCertificateManagedRequest{Id: "", Managed: true, Domain: nil})
		assertCode(t, err, connect.CodeInvalidArgument)
	})
}

// TestWithDatabase 汇总依赖数据库的用例：database client 是进程级单例，只能在一个顶层测试里切换。
//
// 云端观测来自假阿里云（OSS / CDN / AliDNS / 权威 DNS），经真实的 cloudstate → discovery 流程填充；
// 数据库里只有本地意图与历史记录，历史域名不得出现在列表中。
func TestWithDatabase(t *testing.T) {
	t.Parallel()
	db := setupIsolatedSchemaDB(t)
	if err := db.Domain.Create().SetDomain("history.example.com").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	client := newClient(t, seedFakeAliyun(t, db)...)

	t.Run("cloud inventory", func(t *testing.T) {
		t.Parallel()
		testCloudInventory(t, client)
	})

	t.Run("set managed", func(t *testing.T) {
		t.Parallel()
		testSetCertificateManaged(t, db, client)
	})

	t.Run("list returns only cloud resources", func(t *testing.T) {
		t.Parallel()
		req := listRequest()
		req.ForceRefresh = new(true)
		resp, err := client.ListCertificates(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetTotalCount() != uint64(len(allDomains())) || !resp.GetCoverageComplete() {
			t.Fatalf("unexpected cloud list: %+v", resp)
		}
		for _, item := range resp.GetCertificates() {
			if item.GetDomain() == "history.example.com" {
				t.Fatalf("historical DB resource leaked into cloud list: %+v", item)
			}
		}
	})
	t.Run("get unknown domain", func(t *testing.T) {
		t.Parallel()
		_, err := client.GetCertificate(t.Context(), &certshipv1.GetCertificateRequest{Domain: "history.example.com", ForceRefresh: nil})
		assertCode(t, err, connect.CodeNotFound)
	})
	t.Run("diagnose unknown domain", func(t *testing.T) {
		t.Parallel()
		_, err := client.DiagnoseDomain(t.Context(), &certshipv1.DiagnoseDomainRequest{Domain: "history.example.com"})
		assertCode(t, err, connect.CodeNotFound)
	})
}

// testSetCertificateManaged 验证恢复托管清除阻塞与退避状态，暂停托管保留失败痕迹。
func testSetCertificateManaged(t *testing.T, db *ent.Client, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	ctx := t.Context()
	blocked, err := db.Domain.Create().
		SetDomain("blocked.example.com").
		SetManaged(false).
		SetBlockedReason("dns external").
		SetErrorKind(entdomain.ErrorKindPermanent).
		SetErrorCode("dns_external").
		SetFailedAccount("acct").
		SetRetryCount(3).
		SetNextRetryAt(time.Now().Add(time.Hour)).
		Save(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = client.SetCertificateManaged(ctx, &certshipv1.SetCertificateManagedRequest{Id: "", Managed: true, Domain: new("blocked.example.com")}); err != nil {
		t.Fatal(err)
	}
	got, err := db.Domain.Get(ctx, blocked.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Managed || got.BlockedReason != "" || got.ErrorKind != entdomain.ErrorKindNone || got.ErrorCode != "" ||
		got.FailedAccount != "" || got.RetryCount != 0 || got.NextRetryAt != nil {
		t.Fatalf("resume did not clear blocking state: %+v", got)
	}

	if err = got.Update().SetErrorCode("still_failing").SetRetryCount(2).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = client.SetCertificateManaged(ctx, &certshipv1.SetCertificateManagedRequest{Id: blocked.ID, Managed: false, Domain: nil}); err != nil {
		t.Fatal(err)
	}
	got, err = db.Domain.Get(ctx, blocked.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Managed || got.ErrorCode != "still_failing" || got.RetryCount != 2 {
		t.Fatalf("pause changed retry state: %+v", got)
	}

	_, err = client.SetCertificateManaged(ctx, &certshipv1.SetCertificateManagedRequest{Id: "missing", Managed: true, Domain: nil})
	assertCode(t, err, connect.CodeNotFound)
}
