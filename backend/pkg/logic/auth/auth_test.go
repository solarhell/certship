package auth_test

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
	"connectrpc.com/connect/v2/connectinprocess"
	entdialect "entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	pgx "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/authtoken"
	"github.com/solarhell/certship/pkg/logic/auth"
	"github.com/solarhell/certship/pkg/module/password"
)

const (
	testUsername = "admin"
	testPassword = "admin-pass-123"
	testUA       = "CertShip migration test"
)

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

	schema := fmt.Sprintf("certship_auth_%d_%d", os.Getpid(), time.Now().UnixNano())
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
	restore := database.SetClientForTest(client)
	t.Cleanup(restore)
	return client
}

func seedLoginFixtures(t *testing.T, db *ent.Client) {
	t.Helper()
	ctx := t.Context()
	if err := db.AppSettings.Create().
		SetID(database.AppSettingsID).
		SetJwtSecret("test-jwt-secret-for-auth-suite-0123456789").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	hash, err := password.Hash(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.User.Create().
		SetUsername(testUsername).
		SetPasswordHash(hash).
		SetNickname("Admin").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
}

func loginRequest() *certshipv1.LoginRequest {
	return &certshipv1.LoginRequest{Username: testUsername, Password: testPassword}
}

// tokenRecord 取出 Login 为 token 写入的会话记录。
func tokenRecord(t *testing.T, db *ent.Client, token string) *ent.AuthToken {
	t.Helper()
	record, err := db.AuthToken.Query().Where(authtoken.TokenEQ(token)).Only(t.Context())
	if err != nil {
		t.Fatalf("auth_token for issued token: %v", err)
	}
	return record
}

// TestLoginRecordsSource 经 Login RPC 的 Connect HTTP 与进程内入口登录，
// 断言 auth_token 里记录的登录 User-Agent 与来源 IP（X-Real-IP 优先，其次 X-Forwarded-For）。
func TestLoginRecordsSource(t *testing.T) {
	t.Parallel()
	db := setupIsolatedSchemaDB(t)
	seedLoginFixtures(t, db)

	rpcServer := connect.NewServer()
	certshipv1connect.RegisterAuthServiceHandler(rpcServer, auth.NewServer())
	handler := http.NewServeMux()
	connecthttp.Mount(handler, rpcServer)
	server := httptest.NewTestServer(t, handler)
	httpClient := server.Client()
	transports := []struct {
		name      string
		transport connect.Transport
	}{
		{"HTTP", connecthttp.NewTransport(httpClient, server.URL)},
		{"in process", connectinprocess.New(rpcServer)},
	}
	cases := []loginSourceCase{
		{"real IP preferred", "192.0.2.1", "198.51.100.2", "192.0.2.1"},
		{"forwarded fallback", "", "198.51.100.2, 192.0.2.2", "198.51.100.2, 192.0.2.2"},
	}
	for _, transport := range transports {
		for _, tc := range cases {
			t.Run(transport.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				checkLoginSource(t, db, transport.transport, tc)
			})
		}
	}

	// 生产上 Caddy（reverse_proxy ... header_up X-Real-IP {remote_host}）总会补上 X-Real-IP，
	// 下面两种取不到来源 IP 的情形只会在本地直连时出现：auth_token 的 login_ip 非空约束
	// 让登录以 Internal 失败，且库里不留下来源为空的会话记录。
	t.Run("rejected without X-Real-IP and X-Forwarded-For", func(t *testing.T) {
		t.Parallel()
		ctx, info := connect.NewClientContext(t.Context())
		info.RequestHeader().Set("User-Agent", testUA)
		client := certshipv1connect.NewAuthServiceClient(connect.NewClient(transports[0].transport))
		_, err := client.Login(ctx, loginRequest())
		assertLoginRejected(t, db, err)
	})
	t.Run("rejected without RPC call context", func(t *testing.T) {
		t.Parallel()
		_, err := auth.NewServer().Login(t.Context(), loginRequest())
		assertLoginRejected(t, db, err)
	})
}

type loginSourceCase struct {
	name, realIP, forwarded, wantIP string
}

// checkLoginSource 带指定来源头登录，并核对 auth_token 里记录的来源。
func checkLoginSource(t *testing.T, db *ent.Client, transport connect.Transport, tc loginSourceCase) {
	t.Helper()
	ctx, info := connect.NewClientContext(t.Context())
	info.RequestHeader().Set("User-Agent", testUA)
	info.RequestHeader().Set("X-Real-IP", tc.realIP)
	info.RequestHeader().Set("X-Forwarded-For", tc.forwarded)
	client := certshipv1connect.NewAuthServiceClient(connect.NewClient(transport))
	resp, err := client.Login(ctx, loginRequest())
	if err != nil {
		t.Fatal(err)
	}
	record := tokenRecord(t, db, resp.GetToken())
	if record.LoginUserAgent != testUA || record.LoginIP != tc.wantIP {
		t.Fatalf("login source = %q / %q, want %q / %q", record.LoginUserAgent, record.LoginIP, testUA, tc.wantIP)
	}
	if record.LastActiveUserAgent != testUA || record.LastActiveIP != tc.wantIP {
		t.Fatalf("last active source = %q / %q, want %q / %q", record.LastActiveUserAgent, record.LastActiveIP, testUA, tc.wantIP)
	}
}

// assertLoginRejected 断言缺少来源信息的登录以 Internal 失败，且库里没有空来源的会话记录。
func assertLoginRejected(t *testing.T, db *ent.Client, err error) {
	t.Helper()
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("login without source = %v, want internal error", err)
	}
	n, countErr := db.AuthToken.Query().Where(authtoken.Or(authtoken.LoginIPEQ(""), authtoken.LoginUserAgentEQ(""))).Count(t.Context())
	if countErr != nil {
		t.Fatal(countErr)
	}
	if n != 0 {
		t.Fatalf("found %d auth_token rows with empty login source", n)
	}
}
