package server_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	entdialect "entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	pgx "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/protobuf/reflect/protoreflect"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/apidocs"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/renewtask"
	"github.com/solarhell/certship/pkg/model"
	"github.com/solarhell/certship/pkg/module/password"
	"github.com/solarhell/certship/pkg/server"
	"github.com/solarhell/certship/pkg/server/middleware"

	json "encoding/json/v2"
)

func TestEveryRPCIsMountedAndProtected(t *testing.T) {
	handler := server.Setup(nil)
	for _, file := range apidocs.ProtoFiles {
		services := file.Services()
		for i := range services.Len() {
			svc := services.Get(i)
			for j := range svc.Methods().Len() {
				procedure := "/" + string(svc.FullName()) + "/" + string(svc.Methods().Get(j).Name())
				t.Run(procedure, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, procedure, strings.NewReader(`{}`))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Connect-Protocol-Version", "1")
					resp := httptest.NewRecorder()
					handler.ServeHTTP(resp, req)
					if procedure == certshipv1connect.AuthServiceLoginProcedure {
						assertWireError(t, resp, http.StatusBadRequest, "invalid_argument", "用户名和密码不能为空")
					} else {
						assertWireError(t, resp, http.StatusUnauthorized, "unauthenticated", "token 不能为空")
					}
				})
			}
		}
	}
}

func TestEveryRPCIsInPolicy(t *testing.T) {
	for _, file := range apidocs.ProtoFiles {
		services := file.Services()
		for i := range services.Len() {
			svc := services.Get(i)
			for j := range svc.Methods().Len() {
				procedure := "/" + string(svc.FullName()) + "/" + string(svc.Methods().Get(j).Name())
				if _, ok := middleware.LookupPolicy(procedure); !ok {
					t.Fatalf("RPC %s missing from middleware policy registry", procedure)
				}
			}
		}
	}
}

func TestRPCDescriptorsCoverProtoFiles(t *testing.T) {
	var count int
	for _, file := range apidocs.ProtoFiles {
		svcs := file.Services()
		for i := range svcs.Len() {
			count += svcs.Get(i).Methods().Len()
		}
	}
	if got := len(middleware.AllPolicies()); got != count {
		t.Fatalf("policy count=%d, proto method count=%d", got, count)
	}
	_ = protoreflect.FullName("")
}

func TestGeneratedClientsAcrossHTTPProtocols(t *testing.T) {
	httpServer := httptest.NewServer(server.Setup(nil))
	defer httpServer.Close()
	for _, tc := range []struct {
		name string
		opts []connecthttp.Option
	}{
		{"Connect protobuf", nil},
		{"Connect JSON", []connecthttp.Option{connecthttp.WithProtoJSON()}},
		{"gRPC", []connecthttp.Option{connecthttp.WithGRPC()}},
		{"gRPC-Web", []connecthttp.Option{connecthttp.WithGRPCWeb()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := connect.NewClient(connecthttp.NewTransport(httpServer.Client(), httpServer.URL, tc.opts...))
			_, err := certshipv1connect.NewAuthServiceClient(client).Login(t.Context(), &certshipv1.LoginRequest{})
			assertRPCError(t, err, connect.CodeInvalidArgument, "用户名和密码不能为空")
			_, err = certshipv1connect.NewAppSettingsServiceClient(client).GetAppSettings(t.Context(), &certshipv1.GetAppSettingsRequest{})
			assertRPCError(t, err, connect.CodeUnauthenticated, "token 不能为空")
		})
	}
}

func TestLoginEnforcesDefaultRequestLimit(t *testing.T) {
	httpServer := httptest.NewServer(server.Setup(nil))
	defer httpServer.Close()
	client := connect.NewClient(connecthttp.NewTransport(httpServer.Client(), httpServer.URL))
	_, err := certshipv1connect.NewAuthServiceClient(client).Login(t.Context(), &certshipv1.LoginRequest{Username: strings.Repeat("x", 4*1024*1024+1)})
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("oversized request was not rejected: %v", err)
	}
}

func TestCORSPreflightAllowsBrowserAuthentication(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, certshipv1connect.AppSettingsServiceGetAppSettingsProcedure, nil)
	req.Header.Set("Origin", "https://certship.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "authorization,content-type,connect-protocol-version")
	resp := httptest.NewRecorder()
	middleware.CORS().Handler(server.Setup(nil)).ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent || resp.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("preflight was rejected: %d %v", resp.Code, resp.Header())
	}
	allowed := strings.ToLower(resp.Header().Get("Access-Control-Allow-Headers"))
	for _, header := range []string{"authorization", "content-type", "connect-protocol-version"} {
		if !strings.Contains(allowed, header) {
			t.Errorf("preflight did not allow %s: %s", header, allowed)
		}
	}
}

func assertWireError(t *testing.T, resp *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("invalid error response: %d %s: %v", resp.Code, body, err)
	}
	if resp.Code != status || payload.Code != code || payload.Message != message {
		t.Fatalf("got %d %s, want %d %s %q", resp.Code, body, status, code, message)
	}
}

func assertRPCError(t *testing.T, err error, code connect.Code, message string) {
	t.Helper()
	if connect.CodeOf(err) != code || !strings.Contains(err.Error(), message) {
		t.Fatalf("got %v, want %s %q", err, code, message)
	}
}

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

	schema := fmt.Sprintf("certship_e2e_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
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

	if err := client.Schema.Create(ctx); err != nil {
		t.Fatalf("schema create: %v", err)
	}
	restore := database.SetClientForTest(client)
	t.Cleanup(restore)
	return client
}

func TestAgentAPIKeyLifecycleDocsAndAuditE2E(t *testing.T) {
	db := setupIsolatedSchemaDB(t)
	ctx := t.Context()

	// Seed AppSettings + admin user.
	if err := db.AppSettings.Create().
		SetID("default").
		SetJwtSecret("test-jwt-secret-for-e2e-suite-0123456789").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	hash, err := password.Hash("admin-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.User.Create().
		SetUsername("admin").
		SetPasswordHash(hash).
		SetNickname("Admin").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	// Seed a domain & renew task to verify SetCertificateManaged by domain and lightweight ListRenewTasks/GetRenewTask.
	if err := db.Domain.Create().
		SetDomain("e2e.example.com").
		SetManaged(false).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	seededTask, err := db.RenewTask.Create().
		SetDomain("e2e.example.com").
		SetStatus(renewtask.StatusFailed).
		SetErrorCode("oss_cas_permission_denied").
		SetFailedAccount("阿里云 测试").
		SetErrorMessage("You are forbidden to yundun-cert:CreateSSLCertificate").
		SetLog([]model.TaskLogEntry{{Time: time.Now().UTC(), Content: "step 1"}}).
		Save(ctx)
	if err != nil {
		t.Fatal(err)
	}

	httpServer := httptest.NewServer(server.Setup(nil))
	defer httpServer.Close()

	transport := connecthttp.NewTransport(httpServer.Client(), httpServer.URL, connecthttp.WithProtoJSON())
	authClient := certshipv1connect.NewAuthServiceClient(connect.NewClient(transport))
	keyClient := certshipv1connect.NewApiKeyServiceClient(connect.NewClient(transport))
	auditClient := certshipv1connect.NewAuditLogServiceClient(connect.NewClient(transport))
	settingsClient := certshipv1connect.NewAppSettingsServiceClient(connect.NewClient(transport))
	certClient := certshipv1connect.NewCertificateServiceClient(connect.NewClient(transport))
	taskClient := certshipv1connect.NewRenewTaskServiceClient(connect.NewClient(transport))
	cloudClient := certshipv1connect.NewCloudAccountServiceClient(connect.NewClient(transport))

	withHeaders := func(token, reason string) context.Context {
		c, info := connect.NewClientContext(ctx)
		if token != "" {
			info.RequestHeader().Set("Authorization", "Bearer "+token)
		}
		info.RequestHeader().Set("X-Real-IP", "127.0.0.1")
		info.RequestHeader().Set("User-Agent", "CertShip-E2E/1.0")
		if reason != "" {
			info.RequestHeader().Set("X-Audit-Reason", reason)
		}
		return c
	}
	withBearer := func(token, reason string) context.Context {
		return withHeaders(token, reason)
	}

	// 1. Admin logs in.
	loginResp, err := authClient.Login(withHeaders("", ""), &certshipv1.LoginRequest{
		Username: "admin",
		Password: "admin-pass-123",
	})
	if err != nil || loginResp.Token == "" {
		t.Fatalf("admin login failed: %v", err)
	}
	adminToken := loginResp.Token

	// 2. Admin creates an API Key with read + renew scopes.
	exp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	createKeyResp, err := keyClient.CreateApiKey(withBearer(adminToken, ""), &certshipv1.CreateApiKeyRequest{
		Name:         "nightly-agent",
		Description:  "E2E patrol key",
		Scopes:       []string{"read", "renew"},
		NeverExpires: false,
		ExpiresAt:    &exp,
	})
	if err != nil {
		t.Fatalf("CreateApiKey failed: %v", err)
	}
	keyID := createKeyResp.ApiKey.Id
	plainKey := createKeyResp.PlainKey
	if !strings.HasPrefix(plainKey, "cs_") || createKeyResp.ApiKey.Status != "active" {
		t.Fatalf("unexpected key response: %+v", createKeyResp)
	}

	// 3. API Key fetches /llms.txt & /openapi.json: read/renew included, admin/user_only omitted.
	for _, endpoint := range []string{"/llms.txt", "/openapi.json"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+endpoint, nil)
		req.Header.Set("Authorization", "Bearer "+plainKey)
		resp, err := httpServer.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s returned %d: %s", endpoint, resp.StatusCode, body)
		}
		text := string(body)
		if !strings.Contains(text, "/certship.v1.RenewTaskService/CreateRenewTask") {
			t.Fatalf("%s missing allowed CreateRenewTask", endpoint)
		}
		if strings.Contains(text, "/certship.v1.AppSettingsService/UpdateAppSettings") ||
			strings.Contains(text, "/certship.v1.ApiKeyService/CreateApiKey") {
			t.Fatalf("%s leaked unauthorized endpoints", endpoint)
		}
	}

	// 4. API Key reads settings + lightweight tasks + full task + updates managed by domain.
	if _, err := settingsClient.GetAppSettings(withBearer(plainKey, "check settings"), &certshipv1.GetAppSettingsRequest{}); err != nil {
		t.Fatalf("read key GetAppSettings failed: %v", err)
	}
	tasksList, err := taskClient.ListRenewTasks(withBearer(plainKey, ""), &certshipv1.ListRenewTasksRequest{Limit: 10})
	if err != nil || len(tasksList.Tasks) != 1 {
		t.Fatalf("ListRenewTasks failed: %v %+v", err, tasksList)
	}
	if len(tasksList.Tasks[0].Log) != 0 || tasksList.Tasks[0].LogCount != 1 || tasksList.Tasks[0].ErrorCode != "oss_cas_permission_denied" {
		t.Fatalf("expected lightweight task item, got %+v", tasksList.Tasks[0])
	}
	taskDetail, err := taskClient.GetRenewTask(withBearer(plainKey, ""), &certshipv1.GetRenewTaskRequest{Id: seededTask.ID})
	if err != nil || len(taskDetail.Task.Log) != 1 {
		t.Fatalf("GetRenewTask failed: %v %+v", err, taskDetail)
	}
	domainName := "e2e.example.com"
	if _, err := certClient.SetCertificateManaged(withBearer(plainKey, "enable auto renew"), &certshipv1.SetCertificateManagedRequest{
		Domain:  &domainName,
		Managed: true,
	}); err != nil {
		t.Fatalf("SetCertificateManaged by domain failed: %v", err)
	}

	// 5. Scope enforcement: read+renew key cannot call admin or user-only RPCs.
	if _, err := settingsClient.UpdateAppSettings(withBearer(plainKey, ""), &certshipv1.UpdateAppSettingsRequest{
		ScanInterval:    "24h",
		RenewBeforeDays: 30,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for UpdateAppSettings, got %v", err)
	}
	if _, err := keyClient.CreateApiKey(withBearer(plainKey, ""), &certshipv1.CreateApiKeyRequest{
		Name:         "escalation",
		Scopes:       []string{"admin"},
		NeverExpires: true,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for API Key CreateApiKey, got %v", err)
	}

	// 6. Admin grants admin scope -> CreateCloudAccount redacts AccessKeySecret in audit log.
	if _, err := keyClient.UpdateApiKey(withBearer(adminToken, ""), &certshipv1.UpdateApiKeyRequest{
		Id:           keyID,
		Name:         "nightly-agent-v2",
		Scopes:       []string{"read", "renew", "admin"},
		NeverExpires: true,
	}); err != nil {
		t.Fatalf("UpdateApiKey failed: %v", err)
	}
	if _, err := cloudClient.CreateCloudAccount(withBearer(plainKey, "onboard account"), &certshipv1.CreateCloudAccountRequest{
		Name:            "阿里云 Test",
		AccessKeyId:     "LTAI5tMock",
		AccessKeySecret: "TOP-SECRET-KEY-999",
		Enabled:         false,
	}); err != nil {
		t.Fatalf("CreateCloudAccount with admin scope failed: %v", err)
	}

	// 7. Rotate key: old plainKey stops working; new plainKey succeeds.
	rotResp, err := keyClient.RotateApiKey(withBearer(adminToken, ""), &certshipv1.RotateApiKeyRequest{Id: keyID})
	if err != nil {
		t.Fatalf("RotateApiKey failed: %v", err)
	}
	if _, err := settingsClient.GetAppSettings(withBearer(plainKey, ""), &certshipv1.GetAppSettingsRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected old key rejected after rotation, got %v", err)
	}
	if _, err := settingsClient.GetAppSettings(withBearer(rotResp.PlainKey, ""), &certshipv1.GetAppSettingsRequest{}); err != nil {
		t.Fatalf("expected rotated key accepted, got %v", err)
	}

	// 8. Revoke & delete key; ensure revoked cannot be updated/rotated and logs survive deletion.
	if _, err := keyClient.RevokeApiKey(withBearer(adminToken, ""), &certshipv1.RevokeApiKeyRequest{Id: keyID}); err != nil {
		t.Fatalf("RevokeApiKey failed: %v", err)
	}
	if _, err := keyClient.UpdateApiKey(withBearer(adminToken, ""), &certshipv1.UpdateApiKeyRequest{
		Id:           keyID,
		Name:         "revive",
		Scopes:       []string{"read"},
		NeverExpires: true,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition reviving revoked key, got %v", err)
	}
	if _, err := keyClient.DeleteApiKey(withBearer(adminToken, ""), &certshipv1.DeleteApiKeyRequest{Id: keyID}); err != nil {
		t.Fatalf("DeleteApiKey failed: %v", err)
	}

	// 9. Verify audit logs recorded API key + user writes, secret redaction, reason, and survived key deletion.
	auditResp, err := auditClient.ListAuditLogs(withBearer(adminToken, ""), &certshipv1.ListAuditLogsRequest{
		Limit: 100,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs failed: %v", err)
	}
	var sawAPIRead, sawDenied, sawSecretRedacted, sawUserWrite bool
	for _, entry := range auditResp.Logs {
		if strings.Contains(entry.RequestSummary, "TOP-SECRET-KEY-999") {
			t.Fatalf("plaintext cloud secret leaked in audit log: %+v", entry)
		}
		if entry.Action == "GetAppSettings" && entry.ActorType == "api_key" && entry.StatusCode == "ok" {
			sawAPIRead = true
		}
		if entry.Action == "UpdateAppSettings" && entry.StatusCode == "permission_denied" {
			sawDenied = true
		}
		if entry.Action == "CreateCloudAccount" && strings.Contains(entry.RequestSummary, "[REDACTED]") && entry.Reason == "onboard account" {
			sawSecretRedacted = true
		}
		if entry.Action == "CreateApiKey" && entry.ActorType == "user" && entry.IsWrite {
			sawUserWrite = true
		}
	}
	if !sawAPIRead || !sawDenied || !sawSecretRedacted || !sawUserWrite {
		t.Fatalf("missing audit assertions: read=%v denied=%v redacted=%v userWrite=%v", sawAPIRead, sawDenied, sawSecretRedacted, sawUserWrite)
	}
}
