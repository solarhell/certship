package server_test

import (
	"context"
	json "encoding/json/v2"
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
)

func TestEveryRPCIsMountedAndProtected(t *testing.T) {
	t.Parallel()
	handler := server.Setup(nil)
	for _, procedure := range allProcedures() {
		t.Run(procedure, func(t *testing.T) {
			t.Parallel()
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

// allProcedures 列出 proto 中声明的全部 RPC 路径。
func allProcedures() []string {
	var out []string
	for _, file := range apidocs.ProtoFiles() {
		services := file.Services()
		for i := range services.Len() {
			svc := services.Get(i)
			for j := range svc.Methods().Len() {
				out = append(out, "/"+string(svc.FullName())+"/"+string(svc.Methods().Get(j).Name()))
			}
		}
	}
	return out
}

func TestEveryRPCIsInPolicy(t *testing.T) {
	t.Parallel()
	for _, procedure := range allProcedures() {
		if _, ok := middleware.LookupPolicy(procedure); !ok {
			t.Fatalf("RPC %s missing from middleware policy registry", procedure)
		}
	}
	if _, ok := middleware.LookupPolicy("/certship.v1.Nope/Missing"); ok {
		t.Fatal("unknown procedure must not have a policy")
	}
}

func TestRPCDescriptorsCoverProtoFiles(t *testing.T) {
	t.Parallel()
	if got, want := len(middleware.AllPolicies()), len(allProcedures()); got != want {
		t.Fatalf("policy count=%d, proto method count=%d", got, want)
	}
}

// newTestServer 启动内存网络上的 API 测试服务器，返回其客户端与基础 URL。
// URL 要在第一次调用 Client 之后才会填上。
func newTestServer(t *testing.T) (*http.Client, string) {
	t.Helper()
	srv := httptest.NewTestServer(t, server.Setup(nil))
	srv.EnableHTTP2 = true
	c := srv.Client()
	return c, srv.URL
}

func TestGeneratedClientsAcrossHTTPProtocols(t *testing.T) {
	t.Parallel()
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
			t.Parallel()
			httpClient, baseURL := newTestServer(t)
			client := connect.NewClient(connecthttp.NewTransport(httpClient, baseURL, tc.opts...))
			_, err := certshipv1connect.NewAuthServiceClient(client).Login(t.Context(), &certshipv1.LoginRequest{Username: "", Password: ""})
			assertRPCError(t, err, connect.CodeInvalidArgument, "用户名和密码不能为空")
			_, err = certshipv1connect.NewAppSettingsServiceClient(client).GetAppSettings(t.Context(), &certshipv1.GetAppSettingsRequest{})
			assertRPCError(t, err, connect.CodeUnauthenticated, "token 不能为空")
		})
	}
}

func TestLoginEnforcesDefaultRequestLimit(t *testing.T) {
	t.Parallel()
	httpClient, baseURL := newTestServer(t)
	client := connect.NewClient(connecthttp.NewTransport(httpClient, baseURL))
	_, err := certshipv1connect.NewAuthServiceClient(client).Login(t.Context(), &certshipv1.LoginRequest{Username: strings.Repeat("x", 4*1024*1024+1), Password: ""})
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("oversized request was not rejected: %v", err)
	}
}

func TestCORSPreflightAllowsBrowserAuthentication(t *testing.T) {
	t.Parallel()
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
	if unmarshalErr := json.Unmarshal(body, &payload); unmarshalErr != nil {
		t.Fatalf("invalid error response: %d %s: %v", resp.Code, body, unmarshalErr)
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
	if _, execErr := admin.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); execErr != nil {
		t.Fatal(execErr)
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

// e2eEnv 是 Agent API Key 全流程测试共享的客户端与凭据。
type e2eEnv struct {
	ctx            context.Context
	httpClient     *http.Client
	baseURL        string
	authClient     certshipv1connect.AuthServiceClient
	keyClient      certshipv1connect.ApiKeyServiceClient
	auditClient    certshipv1connect.AuditLogServiceClient
	settingsClient certshipv1connect.AppSettingsServiceClient
	certClient     certshipv1connect.CertificateServiceClient
	taskClient     certshipv1connect.RenewTaskServiceClient
	cloudClient    certshipv1connect.CloudAccountServiceClient
	adminToken     string
	keyID          string
	plainKey       string
}

// withBearer 返回带认证头、来源与可选审计原因的客户端上下文。
func (e *e2eEnv) withBearer(token, reason string) context.Context {
	c, info := connect.NewClientContext(e.ctx)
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

// seedE2EData 写入全局配置、管理员、一个暂停托管的域名和一条失败任务，返回该任务。
func seedE2EData(t *testing.T, db *ent.Client) *ent.RenewTask {
	t.Helper()
	ctx := t.Context()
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
	if err = db.User.Create().
		SetUsername("admin").
		SetPasswordHash(hash).
		SetNickname("Admin").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	// Seed a domain & renew task to verify SetCertificateManaged by domain and lightweight ListRenewTasks/GetRenewTask.
	if err = db.Domain.Create().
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
	return seededTask
}

func newE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	httpClient, baseURL := newTestServer(t)
	transport := connecthttp.NewTransport(httpClient, baseURL, connecthttp.WithProtoJSON())
	return &e2eEnv{
		ctx:            t.Context(),
		httpClient:     httpClient,
		baseURL:        baseURL,
		authClient:     certshipv1connect.NewAuthServiceClient(connect.NewClient(transport)),
		keyClient:      certshipv1connect.NewApiKeyServiceClient(connect.NewClient(transport)),
		auditClient:    certshipv1connect.NewAuditLogServiceClient(connect.NewClient(transport)),
		settingsClient: certshipv1connect.NewAppSettingsServiceClient(connect.NewClient(transport)),
		certClient:     certshipv1connect.NewCertificateServiceClient(connect.NewClient(transport)),
		taskClient:     certshipv1connect.NewRenewTaskServiceClient(connect.NewClient(transport)),
		cloudClient:    certshipv1connect.NewCloudAccountServiceClient(connect.NewClient(transport)),
		adminToken:     "",
		keyID:          "",
		plainKey:       "",
	}
}

//nolint:paralleltest // 经 database.SetClientForTest 替换进程级数据库单例，不能与同包其他测试并行
func TestAgentAPIKeyLifecycleDocsAndAuditE2E(t *testing.T) {
	db := setupIsolatedSchemaDB(t)
	seededTask := seedE2EData(t, db)
	env := newE2EEnv(t)

	env.loginAndCreateKey(t)
	env.checkScopedDocs(t)
	env.readWithKey(t, seededTask.ID)
	env.checkScopeEnforcement(t)
	env.grantAdminAndCreateAccount(t)
	env.rotateKey(t)
	env.revokeAndDeleteKey(t)
	env.checkAuditLogs(t)
}

// 1-2. Admin logs in and creates an API Key with read + renew scopes.
func (e *e2eEnv) loginAndCreateKey(t *testing.T) {
	t.Helper()
	loginResp, err := e.authClient.Login(e.withBearer("", ""), &certshipv1.LoginRequest{
		Username: "admin",
		Password: "admin-pass-123",
	})
	if err != nil || loginResp.GetToken() == "" {
		t.Fatalf("admin login failed: %v", err)
	}
	e.adminToken = loginResp.GetToken()

	exp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	createKeyResp, err := e.keyClient.CreateApiKey(e.withBearer(e.adminToken, ""), &certshipv1.CreateApiKeyRequest{
		Name:         "nightly-agent",
		Description:  "E2E patrol key",
		Scopes:       []string{"read", "renew"},
		NeverExpires: false,
		ExpiresAt:    &exp,
	})
	if err != nil {
		t.Fatalf("CreateApiKey failed: %v", err)
	}
	e.keyID = createKeyResp.GetApiKey().GetId()
	e.plainKey = createKeyResp.GetPlainKey()
	if !strings.HasPrefix(e.plainKey, "cs_") || createKeyResp.GetApiKey().GetStatus() != "active" {
		t.Fatalf("unexpected key response: %+v", createKeyResp)
	}
}

// 3. API Key fetches /llms.txt & /openapi.json: read/renew included, admin/user_only omitted.
func (e *e2eEnv) checkScopedDocs(t *testing.T) {
	t.Helper()
	for _, endpoint := range []string{"/llms.txt", "/openapi.json"} {
		req, err := http.NewRequestWithContext(e.ctx, http.MethodGet, e.baseURL+endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+e.plainKey)
		resp, err := e.httpClient.Do(req)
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
}

// 4. API Key reads settings + lightweight tasks + full task + updates managed by domain.
func (e *e2eEnv) readWithKey(t *testing.T, seededTaskID string) {
	t.Helper()
	if _, err := e.settingsClient.GetAppSettings(e.withBearer(e.plainKey, "check settings"), &certshipv1.GetAppSettingsRequest{}); err != nil {
		t.Fatalf("read key GetAppSettings failed: %v", err)
	}
	tasksList, err := e.taskClient.ListRenewTasks(e.withBearer(e.plainKey, ""), &certshipv1.ListRenewTasksRequest{
		Limit:       10,
		Cursor:      nil,
		Domain:      nil,
		Status:      nil,
		Since:       nil,
		IncludeLogs: nil,
	})
	if err != nil || len(tasksList.GetTasks()) != 1 {
		t.Fatalf("ListRenewTasks failed: %v %+v", err, tasksList)
	}
	first := tasksList.GetTasks()[0]
	if len(first.GetLog()) != 0 || first.GetLogCount() != 1 || first.GetErrorCode() != "oss_cas_permission_denied" {
		t.Fatalf("expected lightweight task item, got %+v", first)
	}
	taskDetail, err := e.taskClient.GetRenewTask(e.withBearer(e.plainKey, ""), &certshipv1.GetRenewTaskRequest{Id: seededTaskID})
	if err != nil || len(taskDetail.GetTask().GetLog()) != 1 {
		t.Fatalf("GetRenewTask failed: %v %+v", err, taskDetail)
	}
	domainName := "e2e.example.com"
	if _, err = e.certClient.SetCertificateManaged(e.withBearer(e.plainKey, "enable auto renew"), &certshipv1.SetCertificateManagedRequest{
		Id:      "",
		Domain:  &domainName,
		Managed: true,
	}); err != nil {
		t.Fatalf("SetCertificateManaged by domain failed: %v", err)
	}
}

// 5. Scope enforcement: read+renew key cannot call admin or user-only RPCs.
func (e *e2eEnv) checkScopeEnforcement(t *testing.T) {
	t.Helper()
	if _, err := e.settingsClient.UpdateAppSettings(e.withBearer(e.plainKey, ""), &certshipv1.UpdateAppSettingsRequest{
		ScanInterval: "24h",
		DnsResolvers: "",
		AcmeProfile:  "",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for UpdateAppSettings, got %v", err)
	}
	if _, err := e.keyClient.CreateApiKey(e.withBearer(e.plainKey, ""), &certshipv1.CreateApiKeyRequest{
		Name:         "escalation",
		Description:  "",
		Scopes:       []string{"admin"},
		NeverExpires: true,
		ExpiresAt:    nil,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for API Key CreateApiKey, got %v", err)
	}
}

// 6. Admin grants admin scope -> CreateCloudAccount redacts AccessKeySecret in audit log.
func (e *e2eEnv) grantAdminAndCreateAccount(t *testing.T) {
	t.Helper()
	if _, err := e.keyClient.UpdateApiKey(e.withBearer(e.adminToken, ""), &certshipv1.UpdateApiKeyRequest{
		Id:           e.keyID,
		Name:         "nightly-agent-v2",
		Description:  "",
		Scopes:       []string{"read", "renew", "admin"},
		NeverExpires: true,
		ExpiresAt:    nil,
	}); err != nil {
		t.Fatalf("UpdateApiKey failed: %v", err)
	}
	if _, err := e.cloudClient.CreateCloudAccount(e.withBearer(e.plainKey, "onboard account"), &certshipv1.CreateCloudAccountRequest{
		Name:            "阿里云 Test",
		AccessKeyId:     "LTAI5tMock",
		AccessKeySecret: "TOP-SECRET-KEY-999",
		Enabled:         false,
		FcRegions:       nil,
	}); err != nil {
		t.Fatalf("CreateCloudAccount with admin scope failed: %v", err)
	}
}

// 7. Rotate key: old plainKey stops working; new plainKey succeeds.
func (e *e2eEnv) rotateKey(t *testing.T) {
	t.Helper()
	rotResp, err := e.keyClient.RotateApiKey(e.withBearer(e.adminToken, ""), &certshipv1.RotateApiKeyRequest{Id: e.keyID})
	if err != nil {
		t.Fatalf("RotateApiKey failed: %v", err)
	}
	if _, err = e.settingsClient.GetAppSettings(e.withBearer(e.plainKey, ""), &certshipv1.GetAppSettingsRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected old key rejected after rotation, got %v", err)
	}
	if _, err = e.settingsClient.GetAppSettings(e.withBearer(rotResp.GetPlainKey(), ""), &certshipv1.GetAppSettingsRequest{}); err != nil {
		t.Fatalf("expected rotated key accepted, got %v", err)
	}
}

// 8. Revoke & delete key; ensure revoked cannot be updated/rotated and logs survive deletion.
func (e *e2eEnv) revokeAndDeleteKey(t *testing.T) {
	t.Helper()
	if _, err := e.keyClient.RevokeApiKey(e.withBearer(e.adminToken, ""), &certshipv1.RevokeApiKeyRequest{Id: e.keyID}); err != nil {
		t.Fatalf("RevokeApiKey failed: %v", err)
	}
	if _, err := e.keyClient.UpdateApiKey(e.withBearer(e.adminToken, ""), &certshipv1.UpdateApiKeyRequest{
		Id:           e.keyID,
		Name:         "revive",
		Description:  "",
		Scopes:       []string{"read"},
		NeverExpires: true,
		ExpiresAt:    nil,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition reviving revoked key, got %v", err)
	}
	if _, err := e.keyClient.DeleteApiKey(e.withBearer(e.adminToken, ""), &certshipv1.DeleteApiKeyRequest{Id: e.keyID}); err != nil {
		t.Fatalf("DeleteApiKey failed: %v", err)
	}
}

// 9. Verify audit logs recorded API key + user writes, secret redaction, reason, and survived key deletion.
func (e *e2eEnv) checkAuditLogs(t *testing.T) {
	t.Helper()
	auditResp, err := e.auditClient.ListAuditLogs(e.withBearer(e.adminToken, ""), &certshipv1.ListAuditLogsRequest{
		Limit:        100,
		Cursor:       nil,
		ActorType:    nil,
		ApiKeyId:     nil,
		WritesOnly:   nil,
		FailuresOnly: nil,
		Action:       nil,
		Resource:     nil,
		Since:        nil,
		Until:        nil,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs failed: %v", err)
	}
	seen := map[string]bool{}
	for _, entry := range auditResp.GetLogs() {
		if strings.Contains(entry.GetRequestSummary(), "TOP-SECRET-KEY-999") {
			t.Fatalf("plaintext cloud secret leaked in audit log: %+v", entry)
		}
		if label := auditLabel(entry); label != "" {
			seen[label] = true
		}
	}
	for _, want := range []string{"api_read", "denied", "redacted", "user_write"} {
		if !seen[want] {
			t.Fatalf("missing audit assertion %q, saw %v", want, seen)
		}
	}
}

// auditLabel 把关心的审计记录归类，其余返回空串。
func auditLabel(entry *certshipv1.AuditLogItem) string {
	switch {
	case entry.GetAction() == "GetAppSettings" && entry.GetActorType() == "api_key" && entry.GetStatusCode() == "ok":
		return "api_read"
	case entry.GetAction() == "UpdateAppSettings" && entry.GetStatusCode() == "permission_denied":
		return "denied"
	case entry.GetAction() == "CreateCloudAccount" && strings.Contains(entry.GetRequestSummary(), "[REDACTED]") && entry.GetReason() == "onboard account":
		return "redacted"
	case entry.GetAction() == "CreateApiKey" && entry.GetActorType() == "user" && entry.GetIsWrite():
		return "user_write"
	default:
		return ""
	}
}
