package apidocs_test

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/solarhell/certship/pkg/apidocs"
	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/ent"
	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	"github.com/solarhell/certship/pkg/module/apikey"
	"github.com/solarhell/certship/pkg/server/middleware"
)

func TestHealthzAndDocsRequireAuth(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	apidocs.Register(mux)

	healthReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthResp := httptest.NewRecorder()
	mux.ServeHTTP(healthResp, healthReq)
	if healthResp.Code != http.StatusOK || !strings.Contains(healthResp.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /healthz response: %d %s", healthResp.Code, healthResp.Body.String())
	}

	for _, path := range []string{"/llms.txt", "/openapi.json"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		resp := httptest.NewRecorder()
		mux.ServeHTTP(resp, req)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("%s without auth returned %d, want 401", path, resp.Code)
		}
	}
}

// readOnlyKeyContext 返回只有 read 权限的 API Key 调用上下文。
func readOnlyKeyContext() ctxadmin.AuthContext {
	return ctxadmin.AuthContext{
		ActorType: ctxadmin.ActorTypeAPIKey,
		Token:     "",
		UserID:    "",
		User:      nil,
		APIKeyID:  "key-1",
		APIKey: &ent.APIKey{
			ID:           "key-1",
			Name:         "readonly-agent",
			Description:  "",
			KeyPrefix:    "cs_test1234",
			KeyHash:      "",
			Scopes:       []string{apikey.ScopeRead},
			NeverExpires: true,
			ExpiresAt:    nil,
			Status:       entapikey.StatusActive,
			RevokedAt:    nil,
			LastUsedAt:   nil,
			LastUsedIP:   "",
			UseCount:     0,
			CreatedBy:    "admin",
			CreatedAt:    time.Time{},
			UpdatedAt:    time.Time{},
		},
		Scopes: map[string]bool{apikey.ScopeRead: true},
	}
}

// visiblePolicies 按 /llms.txt 与 /openapi.json 的规则筛出调用方可见的 RPC：非匿名且权限满足。
func visiblePolicies(authCtx ctxadmin.AuthContext) []middleware.ProcedurePolicy {
	var out []middleware.ProcedurePolicy
	for _, p := range middleware.AllPolicies() {
		if p.Access != middleware.AccessAnonymous && middleware.Allowed(authCtx, p.Access) {
			out = append(out, p)
		}
	}
	return out
}

func TestDocsFilteredByAPIKeyScope(t *testing.T) {
	t.Parallel()
	readCtx := readOnlyKeyContext()
	allowed := visiblePolicies(readCtx)
	req := httptest.NewRequest(http.MethodGet, "https://api-certship.wolotec.cn/llms.txt", nil)
	md := apidocs.RenderMarkdown(req, readCtx, allowed)

	if !strings.Contains(md, "/certship.v1.CertificateService/DiagnoseDomain") {
		t.Fatalf("read-only /llms.txt missing DiagnoseDomain:\n%s", md)
	}
	if strings.Contains(md, "/certship.v1.RenewTaskService/CreateRenewTask") {
		t.Fatalf("read-only /llms.txt leaked renew endpoint CreateRenewTask")
	}
	if strings.Contains(md, "/certship.v1.ApiKeyService/CreateApiKey") {
		t.Fatalf("API Key /llms.txt leaked user-only endpoint CreateApiKey")
	}
	if !strings.Contains(md, "API Key `readonly-agent` (`cs_test1234...`)") || !strings.Contains(md, "never expires") {
		t.Fatalf("/llms.txt missing caller identity:\n%s", md)
	}

	specBytes, err := apidocs.BuildOpenAPI("https://api-certship.wolotec.cn", allowed)
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if unmarshalErr := json.Unmarshal(specBytes, &spec); unmarshalErr != nil {
		t.Fatalf("invalid openapi JSON: %v", unmarshalErr)
	}
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("missing paths object in openapi JSON")
	}
	if _, hasDiag := paths["/certship.v1.CertificateService/DiagnoseDomain"]; !hasDiag {
		t.Fatalf("openapi paths missing DiagnoseDomain")
	}
	if _, hasCreateRenew := paths["/certship.v1.RenewTaskService/CreateRenewTask"]; hasCreateRenew {
		t.Fatalf("read-only openapi paths leaked CreateRenewTask")
	}
}

func TestRenderMarkdownWithoutAllowedEndpoints(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/llms.txt", nil)
	md := apidocs.RenderMarkdown(req, readOnlyKeyContext(), nil)
	if !strings.Contains(md, "_No RPC endpoints are permitted for this credential._") {
		t.Fatalf("empty allow-list not reported:\n%s", md)
	}
	if !strings.Contains(md, "`http://localhost:8080`") {
		t.Fatalf("local plain-HTTP base URL not detected:\n%s", md)
	}
}
