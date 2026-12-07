package apidocs

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/module/apikey"
)

func TestHealthzAndDocsRequireAuth(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux)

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

func TestDocsFilteredByAPIKeyScope(t *testing.T) {
	readCtx := ctxadmin.AuthContext{
		ActorType: ctxadmin.ActorTypeAPIKey,
		APIKeyID:  "key-1",
		APIKey: &ent.ApiKey{
			ID:           "key-1",
			Name:         "readonly-agent",
			KeyPrefix:    "cs_test1234",
			Scopes:       []string{apikey.ScopeRead},
			NeverExpires: true,
		},
		Scopes: map[string]bool{apikey.ScopeRead: true},
	}

	allowed := allowedPolicies(readCtx)
	req := httptest.NewRequest(http.MethodGet, "https://api-certship.wolotec.cn/llms.txt", nil)
	md := RenderMarkdown(req, readCtx, allowed)

	if !strings.Contains(md, "/certship.v1.CertificateService/DiagnoseDomain") {
		t.Fatalf("read-only /llms.txt missing DiagnoseDomain:\n%s", md)
	}
	if strings.Contains(md, "/certship.v1.RenewTaskService/CreateRenewTask") {
		t.Fatalf("read-only /llms.txt leaked renew endpoint CreateRenewTask")
	}
	if strings.Contains(md, "/certship.v1.ApiKeyService/CreateApiKey") {
		t.Fatalf("API Key /llms.txt leaked user-only endpoint CreateApiKey")
	}

	specBytes, err := BuildOpenAPI("https://api-certship.wolotec.cn", allowed)
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(specBytes, &spec); err != nil {
		t.Fatalf("invalid openapi JSON: %v", err)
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
