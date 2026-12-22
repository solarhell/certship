// Package apidocs serves authenticated, scope-filtered API documentation (/llms.txt and /openapi.json) for external Agents.
package apidocs

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/solarhell/certship/internal/version"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/audit"
	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
	"github.com/solarhell/certship/pkg/module/apikey"
	"github.com/solarhell/certship/pkg/server/middleware"
)

// ProtoFiles lists every protobuf file descriptor exposed by CertShip RPC services.
func ProtoFiles() []protoreflect.FileDescriptor {
	return []protoreflect.FileDescriptor{
		certshipv1.File_certship_v1_auth_proto,
		certshipv1.File_certship_v1_api_key_proto,
		certshipv1.File_certship_v1_audit_log_proto,
		certshipv1.File_certship_v1_app_settings_proto,
		certshipv1.File_certship_v1_certificate_proto,
		certshipv1.File_certship_v1_cloud_account_proto,
		certshipv1.File_certship_v1_notification_channel_proto,
		certshipv1.File_certship_v1_renew_task_proto,
		certshipv1.File_certship_v1_system_proto,
	}
}

// OpenAPI 文档与错误响应里反复出现的 JSON 键和值。
const (
	keyCode        = "code"
	keyMessage     = "message"
	keyType        = "type"
	keyFormat      = "format"
	keyDescription = "description"
	keyContent     = "content"
	keyRef         = "$ref"
	keySchema      = "schema"
	mimeJSON       = "application/json"
	typeObject     = "object"
	typeString     = "string"
)

// Register mounts /healthz, /llms.txt, and /openapi.json onto mux.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/llms.txt", handleLLMsTxt)
	mux.HandleFunc("/openapi.json", handleOpenAPI)
}

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "invalid_argument", "仅支持 GET/HEAD 请求")
		return
	}
	v := version.Get()
	payload, _ := json.Marshal(map[string]any{
		"status":    "ok",
		"version":   v.GitTag,
		"gitCommit": v.GitCommit,
		"buildDate": v.BuildDate,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "invalid_argument", "仅支持 GET 请求")
		return
	}
	started := time.Now()
	authCtx, ok := authenticateHTTP(w, r, started.UTC())
	if !ok {
		return
	}
	allowed := allowedPolicies(authCtx)
	doc := RenderMarkdown(r, authCtx, allowed)
	if authCtx.IsAPIKey() {
		recordDocAudit(r.Context(), authCtx, r, "GET /llms.txt", "GetDocsMarkdown", time.Since(started))
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(doc))
}

func handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "invalid_argument", "仅支持 GET 请求")
		return
	}
	started := time.Now()
	authCtx, ok := authenticateHTTP(w, r, started.UTC())
	if !ok {
		return
	}
	allowed := allowedPolicies(authCtx)
	spec, err := BuildOpenAPI(baseURLFromRequest(r), allowed)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "生成 OpenAPI 失败")
		return
	}
	if authCtx.IsAPIKey() {
		recordDocAudit(r.Context(), authCtx, r, "GET /openapi.json", "GetDocsOpenAPI", time.Since(started))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(spec)
}

func authenticateHTTP(w http.ResponseWriter, r *http.Request, now time.Time) (ctxadmin.AuthContext, bool) {
	clientIP := middleware.ClientIP(r.Header)
	authCtx, err := middleware.AuthenticateToken(r.Context(), r.Header.Get("Authorization"), clientIP, now)
	if err == nil {
		return authCtx, true
	}
	code := connect.CodeOf(err)
	httpStatus := http.StatusUnauthorized
	if code == connect.CodeInternal {
		httpStatus = http.StatusInternalServerError
	}
	msg := err.Error()
	if ce, ok := errors.AsType[*connect.Error](err); ok {
		msg = ce.Message()
	}
	writeJSONError(w, httpStatus, code.String(), msg)
	return ctxadmin.AuthContext{}, false
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	payload, _ := json.Marshal(map[string]string{
		keyCode:    code,
		keyMessage: message,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func recordDocAudit(ctx context.Context, authCtx ctxadmin.AuthContext, r *http.Request, method, action string, elapsed time.Duration) {
	audit.Record(ctx, audit.Entry{
		ActorType:      apiauditlog.ActorTypeAPIKey,
		ActorID:        authCtx.ActorID(),
		ActorName:      authCtx.ActorName(),
		KeyPrefix:      authCtx.KeyPrefix(),
		Method:         method,
		Action:         action,
		IsWrite:        false,
		Resource:       "",
		RequestSummary: "{}",
		Reason:         strings.TrimSpace(r.Header.Get("X-Audit-Reason")),
		StatusCode:     "ok",
		ErrorMessage:   "",
		DurationMs:     elapsed.Milliseconds(),
		ClientIP:       middleware.ClientIP(r.Header),
		UserAgent:      r.Header.Get("User-Agent"),
	})
}

func allowedPolicies(authCtx ctxadmin.AuthContext) []middleware.ProcedurePolicy {
	all := middleware.AllPolicies()
	out := make([]middleware.ProcedurePolicy, 0, len(all))
	for _, p := range all {
		if p.Access == middleware.AccessAnonymous {
			continue
		}
		if middleware.Allowed(authCtx, p.Access) {
			out = append(out, p)
		}
	}
	return out
}

func baseURLFromRequest(r *http.Request) string {
	scheme := "https"
	if r != nil {
		if xfProto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xfProto != "" {
			scheme = xfProto
		} else if r.TLS == nil && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost")) {
			scheme = "http"
		}
		if r.Host != "" {
			return scheme + "://" + r.Host
		}
	}
	return "https://api-certship.wolotec.cn"
}

// RenderMarkdown produces an Agent-focused Markdown manual scoped to caller permissions.
func RenderMarkdown(r *http.Request, authCtx ctxadmin.AuthContext, allowed []middleware.ProcedurePolicy) string {
	baseURL := baseURLFromRequest(r)
	var b strings.Builder

	b.WriteString("# CertShip Agent API Reference\n\n")
	b.WriteString("CertShip uses Connect RPC over HTTPS JSON (`POST <base_url>/<procedure>`).\n\n")

	writeIdentity(&b, authCtx, baseURL)
	writeConventions(&b)

	b.WriteString("## Available Endpoints (Filtered to Your Permissions)\n\n")
	if len(allowed) == 0 {
		b.WriteString("_No RPC endpoints are permitted for this credential._\n")
		return b.String()
	}

	descriptors := methodDescriptorMap()
	for _, p := range allowed {
		writeEndpoint(&b, baseURL, p, descriptors)
	}

	return b.String()
}

// writeIdentity 写出调用方身份、权限与入口地址。
func writeIdentity(b *strings.Builder, authCtx ctxadmin.AuthContext, baseURL string) {
	b.WriteString("## Caller Identity & Permissions\n\n")
	if authCtx.IsAPIKey() {
		expDesc := "never expires"
		if !authCtx.APIKey.NeverExpires && authCtx.APIKey.ExpiresAt != nil {
			expDesc = authCtx.APIKey.ExpiresAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(b, "- **Actor**: API Key `%s` (`%s...`)\n", authCtx.APIKey.Name, authCtx.APIKey.KeyPrefix)
		fmt.Fprintf(b, "- **Scopes**: `%s`\n", strings.Join(authCtx.APIKey.Scopes, "`, `"))
		fmt.Fprintf(b, "- **Expires**: %s\n", expDesc)
	} else {
		fmt.Fprintf(b, "- **Actor**: Web Admin User `%s` (full permissions)\n", authCtx.ActorName())
	}
	fmt.Fprintf(b, "- **Base URL**: `%s`\n", baseURL)
	fmt.Fprintf(b, "- **OpenAPI Spec**: `GET %s/openapi.json` (filtered to your scopes)\n", baseURL)
	fmt.Fprintf(b, "- **Health Check**: `GET %s/healthz`\n\n", baseURL)
}

// writeConventions 写出请求约定与数据语义说明。
func writeConventions(b *strings.Builder) {
	b.WriteString("## Request Conventions\n\n")
	b.WriteString("- Method: `POST`\n")
	b.WriteString("- Required headers:\n")
	b.WriteString("  - `Authorization: Bearer <API_KEY>`\n")
	b.WriteString("  - `Content-Type: application/json`\n")
	b.WriteString("- Optional audit header: `X-Audit-Reason: <why this call is being made>` (recorded in API activity log)\n")
	b.WriteString("- JSON field names are camelCase (ProtoJSON). Empty requests pass `{}`.\n")
	b.WriteString("- Errors return JSON `{\"code\":\"<connect_code>\",\"message\":\"...\"}` with matching HTTP status.\n\n")

	b.WriteString("## Data Freshness & Domain Semantics\n\n")
	b.WriteString("- Cloud state (`ListCertificates`, `GetCertificate`, `GetSystemStatus`) carries `observedAt` (UTC RFC3339) and `fromCache` (30s in-memory cache). Pass `\"forceRefresh\": true` to bypass cache.\n")
	b.WriteString("- `DiagnoseDomain` always performs a fresh read-only cloud & DNS/TLS check without consuming ACME/Let's Encrypt quota.\n")
	b.WriteString("- `ownershipIssues` values:\n")
	b.WriteString("  - `cross_account_dns`: Deploy account (OSS/CDN/FC) and AliDNS Zone belong to different configured Aliyun accounts (auto-renewal still works).\n")
	b.WriteString("  - `cross_account_cdn_oss`: CDN domain and OSS origin bucket belong to different configured accounts.\n")
	b.WriteString("  - `dns_external`: Authoritative NS points outside Aliyun DNS (e.g. Cloudflare) — blocks automated DNS-01.\n")
	b.WriteString("  - `dns_account_missing`: Authoritative NS points to Aliyun DNS, but no configured account owns the zone.\n")
	b.WriteString("  - `dns_ambiguous`: Multiple configured accounts claim the same DNS zone.\n")
	b.WriteString("  - `oss_account_missing`: CDN origin OSS bucket is not under any configured account.\n")
	b.WriteString("- Renewal schedule (`renewAt` / `renewBasis` on each certificate):\n")
	b.WriteString("  - `missing` / `expired`: no or expired certificate online — renewed on the next scan.\n")
	b.WriteString("  - `ari`: the online certificate is the one certship issued and the CA's ARI (RFC 9773) window is fresh; renewal happens at a time chosen inside `ariWindowStart`..`ariWindowEnd`. `ariExplanationUrl` is set when the CA moved the window (e.g. revocation).\n")
	b.WriteString("  - `lifetime`: fallback — renew at `notAfter - min(lifetime/3, 30d)`. Used for foreign certificates or when ARI is unavailable (`ariError`).\n")
	b.WriteString("  - Renewal orders declare `replaces` for the previous certificate; tasks record `renewBasis`, `profile` and `replacesCertId`.\n")
	b.WriteString("- `CreateRenewTask` is idempotent: if a `pending`/`running` task already exists for the domain, it returns `{id, reused: true}`.\n\n")
}

// writeEndpoint 写出单个 RPC 的说明、字段与 curl 示例。
func writeEndpoint(b *strings.Builder, baseURL string, p middleware.ProcedurePolicy, descriptors map[string]protoreflect.MethodDescriptor) {
	accessLabel := string(p.Access)
	if p.IsWrite {
		accessLabel += " / WRITE"
	} else {
		accessLabel += " / READ"
	}
	fmt.Fprintf(b, "### `%s` (`%s`)\n\n", p.Action, accessLabel)
	fmt.Fprintf(b, "- **Endpoint**: `POST %s%s`\n", baseURL, p.Procedure)
	fmt.Fprintf(b, "- **Summary**: %s — %s\n", p.Summary, p.Description)
	if md, ok := descriptors[p.Procedure]; ok {
		reqFields := describeFields(md.Input())
		respFields := describeFields(md.Output())
		if len(reqFields) > 0 {
			fmt.Fprintf(b, "- **Request fields**: %s\n", strings.Join(reqFields, ", "))
		} else {
			b.WriteString("- **Request fields**: `{}` (none)\n")
		}
		if len(respFields) > 0 {
			fmt.Fprintf(b, "- **Response fields**: %s\n", strings.Join(respFields, ", "))
		}
	}
	fmt.Fprintf(b, "- **Example**:\n```bash\ncurl -fsS -X POST %s%s \\\n  -H \"Authorization: Bearer $CERTSHIP_API_KEY\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '%s'\n```\n\n", baseURL, p.Procedure, p.ExampleRequestJSON)
}

// BuildOpenAPI builds a valid OpenAPI 3.1.0 JSON specification from protobuf descriptors filtered to allowed policies.
func BuildOpenAPI(baseURL string, allowed []middleware.ProcedurePolicy) ([]byte, error) {
	descriptors := methodDescriptorMap()
	schemas := map[string]any{
		"ConnectError": map[string]any{
			keyType: typeObject,
			"properties": map[string]any{
				keyCode:    map[string]any{keyType: typeString},
				keyMessage: map[string]any{keyType: typeString},
			},
			"required": []string{keyCode, keyMessage},
		},
	}

	paths := make(map[string]any, len(allowed))
	for _, p := range allowed {
		md, ok := descriptors[p.Procedure]
		if !ok {
			continue
		}
		collectMessageSchemas(md.Input(), schemas)
		collectMessageSchemas(md.Output(), schemas)

		inRef := "#/components/schemas/" + string(md.Input().FullName())
		outRef := "#/components/schemas/" + string(md.Output().FullName())
		op := map[string]any{
			"operationId":       p.Action,
			"tags":              []string{p.Service},
			"summary":           p.Summary,
			keyDescription:      p.Description,
			"x-required-access": string(p.Access),
			"x-is-write":        p.IsWrite,
			"requestBody": map[string]any{
				"required": true,
				keyContent: map[string]any{
					mimeJSON: map[string]any{
						keySchema: map[string]any{keyRef: inRef},
					},
				},
			},
			"responses": map[string]any{
				"200": map[string]any{
					keyDescription: "OK",
					keyContent: map[string]any{
						mimeJSON: map[string]any{
							keySchema: map[string]any{keyRef: outRef},
						},
					},
				},
				"default": map[string]any{
					keyDescription: "Connect RPC Error",
					keyContent: map[string]any{
						mimeJSON: map[string]any{
							keySchema: map[string]any{keyRef: "#/components/schemas/ConnectError"},
						},
					},
				},
			},
		}
		if p.Access != middleware.AccessAnonymous {
			op["security"] = []map[string]any{{"bearerAuth": []string{}}}
		}
		paths[p.Procedure] = map[string]any{"post": op}
	}

	v := version.Get()
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":        "CertShip API",
			"version":      v.GitTag,
			keyDescription: "Agent-first Connect RPC JSON API for Alibaba Cloud OSS/CDN/FC/AliDNS SSL certificate automation and multi-account ownership diagnostics.",
		},
		"servers": []map[string]any{
			{"url": baseURL},
		},
		"paths": paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{ //nolint:gosec // G101: OpenAPI 认证方式说明（bearerFormat 等文字），不含任何凭据
					keyType:        "http",
					"scheme":       "bearer",
					"bearerFormat": "API Key (cs_...) or Session JWT",
					keyDescription: "Available scopes: " + strings.Join([]string{apikey.ScopeRead, apikey.ScopeRenew, apikey.ScopeAdmin}, ", "),
				},
			},
			"schemas": schemas,
		},
	}

	return json.Marshal(doc, jsontext.WithIndent("  "))
}

func methodDescriptorMap() map[string]protoreflect.MethodDescriptor {
	out := make(map[string]protoreflect.MethodDescriptor)
	for _, fd := range ProtoFiles() {
		svcs := fd.Services()
		for i := range svcs.Len() {
			svc := svcs.Get(i)
			methods := svc.Methods()
			for j := range methods.Len() {
				md := methods.Get(j)
				proc := "/" + string(svc.FullName()) + "/" + string(md.Name())
				out[proc] = md
			}
		}
	}
	return out
}

func describeFields(md protoreflect.MessageDescriptor) []string {
	fields := md.Fields()
	out := make([]string, 0, fields.Len())
	for i := range fields.Len() {
		fd := fields.Get(i)
		label := fmt.Sprintf("`%s` (%s)", fd.JSONName(), fieldTypeLabel(fd))
		out = append(out, label)
	}
	return out
}

func fieldTypeLabel(fd protoreflect.FieldDescriptor) string {
	base := fd.Kind().String()
	if fd.Kind() == protoreflect.MessageKind {
		base = string(fd.Message().Name())
	}
	if fd.IsList() {
		return "[]" + base
	}
	if fd.HasOptionalKeyword() {
		return "optional " + base
	}
	return base
}

func collectMessageSchemas(md protoreflect.MessageDescriptor, schemas map[string]any) {
	name := string(md.FullName())
	if _, exists := schemas[name]; exists {
		return
	}
	// Reserve entry first to break any recursive cycles safely.
	schemas[name] = map[string]any{keyType: typeObject}

	fields := md.Fields()
	props := make(map[string]any, fields.Len())
	for i := range fields.Len() {
		fd := fields.Get(i)
		props[fd.JSONName()] = fieldOpenAPISchema(fd, schemas)
	}
	schemas[name] = map[string]any{
		keyType:      typeObject,
		"properties": props,
	}
}

func fieldOpenAPISchema(fd protoreflect.FieldDescriptor, schemas map[string]any) map[string]any {
	var itemSchema map[string]any
	switch fd.Kind() {
	case protoreflect.BoolKind:
		itemSchema = map[string]any{keyType: "boolean"}
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		itemSchema = map[string]any{keyType: "integer", keyFormat: "int32"}
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		// ProtoJSON serializes 64-bit integers as strings, while accepting numbers as well.
		itemSchema = map[string]any{keyType: []string{typeString, "integer"}, keyFormat: "int64"}
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		itemSchema = map[string]any{keyType: "number"}
	case protoreflect.StringKind:
		itemSchema = map[string]any{keyType: typeString}
	case protoreflect.BytesKind:
		itemSchema = map[string]any{keyType: typeString, keyFormat: "byte"}
	case protoreflect.EnumKind, protoreflect.GroupKind:
		// ProtoJSON 把枚举编码为名称字符串；proto3 不使用 group
		itemSchema = map[string]any{keyType: typeString}
	case protoreflect.MessageKind:
		collectMessageSchemas(fd.Message(), schemas)
		itemSchema = map[string]any{keyRef: "#/components/schemas/" + string(fd.Message().FullName())}
	default:
		itemSchema = map[string]any{keyType: typeString}
	}

	if fd.IsList() {
		return map[string]any{
			keyType: "array",
			"items": itemSchema,
		}
	}
	return itemSchema
}
