package middleware

import (
	"context"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	"github.com/solarhell/certship/pkg/audit"
	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	entauthtoken "github.com/solarhell/certship/pkg/ent/authtoken"
	entuser "github.com/solarhell/certship/pkg/ent/user"
	"github.com/solarhell/certship/pkg/module/apikey"
	jwtmodule "github.com/solarhell/certship/pkg/module/jwt"
)

// NewAuthInterceptor verifies JWT sessions or scoped API keys, enforces per-RPC policy, and records activity logs.
func NewAuthInterceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			started := time.Now()
			policy, ok := LookupPolicy(spec.Procedure)
			if !ok {
				return connect.Errorf(connect.CodePermissionDenied, "未授权的操作 %s", spec.Procedure)
			}

			var headers headerGetter
			if info, hasInfo := connect.CallInfoForServerContext(ctx); hasInfo {
				headers = info.RequestHeader()
			}
			clientIP := ClientIP(headers)
			userAgent := ""
			auditReason := ""
			authHeader := ""
			if headers != nil {
				userAgent = headers.Get("User-Agent")
				auditReason = strings.TrimSpace(headers.Get("X-Audit-Reason"))
				authHeader = headers.Get("Authorization")
			}

			var authCtx ctxadmin.AuthContext
			if policy.Access != AccessAnonymous {
				var err error
				authCtx, err = AuthenticateToken(ctx, authHeader, clientIP, started.UTC())
				if err != nil {
					return err
				}
				ctx = ctxadmin.SetInContext(ctx, authCtx)
			}

			meta := &capturedRequest{resource: "", summary: "", reason: ""}
			wrappedStream := &auditStream{ServerStream: stream, meta: meta}

			if !Allowed(authCtx, policy.Access) {
				err := connect.Errorf(connect.CodePermissionDenied, "当前凭据缺少执行 %s 所需权限 (%s)", policy.Action, policy.Access)
				recordRPCAudit(ctx, authCtx, policy, meta, auditReason, clientIP, userAgent, time.Since(started), err)
				return err
			}

			err := next(ctx, spec, wrappedStream)
			recordRPCAudit(ctx, authCtx, policy, meta, auditReason, clientIP, userAgent, time.Since(started), err)
			return err
		}
	}
}

type capturedRequest struct {
	resource string
	summary  string
	reason   string
}

type auditStream struct {
	connect.ServerStream

	meta *capturedRequest
}

func (s *auditStream) Receive(msg any) error {
	err := s.ServerStream.Receive(msg)
	if err != nil {
		return err
	}
	if pm, ok := msg.(proto.Message); ok && s.meta != nil {
		s.meta.resource, s.meta.summary, s.meta.reason = audit.ExtractMetadata(pm)
	}
	return nil
}

func recordRPCAudit(
	ctx context.Context,
	authCtx ctxadmin.AuthContext,
	policy ProcedurePolicy,
	meta *capturedRequest,
	headerReason string,
	clientIP string,
	userAgent string,
	elapsed time.Duration,
	rpcErr error,
) {
	shouldRecord := authCtx.IsAPIKey() || (authCtx.IsUser() && policy.IsWrite)
	if !shouldRecord {
		return
	}
	reason := headerReason
	if reason == "" && meta != nil {
		reason = meta.reason
	}
	statusCode := "ok"
	errMsg := ""
	if rpcErr != nil {
		statusCode = connect.CodeOf(rpcErr).String()
		errMsg = rpcErr.Error()
	}
	actorType := apiauditlog.ActorTypeUser
	if authCtx.IsAPIKey() {
		actorType = apiauditlog.ActorTypeAPIKey
	}
	resource, summary := "", "{}"
	if meta != nil {
		resource = meta.resource
		if meta.summary != "" {
			summary = meta.summary
		}
	}
	audit.Record(ctx, audit.Entry{
		ActorType:      actorType,
		ActorID:        authCtx.ActorID(),
		ActorName:      authCtx.ActorName(),
		KeyPrefix:      authCtx.KeyPrefix(),
		Method:         policy.Procedure,
		Action:         policy.Action,
		IsWrite:        policy.IsWrite,
		Resource:       resource,
		RequestSummary: summary,
		Reason:         reason,
		StatusCode:     statusCode,
		ErrorMessage:   errMsg,
		DurationMs:     elapsed.Milliseconds(),
		ClientIP:       clientIP,
		UserAgent:      userAgent,
	})
}

type headerGetter interface {
	Get(key string) string
}

// ClientIP extracts the caller IP from reverse-proxy headers.
func ClientIP(headers headerGetter) string {
	if headers == nil {
		return ""
	}
	if ip := strings.TrimSpace(headers.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := strings.TrimSpace(headers.Get("X-Forwarded-For")); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return xff
	}
	return ""
}

// AuthenticateToken validates either an API key (cs_...) or a user session JWT.
func AuthenticateToken(ctx context.Context, authHeader, clientIP string, now time.Time) (ctxadmin.AuthContext, error) {
	token := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(authHeader), "Bearer "))
	if token == "" {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "token 不能为空")
	}

	if apikey.IsToken(token) {
		return authenticateAPIKey(ctx, token, clientIP, now)
	}
	return authenticateUserJWT(ctx, token, now)
}

func authenticateAPIKey(ctx context.Context, token, clientIP string, now time.Time) (ctxadmin.AuthContext, error) {
	if !database.HasClient() {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "API Key 无效")
	}
	db := database.GetClient()
	record, err := db.APIKey.Query().
		Where(entapikey.KeyHashEQ(apikey.Hash(token))).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "API Key 无效")
		}
		return ctxadmin.AuthContext{}, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	switch apikey.EffectiveStatus(record.Status, record.NeverExpires, record.ExpiresAt, now) {
	case "revoked":
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "API Key 已被撤销")
	case "expired":
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "API Key 已过期")
	}

	upd := db.APIKey.UpdateOne(record).
		SetLastUsedAt(now).
		SetUseCount(record.UseCount + 1)
	if clientIP != "" {
		upd = upd.SetLastUsedIP(clientIP)
	}
	_ = upd.Exec(ctx)

	scopes := make(map[string]bool, len(record.Scopes))
	for _, s := range record.Scopes {
		scopes[s] = true
	}

	return ctxadmin.AuthContext{
		ActorType: ctxadmin.ActorTypeAPIKey,
		Token:     token,
		UserID:    "",
		User:      nil,
		APIKeyID:  record.ID,
		APIKey:    record,
		Scopes:    scopes,
	}, nil
}

func authenticateUserJWT(ctx context.Context, token string, now time.Time) (ctxadmin.AuthContext, error) {
	if !database.HasClient() {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "token 无效")
	}
	settings, err := database.GetAppSettings(ctx)
	if err != nil || settings.JwtSecret == "" {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeInternal, "获取 JWT 密钥失败")
	}

	userID, err := jwtmodule.ParseToken(token, settings.JwtSecret)
	if err != nil {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "token 无效")
	}

	db := database.GetClient()
	tokenRecord, err := db.AuthToken.Query().
		Where(entauthtoken.TokenEQ(token)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "token 已失效")
		}
		return ctxadmin.AuthContext{}, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	u, err := db.User.Query().
		Where(entuser.IDEQ(userID)).
		Only(ctx)
	if err != nil {
		return ctxadmin.AuthContext{}, connect.Errorf(connect.CodeUnauthenticated, "用户不存在")
	}

	_ = db.AuthToken.UpdateOne(tokenRecord).
		SetLastActiveTime(now).
		Exec(ctx)

	return ctxadmin.AuthContext{
		ActorType: ctxadmin.ActorTypeUser,
		Token:     token,
		UserID:    userID,
		User:      u,
		APIKeyID:  "",
		APIKey:    nil,
		Scopes:    nil,
	}, nil
}
