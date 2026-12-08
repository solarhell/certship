package ctxadmin

import (
	"context"

	"github.com/solarhell/certship/pkg/ent"
)

const (
	ActorTypeUser   = "user"
	ActorTypeAPIKey = "api_key"
)

// ctxMarker 是 AuthContext 在 context 中的私有键类型。
type ctxMarker struct{}

// AuthContext carries the authenticated user session or scoped API key into handlers and audit middleware.
type AuthContext struct {
	ActorType string
	Token     string
	UserID    string
	User      *ent.User
	APIKeyID  string
	APIKey    *ent.APIKey
	Scopes    map[string]bool
}

func SetInContext(ctx context.Context, info AuthContext) context.Context {
	return context.WithValue(ctx, ctxMarker{}, info)
}

func Extract(ctx context.Context) (AuthContext, bool) {
	info, ok := ctx.Value(ctxMarker{}).(AuthContext)
	return info, ok
}

func MustExtract(ctx context.Context) AuthContext {
	info, ok := Extract(ctx)
	if !ok {
		panic("ctx does not contain AuthContext")
	}
	return info
}

func (a AuthContext) IsUser() bool {
	return a.ActorType == ActorTypeUser && a.User != nil
}

func (a AuthContext) IsAPIKey() bool {
	return a.ActorType == ActorTypeAPIKey && a.APIKey != nil
}

func (a AuthContext) HasScope(scope string) bool {
	return a.Scopes != nil && a.Scopes[scope]
}

func (a AuthContext) ActorID() string {
	if a.IsAPIKey() {
		return a.APIKeyID
	}
	return a.UserID
}

func (a AuthContext) ActorName() string {
	if a.IsAPIKey() {
		return a.APIKey.Name
	}
	if a.User != nil {
		return a.User.Username
	}
	return ""
}

func (a AuthContext) KeyPrefix() string {
	if a.IsAPIKey() {
		return a.APIKey.KeyPrefix
	}
	return ""
}
