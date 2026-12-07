package apikey

import (
	"context"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"go.uber.org/zap"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	apikeymod "github.com/solarhell/certship/pkg/module/apikey"
)

func NewServer() certshipv1connect.ApiKeyServiceHandler {
	return &Server{logger: zap.L().Named("api_key")}
}

type Server struct {
	logger *zap.Logger
}

func (s *Server) ListApiKeys(ctx context.Context, _ *certshipv1.ListApiKeysRequest) (*certshipv1.ListApiKeysResponse, error) {
	rows, err := database.GetClient().ApiKey.Query().
		Order(ent.Desc(entapikey.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		s.logger.Error("查询 API Key 列表失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	now := time.Now().UTC()
	items := make([]*certshipv1.ApiKeyItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, toProto(r, now))
	}
	return &certshipv1.ListApiKeysResponse{ApiKeys: items}, nil
}

func (s *Server) CreateApiKey(ctx context.Context, req *certshipv1.CreateApiKeyRequest) (*certshipv1.CreateApiKeyResponse, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "name 不能为空")
	}

	scopes, err := apikeymod.NormalizeScopes(req.Scopes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "%s", err.Error())
	}

	now := time.Now().UTC()
	expiresAt, err := apikeymod.ValidateExpiry(req.NeverExpires, req.ExpiresAt, now)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "%s", err.Error())
	}

	plain, prefix, hash, err := apikeymod.Generate()
	if err != nil {
		s.logger.Error("生成 API Key 失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	createdBy := "admin"
	if authCtx, ok := ctxadmin.Extract(ctx); ok && authCtx.ActorName() != "" {
		createdBy = authCtx.ActorName()
	}

	creator := database.GetClient().ApiKey.Create().
		SetName(name).
		SetDescription(strings.TrimSpace(req.Description)).
		SetKeyPrefix(prefix).
		SetKeyHash(hash).
		SetScopes(scopes).
		SetNeverExpires(req.NeverExpires).
		SetStatus(entapikey.StatusActive).
		SetCreatedBy(createdBy)
	if expiresAt != nil {
		creator = creator.SetExpiresAt(*expiresAt)
	}

	saved, err := creator.Save(ctx)
	if err != nil {
		s.logger.Error("保存 API Key 失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.CreateApiKeyResponse{
		ApiKey:   toProto(saved, now),
		PlainKey: plain,
	}, nil
}

func (s *Server) UpdateApiKey(ctx context.Context, req *certshipv1.UpdateApiKeyRequest) (*certshipv1.UpdateApiKeyResponse, error) {
	if strings.TrimSpace(req.Id) == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "name 不能为空")
	}

	scopes, err := apikeymod.NormalizeScopes(req.Scopes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "%s", err.Error())
	}

	now := time.Now().UTC()
	expiresAt, err := apikeymod.ValidateExpiry(req.NeverExpires, req.ExpiresAt, now)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "%s", err.Error())
	}

	db := database.GetClient()
	record, err := db.ApiKey.Get(ctx, req.Id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "API Key 不存在")
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if record.Status == entapikey.StatusRevoked {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "已撤销的 API Key 不能修改或恢复，请新建或重置其他密钥")
	}

	updater := record.Update().
		SetName(name).
		SetDescription(strings.TrimSpace(req.Description)).
		SetScopes(scopes).
		SetNeverExpires(req.NeverExpires)
	if expiresAt != nil {
		updater = updater.SetExpiresAt(*expiresAt)
	} else {
		updater = updater.ClearExpiresAt()
	}

	updated, err := updater.Save(ctx)
	if err != nil {
		s.logger.Error("更新 API Key 失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.UpdateApiKeyResponse{
		ApiKey: toProto(updated, now),
	}, nil
}

func (s *Server) RotateApiKey(ctx context.Context, req *certshipv1.RotateApiKeyRequest) (*certshipv1.RotateApiKeyResponse, error) {
	if strings.TrimSpace(req.Id) == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	db := database.GetClient()
	record, err := db.ApiKey.Get(ctx, req.Id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "API Key 不存在")
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if record.Status == entapikey.StatusRevoked {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "已撤销的 API Key 不能重置，请重新创建")
	}

	plain, prefix, hash, err := apikeymod.Generate()
	if err != nil {
		s.logger.Error("重置 API Key 生成失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	updated, err := record.Update().
		SetKeyPrefix(prefix).
		SetKeyHash(hash).
		Save(ctx)
	if err != nil {
		s.logger.Error("重置 API Key 失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.RotateApiKeyResponse{
		ApiKey:   toProto(updated, time.Now().UTC()),
		PlainKey: plain,
	}, nil
}

func (s *Server) RevokeApiKey(ctx context.Context, req *certshipv1.RevokeApiKeyRequest) (*certshipv1.RevokeApiKeyResponse, error) {
	if strings.TrimSpace(req.Id) == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	db := database.GetClient()
	record, err := db.ApiKey.Get(ctx, req.Id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "API Key 不存在")
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	now := time.Now().UTC()
	if record.Status != entapikey.StatusRevoked {
		record, err = record.Update().
			SetStatus(entapikey.StatusRevoked).
			SetRevokedAt(now).
			Save(ctx)
		if err != nil {
			s.logger.Error("撤销 API Key 失败", zap.Error(err))
			return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}
	}

	return &certshipv1.RevokeApiKeyResponse{
		ApiKey: toProto(record, now),
	}, nil
}

func (s *Server) DeleteApiKey(ctx context.Context, req *certshipv1.DeleteApiKeyRequest) (*certshipv1.DeleteApiKeyResponse, error) {
	if strings.TrimSpace(req.Id) == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	if err := database.GetClient().ApiKey.DeleteOneID(req.Id).Exec(ctx); err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "API Key 不存在")
		}
		s.logger.Error("删除 API Key 失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.DeleteApiKeyResponse{}, nil
}

func toProto(r *ent.ApiKey, now time.Time) *certshipv1.ApiKeyItem {
	return &certshipv1.ApiKeyItem{
		Id:           r.ID,
		Name:         r.Name,
		Description:  r.Description,
		KeyPrefix:    r.KeyPrefix,
		Scopes:       append([]string(nil), r.Scopes...),
		NeverExpires: r.NeverExpires,
		ExpiresAt:    formatOptTime(r.ExpiresAt),
		Status:       apikeymod.EffectiveStatus(r.Status, r.NeverExpires, r.ExpiresAt, now),
		RevokedAt:    formatOptTime(r.RevokedAt),
		LastUsedAt:   formatOptTime(r.LastUsedAt),
		LastUsedIp:   r.LastUsedIP,
		UseCount:     r.UseCount,
		CreatedBy:    r.CreatedBy,
		CreatedAt:    r.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:    r.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func formatOptTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
