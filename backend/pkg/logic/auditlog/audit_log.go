package auditlog

import (
	"context"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"entgo.io/ent/dialect/sql"
	"go.uber.org/zap"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
	"github.com/solarhell/certship/pkg/model"
)

func NewServer() certshipv1connect.AuditLogServiceHandler {
	return &Server{logger: zap.L().Named("audit_log")}
}

type Server struct {
	logger *zap.Logger
}

func (s *Server) ListAuditLogs(ctx context.Context, req *certshipv1.ListAuditLogsRequest) (*certshipv1.ListAuditLogsResponse, error) {
	db := database.GetClient()
	query, err := buildFilteredQuery(db, req)
	if err != nil {
		return nil, err
	}

	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		s.logger.Error("查询审计日志总数失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	limit := model.NormalizeLimit(req.Limit)
	query = query.Order(
		apiauditlog.ByCreatedAt(sql.OrderDesc()),
		apiauditlog.ByID(sql.OrderDesc()),
	).Limit(int(limit + 1))

	if req.Cursor != nil && *req.Cursor != "" {
		cursorID, err := model.DecodeCursor(*req.Cursor)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "无效的分页游标")
		}
		lastRecord, err := db.ApiAuditLog.Get(ctx, cursorID)
		if err != nil {
			if ent.IsNotFound(err) {
				return nil, connect.Errorf(connect.CodeInvalidArgument, "游标无效：记录不存在")
			}
			return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}
		query = query.Where(
			apiauditlog.Or(
				apiauditlog.CreatedAtLT(lastRecord.CreatedAt),
				apiauditlog.And(
					apiauditlog.CreatedAtEQ(lastRecord.CreatedAt),
					apiauditlog.IDLT(cursorID),
				),
			),
		)
	}

	rows, err := query.All(ctx)
	if err != nil {
		s.logger.Error("查询审计日志失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	hasMore := len(rows) > int(limit)
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]*certshipv1.AuditLogItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, &certshipv1.AuditLogItem{
			Id:             r.ID,
			ActorType:      string(r.ActorType),
			ActorId:        r.ActorID,
			ActorName:      r.ActorName,
			KeyPrefix:      r.KeyPrefix,
			Method:         r.Method,
			Action:         r.Action,
			IsWrite:        r.IsWrite,
			Resource:       r.Resource,
			RequestSummary: r.RequestSummary,
			Reason:         r.Reason,
			StatusCode:     r.StatusCode,
			ErrorMessage:   r.ErrorMessage,
			DurationMs:     r.DurationMs,
			ClientIp:       r.ClientIP,
			UserAgent:      r.UserAgent,
			CreatedAt:      r.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	resp := &certshipv1.ListAuditLogsResponse{
		Logs:       items,
		HasMore:    hasMore,
		TotalCount: uint64(totalCount),
	}
	if hasMore && len(rows) > 0 {
		nc := model.EncodeCursor(rows[len(rows)-1].ID)
		resp.NextCursor = &nc
	}
	return resp, nil
}

func buildFilteredQuery(db *ent.Client, req *certshipv1.ListAuditLogsRequest) (*ent.ApiAuditLogQuery, error) {
	q := db.ApiAuditLog.Query()

	if req.ActorType != nil && strings.TrimSpace(*req.ActorType) != "" {
		raw := strings.TrimSpace(*req.ActorType)
		switch apiauditlog.ActorType(raw) {
		case apiauditlog.ActorTypeAPIKey, apiauditlog.ActorTypeUser:
			q = q.Where(apiauditlog.ActorTypeEQ(apiauditlog.ActorType(raw)))
		default:
			return nil, connect.Errorf(connect.CodeInvalidArgument, "actor_type 无效，仅支持 api_key / user")
		}
	}
	if req.ApiKeyId != nil && strings.TrimSpace(*req.ApiKeyId) != "" {
		q = q.Where(
			apiauditlog.ActorTypeEQ(apiauditlog.ActorTypeAPIKey),
			apiauditlog.ActorIDEQ(strings.TrimSpace(*req.ApiKeyId)),
		)
	}
	if req.GetWritesOnly() {
		q = q.Where(apiauditlog.IsWriteEQ(true))
	}
	if req.GetFailuresOnly() {
		q = q.Where(apiauditlog.StatusCodeNEQ("ok"))
	}
	if req.Action != nil && strings.TrimSpace(*req.Action) != "" {
		q = q.Where(apiauditlog.ActionEQ(strings.TrimSpace(*req.Action)))
	}
	if req.Resource != nil && strings.TrimSpace(*req.Resource) != "" {
		q = q.Where(apiauditlog.ResourceContainsFold(strings.TrimSpace(*req.Resource)))
	}
	if req.Since != nil && strings.TrimSpace(*req.Since) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.Since))
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "since 必须为 RFC3339 时间")
		}
		q = q.Where(apiauditlog.CreatedAtGTE(t.UTC()))
	}
	if req.Until != nil && strings.TrimSpace(*req.Until) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.Until))
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "until 必须为 RFC3339 时间")
		}
		q = q.Where(apiauditlog.CreatedAtLTE(t.UTC()))
	}
	return q, nil
}
