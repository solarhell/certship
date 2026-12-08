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

	limit := model.NormalizeLimit(req.GetLimit())
	query = query.Order(
		apiauditlog.ByCreatedAt(sql.OrderDesc()),
		apiauditlog.ByID(sql.OrderDesc()),
	).Limit(limit + 1)

	if req.GetCursor() != "" {
		cursorID, decodeErr := model.DecodeCursor(req.GetCursor())
		if decodeErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "无效的分页游标")
		}
		lastRecord, getErr := db.APIAuditLog.Get(ctx, cursorID)
		if getErr != nil {
			if ent.IsNotFound(getErr) {
				return nil, connect.Errorf(connect.CodeInvalidArgument, "游标无效：记录不存在")
			}
			return nil, connect.NewError(connect.CodeInternal, getErr.Error()).WithCause(getErr)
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

	hasMore := len(rows) > limit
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
		TotalCount: model.CountToUint64(totalCount),
		NextCursor: nil,
	}
	if hasMore && len(rows) > 0 {
		nc := model.EncodeCursor(rows[len(rows)-1].ID)
		resp.NextCursor = &nc
	}
	return resp, nil
}

func buildFilteredQuery(db *ent.Client, req *certshipv1.ListAuditLogsRequest) (*ent.APIAuditLogQuery, error) {
	q := db.APIAuditLog.Query()

	if strings.TrimSpace(req.GetActorType()) != "" {
		raw := strings.TrimSpace(req.GetActorType())
		switch apiauditlog.ActorType(raw) {
		case apiauditlog.ActorTypeAPIKey, apiauditlog.ActorTypeUser:
			q = q.Where(apiauditlog.ActorTypeEQ(apiauditlog.ActorType(raw)))
		default:
			return nil, connect.Errorf(connect.CodeInvalidArgument, "actor_type 无效，仅支持 api_key / user")
		}
	}
	if strings.TrimSpace(req.GetApiKeyId()) != "" {
		q = q.Where(
			apiauditlog.ActorTypeEQ(apiauditlog.ActorTypeAPIKey),
			apiauditlog.ActorIDEQ(strings.TrimSpace(req.GetApiKeyId())),
		)
	}
	if req.GetWritesOnly() {
		q = q.Where(apiauditlog.IsWriteEQ(true))
	}
	if req.GetFailuresOnly() {
		q = q.Where(apiauditlog.StatusCodeNEQ("ok"))
	}
	if strings.TrimSpace(req.GetAction()) != "" {
		q = q.Where(apiauditlog.ActionEQ(strings.TrimSpace(req.GetAction())))
	}
	if strings.TrimSpace(req.GetResource()) != "" {
		q = q.Where(apiauditlog.ResourceContainsFold(strings.TrimSpace(req.GetResource())))
	}
	return applyTimeRange(q, req)
}

// applyTimeRange 按 since / until（RFC3339）过滤创建时间。
func applyTimeRange(q *ent.APIAuditLogQuery, req *certshipv1.ListAuditLogsRequest) (*ent.APIAuditLogQuery, error) {
	if raw := strings.TrimSpace(req.GetSince()); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "since 必须为 RFC3339 时间")
		}
		q = q.Where(apiauditlog.CreatedAtGTE(t.UTC()))
	}
	if raw := strings.TrimSpace(req.GetUntil()); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "until 必须为 RFC3339 时间")
		}
		q = q.Where(apiauditlog.CreatedAtLTE(t.UTC()))
	}
	return q, nil
}
