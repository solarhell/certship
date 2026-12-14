package renewtask

import (
	"context"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"entgo.io/ent/dialect/sql"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
	"github.com/solarhell/certship/pkg/model"
)

// TaskExecutor 任务执行接口
type TaskExecutor interface {
	ExecuteTaskByID(ctx context.Context, taskID string) error
}

func NewServer(executor TaskExecutor) certshipv1connect.RenewTaskServiceHandler {
	return &Server{logger: zap.L().Named("renewtask"), executor: executor}
}

type Server struct {
	logger   *zap.Logger
	executor TaskExecutor
}

func (s *Server) ListRenewTasks(ctx context.Context, req *certshipv1.ListRenewTasksRequest) (*certshipv1.ListRenewTasksResponse, error) {
	db := database.GetClient()
	limit := model.NormalizeLimit(req.GetLimit())

	query, err := buildTaskFilterQuery(db, req)
	if err != nil {
		return nil, err
	}

	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		s.logger.Error("查询任务总数失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	// 按创建时间降序（最新的排前面）
	query = query.Order(
		renewtask.ByCreatedAt(sql.OrderDesc()),
		renewtask.ByID(sql.OrderDesc()),
	).Limit(limit + 1)

	if req.Cursor != nil && req.GetCursor() != "" {
		cursorID, decodeErr := model.DecodeCursor(req.GetCursor())
		if decodeErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "无效的分页游标")
		}
		lastRecord, getErr := db.RenewTask.Get(ctx, cursorID)
		if getErr != nil {
			if ent.IsNotFound(getErr) {
				return nil, connect.Errorf(connect.CodeInvalidArgument, "游标无效：记录不存在")
			}
			return nil, connect.NewError(connect.CodeInternal, getErr.Error()).WithCause(getErr)
		}
		// keyset: (created_at DESC, id DESC)
		query = query.Where(
			renewtask.Or(
				renewtask.CreatedAtLT(lastRecord.CreatedAt),
				renewtask.And(
					renewtask.CreatedAtEQ(lastRecord.CreatedAt),
					renewtask.IDLT(cursorID),
				),
			),
		)
	}

	tasks, err := query.All(ctx)
	if err != nil {
		s.logger.Error("查询续期任务失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	hasMore := len(tasks) > limit
	if hasMore {
		tasks = tasks[:limit]
	}

	includeLogs := req.GetIncludeLogs()
	items := make([]*certshipv1.RenewTaskItem, 0, len(tasks))
	for _, t := range tasks {
		items = append(items, toProto(t, includeLogs))
	}

	resp := &certshipv1.ListRenewTasksResponse{
		Tasks:      items,
		HasMore:    hasMore,
		TotalCount: model.CountToUint64(totalCount),
		NextCursor: nil,
	}
	if hasMore && len(tasks) > 0 {
		nc := model.EncodeCursor(tasks[len(tasks)-1].ID)
		resp.NextCursor = &nc
	}

	return resp, nil
}

func (s *Server) GetRenewTask(ctx context.Context, req *certshipv1.GetRenewTaskRequest) (*certshipv1.GetRenewTaskResponse, error) {
	if strings.TrimSpace(req.GetId()) == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	t, err := database.GetClient().RenewTask.Get(ctx, req.GetId())
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "续期任务不存在")
		}
		s.logger.Error("查询续期任务详情失败", zap.String("id", req.GetId()), zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	return &certshipv1.GetRenewTaskResponse{Task: toProto(t, true)}, nil
}

func (s *Server) CreateRenewTask(ctx context.Context, req *certshipv1.CreateRenewTaskRequest) (*certshipv1.CreateRenewTaskResponse, error) {
	domain := strings.TrimSpace(req.GetDomain())
	if domain == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "domain 不能为空")
	}

	info, err := cloudstate.Resolve(ctx, s.logger, domain, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err.Error()).WithCause(err)
	}
	states, err := management.Load(ctx, discovery.Result{Domains: []discovery.DomainInfo{info}, Coverage: discovery.Coverage{}, ObservedAt: time.Time{}})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if !states[domain].Managed {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "域名已暂停托管，请先恢复托管")
	}
	db := database.GetClient()
	existing, err := db.RenewTask.Query().
		Where(
			renewtask.StatusIn(renewtask.StatusPending, renewtask.StatusRunning),
			renewtask.DomainEQ(domain),
		).
		Order(renewtask.ByCreatedAt(sql.OrderDesc())).
		First(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if existing != nil {
		return &certshipv1.CreateRenewTaskResponse{Id: existing.ID, Reused: true}, nil
	}

	// 手动触发是明确的人工意图:解除阻塞与退避,让这一次真的跑起来
	if err = db.Domain.Update().
		Where(entdomain.DomainEQ(domain)).
		SetBlockedReason("").
		SetErrorKind(entdomain.ErrorKindNone).
		SetErrorCode("").
		SetFailedAccount("").
		SetRetryCount(0).
		ClearNextRetryAt().
		Exec(ctx); err != nil {
		s.logger.Warn("重置域名重试状态失败", zap.String("domain", domain), zap.Error(err))
	}

	task, err := db.RenewTask.Create().
		SetDomain(domain).
		SetTrigger(renewtask.TriggerManual).
		SetRenewBasis(renewtask.RenewBasisManual).
		Save(ctx)
	if err != nil {
		s.logger.Error("创建续期任务失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	// 任务在请求返回后继续执行，不能随请求取消
	taskCtx := context.WithoutCancel(ctx)
	go func() {
		if execErr := s.executor.ExecuteTaskByID(taskCtx, task.ID); execErr != nil {
			s.logger.Error("异步执行任务失败", zap.String("task_id", task.ID), zap.Error(execErr))
		}
	}()

	return &certshipv1.CreateRenewTaskResponse{Id: task.ID, Reused: false}, nil
}

func buildTaskFilterQuery(db *ent.Client, req *certshipv1.ListRenewTasksRequest) (*ent.RenewTaskQuery, error) {
	q := db.RenewTask.Query()
	if req.Domain != nil && strings.TrimSpace(req.GetDomain()) != "" {
		q = q.Where(renewtask.DomainContainsFold(strings.TrimSpace(req.GetDomain())))
	}
	if req.Status != nil && strings.TrimSpace(req.GetStatus()) != "" {
		st := renewtask.Status(strings.TrimSpace(req.GetStatus()))
		switch st {
		case renewtask.StatusPending, renewtask.StatusRunning, renewtask.StatusSuccess, renewtask.StatusFailed:
			q = q.Where(renewtask.StatusEQ(st))
		default:
			return nil, connect.Errorf(connect.CodeInvalidArgument, "status 无效，仅支持 pending / running / success / failed")
		}
	}
	if req.Since != nil && strings.TrimSpace(req.GetSince()) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.GetSince()))
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "since 必须为 RFC3339 时间")
		}
		q = q.Where(renewtask.CreatedAtGTE(t.UTC()))
	}
	return q, nil
}

func toProto(t *ent.RenewTask, includeLogs bool) *certshipv1.RenewTaskItem {
	item := &certshipv1.RenewTaskItem{
		Id:             t.ID,
		Domain:         t.Domain,
		Status:         string(t.Status),
		Trigger:        string(t.Trigger),
		ErrorMessage:   t.ErrorMessage,
		ErrorCode:      t.ErrorCode,
		FailedAccount:  t.FailedAccount,
		LogCount:       model.ClampUint32(len(t.Log)),
		CreatedAt:      t.CreatedAt.UTC().Format(time.RFC3339),
		StartedAt:      "",
		FinishedAt:     "",
		Log:            nil,
		RenewBasis:     string(t.RenewBasis),
		Profile:        t.Profile,
		ReplacesCertId: t.ReplacesCertID,
	}
	if includeLogs {
		for _, entry := range t.Log {
			item.Log = append(item.Log, &certshipv1.TaskLogEntry{
				Time:    entry.Time.UTC().Format(time.RFC3339),
				Content: entry.Content,
			})
		}
	}
	if t.StartedAt != nil {
		item.StartedAt = t.StartedAt.UTC().Format(time.RFC3339)
	}
	if t.FinishedAt != nil {
		item.FinishedAt = t.FinishedAt.UTC().Format(time.RFC3339)
	}
	return item
}
