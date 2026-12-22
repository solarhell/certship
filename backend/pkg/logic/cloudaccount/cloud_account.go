package cloudaccount

import (
	"context"
	"slices"
	"time"

	"connectrpc.com/connect/v2"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cloudstate"
	fcpkg "github.com/solarhell/certship/internal/fc"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/model"
)

const rescanTimeout = 2 * time.Minute

func NewServer() certshipv1connect.CloudAccountServiceHandler {
	return &Server{logger: zap.L().Named("cloud_account")}
}

type Server struct {
	logger *zap.Logger
}

func (s *Server) ListCloudAccounts(ctx context.Context, _ *certshipv1.ListCloudAccountsRequest) (*certshipv1.ListCloudAccountsResponse, error) {
	accounts, err := database.GetClient().CloudAccount.Query().All(ctx)
	if err != nil {
		s.logger.Error("查询云账号列表失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	items := make([]*certshipv1.CloudAccountItem, 0, len(accounts))
	for _, a := range accounts {
		items = append(items, &certshipv1.CloudAccountItem{
			Id:          a.ID,
			Name:        a.Name,
			AccessKeyId: a.AccessKeyID,
			Enabled:     a.Enabled,
			CreatedAt:   a.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
			FcRegions:   slices.Clone(a.FcRegions),
		})
	}

	return &certshipv1.ListCloudAccountsResponse{Accounts: items}, nil
}

func (s *Server) CreateCloudAccount(ctx context.Context, req *certshipv1.CreateCloudAccountRequest) (*certshipv1.CreateCloudAccountResponse, error) {
	if req.GetName() == "" || req.GetAccessKeyId() == "" || req.GetAccessKeySecret() == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "name、access_key_id、access_key_secret 不能为空")
	}

	fcRegions, err := fcpkg.NormalizeRegions(req.GetFcRegions())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "%v", err)
	}

	create := database.GetClient().CloudAccount.Create().
		SetName(req.GetName()).
		SetAccessKeyID(req.GetAccessKeyId()).
		SetAccessKeySecret(req.GetAccessKeySecret()).
		SetEnabled(req.GetEnabled())
	if fcRegions != nil {
		create = create.SetFcRegions(fcRegions)
	}
	a, err := create.Save(ctx)
	if err != nil {
		s.logger.Error("创建云账号失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.CreateCloudAccountResponse{Id: a.ID}, nil
}

func (s *Server) UpdateCloudAccount(ctx context.Context, req *certshipv1.UpdateCloudAccountRequest) (*certshipv1.UpdateCloudAccountResponse, error) {
	if req.GetId() == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	updater := database.GetClient().CloudAccount.UpdateOneID(req.GetId())
	if req.GetName() != "" {
		updater = updater.SetName(req.GetName())
	}
	if req.GetAccessKeyId() != "" {
		updater = updater.SetAccessKeyID(req.GetAccessKeyId())
	}
	if req.GetAccessKeySecret() != "" {
		updater = updater.SetAccessKeySecret(req.GetAccessKeySecret())
	}
	if req.Enabled != nil {
		updater = updater.SetEnabled(req.GetEnabled())
	}
	if req.GetFcRegions() != nil {
		fcRegions, normErr := fcpkg.NormalizeRegions(req.GetFcRegions().GetRegions())
		if normErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "%v", normErr)
		}
		if fcRegions == nil {
			fcRegions = []string{}
		}
		updater = updater.SetFcRegions(fcRegions)
	}

	if err := updater.Exec(ctx); err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "云账号不存在")
		}
		s.logger.Error("更新云账号失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.UpdateCloudAccountResponse{}, nil
}

func (s *Server) RescanCloudAccount(ctx context.Context, req *certshipv1.RescanCloudAccountRequest) (*certshipv1.RescanCloudAccountResponse, error) {
	if req.GetId() == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	db := database.GetClient()
	account, err := db.CloudAccount.Get(ctx, req.GetId())
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "云账号不存在")
		}
		s.logger.Error("查询云账号失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if !account.Enabled {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "云账号已禁用")
	}

	scanCtx, cancel := context.WithTimeout(ctx, rescanTimeout)
	defer cancel()

	result, err := cloudstate.RefreshAccounts(scanCtx, s.logger, []*ent.CloudAccount{account}, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err.Error()).WithCause(err)
	}
	if !result.Complete() {
		return nil, connect.Errorf(connect.CodeUnavailable, "该账号云资源查询不完整，请稍后重试")
	}
	return &certshipv1.RescanCloudAccountResponse{Total: model.ClampUint32(len(result.Domains))}, nil
}

func (s *Server) DeleteCloudAccount(ctx context.Context, req *certshipv1.DeleteCloudAccountRequest) (*certshipv1.DeleteCloudAccountResponse, error) {
	if req.GetId() == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 不能为空")
	}

	err := database.GetClient().CloudAccount.
		DeleteOneID(req.GetId()).
		Exec(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "云账号不存在")
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.DeleteCloudAccountResponse{}, nil
}
