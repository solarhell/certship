package appsettings

import (
	"context"

	"connectrpc.com/connect/v2"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/alidns"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent/appsettings"
)

// Option 调整 AppSettingsService 行为。
type Option func(*Server)

// WithOnUpdate 在配置更新成功后调用 fn（例如通知 daemon 立即重置扫描定时器）。
func WithOnUpdate(fn func()) Option {
	return func(s *Server) { s.onUpdate = fn }
}

func NewServer(opts ...Option) certshipv1connect.AppSettingsServiceHandler {
	s := &Server{logger: zap.L().Named("app_settings"), onUpdate: nil}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

type Server struct {
	logger   *zap.Logger
	onUpdate func()
}

func (s *Server) GetAppSettings(ctx context.Context, _ *certshipv1.GetAppSettingsRequest) (*certshipv1.GetAppSettingsResponse, error) {
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		s.logger.Error("读取配置失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &certshipv1.GetAppSettingsResponse{
		ScanInterval: settings.ScanInterval,
		DnsResolvers: settings.DNSResolvers,
		AcmeProfile:  string(settings.AcmeProfile),
		AcmeProfiles: acmeProfiles(),
	}, nil
}

// acmeProfiles 列出可选的证书 profile。
//
// 不开放 shortlived(6 天):每 4 天左右就要写一次云端,部署失败留给人工补救的时间太少。
func acmeProfiles() []*certshipv1.AcmeProfile {
	return []*certshipv1.AcmeProfile{
		{
			Name:        string(appsettings.AcmeProfileClassic),
			Description: "默认证书，有效期随 Let's Encrypt 计划缩短（2027 年起 64 天，2028 年起 45 天）",
			Url:         "https://letsencrypt.org/docs/profiles/#classic",
		},
		{
			Name:        string(appsettings.AcmeProfileTlsserver),
			Description: "仅用于 TLS 服务端、不含 CN 的证书，提前采用 45 天有效期",
			Url:         "https://letsencrypt.org/docs/profiles/#tlsserver",
		},
	}
}

func (s *Server) UpdateAppSettings(ctx context.Context, req *certshipv1.UpdateAppSettingsRequest) (*certshipv1.UpdateAppSettingsResponse, error) {
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	updater := settings.Update()
	if req.GetScanInterval() != "" {
		if _, parseErr := database.ParseScanInterval(req.GetScanInterval()); parseErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, parseErr.Error()).WithCause(parseErr)
		}
		updater = updater.SetScanInterval(req.GetScanInterval())
	}
	if req.GetAcmeProfile() != "" {
		profile := appsettings.AcmeProfile(req.GetAcmeProfile())
		if validateErr := appsettings.AcmeProfileValidator(profile); validateErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "acme_profile 只能是 classic 或 tlsserver")
		}
		updater = updater.SetAcmeProfile(profile)
	}
	if req.GetDnsResolvers() != "" {
		if len(alidns.ParseResolvers(req.GetDnsResolvers())) == 0 {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "dns_resolvers 至少要有一个合法的 host 或 host:port")
		}
		updater = updater.SetDNSResolvers(req.GetDnsResolvers())
	}

	if err = updater.Exec(ctx); err != nil {
		s.logger.Error("更新配置失败", zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	if s.onUpdate != nil {
		s.onUpdate()
	}

	return &certshipv1.UpdateAppSettingsResponse{}, nil
}
