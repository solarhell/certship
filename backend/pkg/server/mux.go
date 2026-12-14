package server

import (
	"context"
	"net/http"
	"net/http/pprof"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/apidocs"
	"github.com/solarhell/certship/pkg/logic/apikey"
	"github.com/solarhell/certship/pkg/logic/appsettings"
	"github.com/solarhell/certship/pkg/logic/auditlog"
	"github.com/solarhell/certship/pkg/logic/auth"
	"github.com/solarhell/certship/pkg/logic/certificate"
	"github.com/solarhell/certship/pkg/logic/cloudaccount"
	"github.com/solarhell/certship/pkg/logic/notificationchannel"
	"github.com/solarhell/certship/pkg/logic/renewtask"
	"github.com/solarhell/certship/pkg/logic/system"
	"github.com/solarhell/certship/pkg/server/middleware"
)

// TaskExecutor 供 API 层调用的任务执行接口
type TaskExecutor interface {
	ExecuteTaskByID(ctx context.Context, taskID string) error
}

func Setup(executor TaskExecutor) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	apidocs.Register(mux)

	rpcServer := connect.NewServer(middleware.NewAuthInterceptor())
	certshipv1connect.RegisterAuthServiceHandler(rpcServer, auth.NewServer())
	certshipv1connect.RegisterApiKeyServiceHandler(rpcServer, apikey.NewServer())
	certshipv1connect.RegisterAuditLogServiceHandler(rpcServer, auditlog.NewServer())
	certshipv1connect.RegisterCertificateServiceHandler(rpcServer, certificate.NewServer())
	certshipv1connect.RegisterCloudAccountServiceHandler(rpcServer, cloudaccount.NewServer())
	var settingsOpts []appsettings.Option
	if reloader, ok := executor.(interface{ ReloadSettings() }); ok {
		settingsOpts = append(settingsOpts, appsettings.WithOnUpdate(reloader.ReloadSettings))
	}
	certshipv1connect.RegisterAppSettingsServiceHandler(rpcServer, appsettings.NewServer(settingsOpts...))
	certshipv1connect.RegisterNotificationChannelServiceHandler(rpcServer, notificationchannel.NewServer())
	certshipv1connect.RegisterRenewTaskServiceHandler(rpcServer, renewtask.NewServer(executor))
	certshipv1connect.RegisterSystemServiceHandler(rpcServer, system.NewServer())
	connecthttp.Mount(mux, rpcServer)

	return mux
}
