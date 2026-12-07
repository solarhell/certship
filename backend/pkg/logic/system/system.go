package system

import (
	"context"
	"time"

	"connectrpc.com/connect/v2"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/internal/version"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	apikeymod "github.com/solarhell/certship/pkg/module/apikey"
)

func NewServer() certshipv1connect.SystemServiceHandler {
	return &Server{logger: zap.L().Named("system")}
}

type Server struct {
	logger *zap.Logger
}

func (s *Server) GetSystemStatus(ctx context.Context, _ *certshipv1.GetSystemStatusRequest) (*certshipv1.GetSystemStatusResponse, error) {
	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, false)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err.Error()).WithCause(err)
	}

	db := database.GetClient()
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	states, err := management.Load(ctx, obs.Result)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	accounts, err := db.CloudAccount.Query().Order(ent.Asc("name")).All(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	keys, err := db.ApiKey.Query().Where(entapikey.StatusEQ(entapikey.StatusActive)).All(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	now := time.Now().UTC()
	var activeKeyCount uint32
	for _, k := range keys {
		if apikeymod.EffectiveStatus(k.Status, k.NeverExpires, k.ExpiresAt, now) == "active" {
			activeKeyCount++
		}
	}

	threshold := now.Add(time.Duration(settings.RenewBeforeDays) * 24 * time.Hour)
	var expiringSoon, blockedCount, issueCount uint32
	for _, info := range obs.Result.Domains {
		if st := states[info.Domain]; st != nil && st.BlockedReason != "" {
			blockedCount++
		}
		if len(info.OwnershipIssues) > 0 {
			issueCount++
		}
		if cert := info.CloudCert(); cert != nil && !cert.ValidEndDate.After(threshold) {
			expiringSoon++
		}
	}

	accountStatuses := make([]*certshipv1.AccountScanStatus, 0, len(accounts))
	for _, acc := range accounts {
		ossOK := acc.Enabled && obs.Result.Coverage.HasOSS(acc.Name)
		cdnOK := acc.Enabled && obs.Result.Coverage.HasCDN(acc.Name)
		dnsOK := acc.Enabled && obs.Result.Coverage.HasDNS(acc.Name)
		accountStatuses = append(accountStatuses, &certshipv1.AccountScanStatus{
			Id:      acc.ID,
			Name:    acc.Name,
			Enabled: acc.Enabled,
			OssOk:   ossOK,
			CdnOk:   cdnOK,
			DnsOk:   dnsOK,
		})
	}

	ver := version.Get()
	observedAt := ""
	if !obs.Result.ObservedAt.IsZero() {
		observedAt = obs.Result.ObservedAt.UTC().Format(time.RFC3339)
	}

	return &certshipv1.GetSystemStatusResponse{
		Version:             ver.GitTag,
		GitCommit:           ver.GitCommit,
		BuildDate:           ver.BuildDate,
		ObservedAt:          observedAt,
		FromCache:           obs.FromCache,
		CoverageComplete:    obs.Result.Complete(),
		TotalDomains:        uint32(len(obs.Result.Domains)),
		ExpiringSoonCount:   expiringSoon,
		BlockedCount:        blockedCount,
		OwnershipIssueCount: issueCount,
		ActiveApiKeyCount:   activeKeyCount,
		Accounts:            accountStatuses,
	}, nil
}
