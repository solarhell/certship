package system

import (
	"context"
	"slices"
	"time"

	"connectrpc.com/connect/v2"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/internal/version"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	entapikey "github.com/solarhell/certship/pkg/ent/apikey"
	"github.com/solarhell/certship/pkg/model"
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
	states, err := management.Load(ctx, obs.Result)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	accounts, err := db.CloudAccount.Query().Order(ent.Asc("name")).All(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	keys, err := db.APIKey.Query().Where(entapikey.StatusEQ(entapikey.StatusActive)).All(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	now := time.Now().UTC()
	activeKeyCount := countActiveKeys(keys, now)

	stats := countDomainStats(obs.Result.Domains, states, now)

	accountStatuses := make([]*certshipv1.AccountScanStatus, 0, len(accounts))
	for _, acc := range accounts {
		ossOK := acc.Enabled && obs.Result.Coverage.HasOSS(acc.Name)
		cdnOK := acc.Enabled && obs.Result.Coverage.HasCDN(acc.Name)
		fcOK := acc.Enabled && obs.Result.Coverage.HasFC(acc.Name)
		dnsOK := acc.Enabled && obs.Result.Coverage.HasDNS(acc.Name)
		accountStatuses = append(accountStatuses, &certshipv1.AccountScanStatus{
			Id:        acc.ID,
			Name:      acc.Name,
			Enabled:   acc.Enabled,
			OssOk:     ossOK,
			CdnOk:     cdnOK,
			DnsOk:     dnsOK,
			FcOk:      fcOK,
			FcRegions: slices.Clone(acc.FcRegions),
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
		TotalDomains:        model.ClampUint32(len(obs.Result.Domains)),
		RenewDueSoonCount:   stats.renewDueSoon,
		BlockedCount:        stats.blocked,
		OwnershipIssueCount: stats.ownershipIssues,
		ActiveApiKeyCount:   activeKeyCount,
		Accounts:            accountStatuses,
	}, nil
}

// countActiveKeys 统计在 now 时刻仍然有效的 API Key 数量。
func countActiveKeys(keys []*ent.APIKey, now time.Time) uint32 {
	var n uint32
	for _, k := range keys {
		if apikeymod.EffectiveStatus(k.Status, k.NeverExpires, k.ExpiresAt, now) == "active" {
			n++
		}
	}
	return n
}

// domainStats 是系统概览里的域名计数。
type domainStats struct {
	renewDueSoon    uint32
	blocked         uint32
	ownershipIssues uint32
}

// renewDueSoonWindow 是仪表盘"即将续期"的统计窗口。
const renewDueSoonWindow = 7 * 24 * time.Hour

// countDomainStats 统计即将续期、被阻塞与存在归属错配的域名数。
// 即将续期只统计托管中的域名:按续期规则已到或 7 天内将到续期时间;云上证书查询失败的不计入。
func countDomainStats(domains []discovery.DomainInfo, states map[string]*ent.Domain, now time.Time) domainStats {
	var stats domainStats
	for _, info := range domains {
		st := states[info.Domain]
		if st != nil && st.BlockedReason != "" {
			stats.blocked++
		}
		if len(info.OwnershipIssues) > 0 {
			stats.ownershipIssues++
		}
		if st != nil && st.Managed && management.PlanFor(info, st, now).Due(now.Add(renewDueSoonWindow)) {
			stats.renewDueSoon++
		}
	}
	return stats
}
