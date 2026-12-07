package certificate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"entgo.io/ent/dialect/sql"
	"go.uber.org/zap"

	cdnpkg "github.com/solarhell/certship/internal/cdn"
	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	osspkg "github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/internal/renewerr"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
	"github.com/solarhell/certship/pkg/model"
)

func NewServer() certshipv1connect.CertificateServiceHandler {
	return &Server{logger: zap.L().Named("certificate")}
}

type Server struct {
	logger *zap.Logger
}

func (s *Server) ListCertificates(ctx context.Context, req *certshipv1.ListCertificatesRequest) (*certshipv1.ListCertificatesResponse, error) {
	if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
		switch strings.TrimSpace(*req.Status) {
		case "active", "pending", "error":
		default:
			return nil, connect.Errorf(connect.CodeInvalidArgument, "status 无效，仅支持 active / pending / error")
		}
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, req.GetForceRefresh())
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err.Error()).WithCause(err)
	}
	if !obs.Result.Complete() {
		return nil, connect.Errorf(connect.CodeUnavailable, "阿里云资源或证书查询不完整，请稍后重试；本地记录不作为当前资源列表")
	}
	states, err := management.Load(ctx, obs.Result)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	items := filterCertificates(currentCertificates(obs.Result, states), req, time.Now().UTC())
	start := 0
	if req.Cursor != nil && *req.Cursor != "" {
		id, err := model.DecodeCursor(*req.Cursor)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "无效的分页游标")
		}
		found := false
		for i, item := range items {
			if item.Id == id {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "云资源列表已变化，请从第一页刷新")
		}
	}
	limit := int(model.NormalizeLimit(req.Limit))
	end := min(start+limit, len(items))
	response := &certshipv1.ListCertificatesResponse{
		Certificates:     items[start:end],
		TotalCount:       uint64(len(items)),
		HasMore:          end < len(items),
		ObservedAt:       formatObservedAt(obs.Result.ObservedAt),
		FromCache:        obs.FromCache,
		CoverageComplete: obs.Result.Complete(),
	}
	if response.HasMore {
		next := model.EncodeCursor(items[end-1].Id)
		response.NextCursor = &next
	}
	return response, nil
}

func (s *Server) GetCertificate(ctx context.Context, req *certshipv1.GetCertificateRequest) (*certshipv1.GetCertificateResponse, error) {
	domainName := strings.TrimSpace(req.Domain)
	if domainName == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "domain 不能为空")
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, req.GetForceRefresh())
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err.Error()).WithCause(err)
	}
	info, ok := obs.Result.Lookup(domainName)
	if !ok {
		return nil, connect.Errorf(connect.CodeNotFound, "未在当前云账号资源中发现域名 %s", domainName)
	}
	states, err := management.Load(ctx, obs.Result)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	item := mapCertificateItem(info, states[info.Domain])

	tasks, err := database.GetClient().RenewTask.Query().
		Where(renewtask.DomainEQ(info.Domain)).
		Order(renewtask.ByCreatedAt(sql.OrderDesc()), renewtask.ByID(sql.OrderDesc())).
		Limit(5).
		All(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	recent := make([]*certshipv1.RenewTaskSummary, 0, len(tasks))
	for _, t := range tasks {
		summary := &certshipv1.RenewTaskSummary{
			Id:           t.ID,
			Status:       string(t.Status),
			Trigger:      string(t.Trigger),
			ErrorCode:    t.ErrorCode,
			ErrorMessage: t.ErrorMessage,
			CreatedAt:    t.CreatedAt.UTC().Format(time.RFC3339),
		}
		if t.FinishedAt != nil {
			summary.FinishedAt = t.FinishedAt.UTC().Format(time.RFC3339)
		}
		recent = append(recent, summary)
	}

	return &certshipv1.GetCertificateResponse{
		Certificate: item,
		ObservedAt:  formatObservedAt(obs.Result.ObservedAt),
		FromCache:   obs.FromCache,
		RecentTasks: recent,
	}, nil
}

func (s *Server) DiagnoseDomain(ctx context.Context, req *certshipv1.DiagnoseDomainRequest) (*certshipv1.DiagnoseDomainResponse, error) {
	domainName := strings.TrimSpace(req.Domain)
	if domainName == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "domain 不能为空")
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err.Error()).WithCause(err)
	}
	info, ok := obs.Result.Lookup(domainName)
	if !ok {
		return nil, connect.Errorf(connect.CodeNotFound, "未在当前云账号资源中发现域名 %s", domainName)
	}
	states, err := management.Load(ctx, obs.Result)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	state := states[info.Domain]
	item := mapCertificateItem(info, state)

	checks := make([]*certshipv1.DiagnosticCheck, 0, 6)
	readyToRenew := true

	bindingCheck := diagnoseCloudBinding(obs.Result, info)
	checks = append(checks, bindingCheck)
	if bindingCheck.Status == "error" {
		readyToRenew = false
	}

	preflightCheck := s.diagnoseTargetPreflight(ctx, info)
	checks = append(checks, preflightCheck)
	if preflightCheck.Status == "error" {
		readyToRenew = false
	}

	dnsCheck := diagnoseDNSOwnership(info)
	checks = append(checks, dnsCheck)
	if dnsCheck.Status == "error" {
		readyToRenew = false
	}

	alignCheck := diagnoseAccountAlignment(info)
	checks = append(checks, alignCheck)

	mgmtCheck := diagnoseManagementState(state)
	checks = append(checks, mgmtCheck)
	if mgmtCheck.Status == "error" {
		readyToRenew = false
	}

	liveTLS := probeLiveTLS(ctx, info.Domain, info.CloudCert())
	checks = append(checks, tlsCheckSummary(liveTLS))

	return &certshipv1.DiagnoseDomainResponse{
		Certificate:  item,
		ObservedAt:   formatObservedAt(obs.Result.ObservedAt),
		ReadyToRenew: readyToRenew,
		Checks:       checks,
		LiveTls:      liveTLS,
	}, nil
}

func diagnoseCloudBinding(res discovery.Result, info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	if !res.Deployable(info) {
		return &certshipv1.DiagnosticCheck{
			Name:            "cloud_binding",
			Status:          "error",
			Code:            "deploy_target_unconfirmed",
			Message:         "域名云端部署目标尚未确认或存在账号扫描覆盖缺失，暂不可执行续期",
			SuggestedAction: "检查相关云账号 OSS/CDN 权限并重试",
		}
	}
	acct := accountName(info.Account)
	msg := fmt.Sprintf("部署目标=%s，云账号=%s", info.DeployTarget(), acct)
	if info.Bucket != "" {
		msg += fmt.Sprintf("，Bucket=%s", info.Bucket)
	}
	return &certshipv1.DiagnosticCheck{
		Name:    "cloud_binding",
		Status:  "ok",
		Code:    "ok",
		Message: msg,
	}
}

func (s *Server) diagnoseTargetPreflight(ctx context.Context, info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	if info.Account == nil {
		return &certshipv1.DiagnosticCheck{
			Name:            "target_preflight",
			Status:          "error",
			Code:            "target_account_missing",
			Message:         "缺少目标云账号信息",
			SuggestedAction: "检查云账号配置后重试",
		}
	}
	if info.DeployTarget() == discovery.DeployTargetCDN {
		online, err := cdnpkg.NewManager(s.logger).CheckOnline(info.Account.AccessKeyID, info.Account.AccessKeySecret, info.Domain)
		if err != nil {
			detail := renewerr.Analyze(err)
			return &certshipv1.DiagnosticCheck{
				Name:            "target_preflight",
				Status:          "error",
				Code:            detail.Code,
				Message:         fmt.Sprintf("预检 CDN 域名失败: %v", err),
				SuggestedAction: detail.SuggestedAction,
			}
		}
		if !online {
			return &certshipv1.DiagnosticCheck{
				Name:            "target_preflight",
				Status:          "error",
				Code:            "cdn_domain_offline",
				Message:         fmt.Sprintf("域名在账号 %s 下并非 online 状态的 CDN 域名", info.Account.Name),
				SuggestedAction: "确认 CDN 域名状态为 online，或暂停托管",
			}
		}
		return &certshipv1.DiagnosticCheck{
			Name:    "target_preflight",
			Status:  "ok",
			Code:    "ok",
			Message: fmt.Sprintf("CDN 域名在账号 %s 下处于 online", info.Account.Name),
		}
	}

	cname, err := osspkg.NewScanner(s.logger).FindCname(ctx, info.Account, info.Bucket, info.Region, info.Domain)
	if err != nil {
		detail := renewerr.Analyze(err)
		return &certshipv1.DiagnosticCheck{
			Name:            "target_preflight",
			Status:          "error",
			Code:            detail.Code,
			Message:         fmt.Sprintf("预检 OSS CNAME 失败: %v", err),
			SuggestedAction: detail.SuggestedAction,
		}
	}
	if cname == nil {
		return &certshipv1.DiagnosticCheck{
			Name:            "target_preflight",
			Status:          "error",
			Code:            "oss_cname_not_found",
			Message:         fmt.Sprintf("域名已不在 bucket %s 自定义域名列表内", info.Bucket),
			SuggestedAction: "确认 OSS Bucket 自定义域名绑定状态",
		}
	}
	if cname.Status != "Enabled" {
		return &certshipv1.DiagnosticCheck{
			Name:            "target_preflight",
			Status:          "error",
			Code:            "oss_cname_disabled",
			Message:         fmt.Sprintf("域名在 bucket %s 上的状态为 %s（非 Enabled）", info.Bucket, cname.Status),
			SuggestedAction: "在 OSS 控制台确认 CNAME 绑定状态及所有权验证",
		}
	}
	return &certshipv1.DiagnosticCheck{
		Name:    "target_preflight",
		Status:  "ok",
		Code:    "ok",
		Message: fmt.Sprintf("OSS CNAME 正常绑定在 bucket %s (%s)", info.Bucket, info.Region),
	}
}

func diagnoseDNSOwnership(info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	switch info.DNSStatus {
	case discovery.DNSStatusExternalDNS:
		return &certshipv1.DiagnosticCheck{
			Name:            "dns_ownership",
			Status:          "error",
			Code:            string(discovery.IssueDNSExternal),
			Message:         fmt.Sprintf("权威 NS (%s) 不在阿里云，无法自动完成 DNS-01 挑战", strings.Join(info.DNSNameservers, ", ")),
			SuggestedAction: "将域名的权威 NS 迁回阿里云 DNS，或暂停托管该域名",
		}
	case discovery.DNSStatusUnmanagedAccount:
		return &certshipv1.DiagnosticCheck{
			Name:            "dns_ownership",
			Status:          "error",
			Code:            string(discovery.IssueDNSAccountMissing),
			Message:         fmt.Sprintf("Zone %s 指向阿里云 NS，但未在已接入云账号中匹配到", info.DNSZone),
			SuggestedAction: "在「云账号」中添加托管此 Zone 的阿里云账号并授予 AliDNS 权限",
		}
	case discovery.DNSStatusAmbiguous:
		return &certshipv1.DiagnosticCheck{
			Name:            "dns_ownership",
			Status:          "error",
			Code:            string(discovery.IssueDNSAmbiguous),
			Message:         fmt.Sprintf("多个已接入阿里云账号下同时存在 Zone %s", info.DNSZone),
			SuggestedAction: "清理冗余阿里云账号中的同名 Zone，保证归属唯一",
		}
	case discovery.DNSStatusUnknown:
		return &certshipv1.DiagnosticCheck{
			Name:            "dns_ownership",
			Status:          "error",
			Code:            string(discovery.IssueDNSUnknown),
			Message:         "未能探测到权威 DNS Zone 或 NS 记录",
			SuggestedAction: "检查公网递归 DNS 配置及域名权威解析状态",
		}
	case discovery.DNSStatusManaged:
		if slices.Contains(info.OwnershipIssues, discovery.IssueCrossAccountDNS) {
			return &certshipv1.DiagnosticCheck{
				Name:            "dns_ownership",
				Status:          "warn",
				Code:            string(discovery.IssueCrossAccountDNS),
				Message:         fmt.Sprintf("跨账号 DNS：部署账号为 %s，DNS Zone (%s) 位于 %s（可自动使用对应账号完成 DNS-01）", accountName(info.Account), info.DNSZone, accountName(info.DNSAccount)),
				SuggestedAction: "长期建议统一域名 DNS 与云资源归属到同一阿里云账号",
			}
		}
		return &certshipv1.DiagnosticCheck{
			Name:    "dns_ownership",
			Status:  "ok",
			Code:    "ok",
			Message: fmt.Sprintf("DNS Zone %s 由 %s 托管，与部署账号一致", info.DNSZone, accountName(info.DNSAccount)),
		}
	default:
		return &certshipv1.DiagnosticCheck{
			Name:    "dns_ownership",
			Status:  "warn",
			Code:    "dns_unknown",
			Message: "DNS 状态未识别",
		}
	}
}

func diagnoseAccountAlignment(info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	switch {
	case slices.Contains(info.OwnershipIssues, discovery.IssueCrossAccountCDNOSS):
		return &certshipv1.DiagnosticCheck{
			Name:            "account_alignment",
			Status:          "warn",
			Code:            string(discovery.IssueCrossAccountCDNOSS),
			Message:         fmt.Sprintf("CDN (%s) 与 OSS 源站 (%s) 分属不同阿里云账号", accountName(info.CDNAccount), accountName(info.OSSAccount)),
			SuggestedAction: "确认跨账号回源与证书归属是否符合预期",
		}
	case slices.Contains(info.OwnershipIssues, discovery.IssueOSSAccountMissing):
		return &certshipv1.DiagnosticCheck{
			Name:            "account_alignment",
			Status:          "warn",
			Code:            string(discovery.IssueOSSAccountMissing),
			Message:         "CDN 回源 Bucket 未归属任何已接入阿里云账号",
			SuggestedAction: "如该源站属于己方阿里云账号，请在「云账号」中补齐接入",
		}
	default:
		return &certshipv1.DiagnosticCheck{
			Name:    "account_alignment",
			Status:  "ok",
			Code:    "ok",
			Message: "OSS / CDN 账号配置一致",
		}
	}
}

func diagnoseManagementState(state *ent.Domain) *certshipv1.DiagnosticCheck {
	if state == nil {
		return &certshipv1.DiagnosticCheck{
			Name:    "management_state",
			Status:  "ok",
			Code:    "ok",
			Message: "域名处于自动托管状态",
		}
	}
	if !state.Managed {
		return &certshipv1.DiagnosticCheck{
			Name:            "management_state",
			Status:          "error",
			Code:            "domain_unmanaged",
			Message:         "域名已暂停托管",
			SuggestedAction: "调用 SetCertificateManaged 恢复托管后再执行续期",
		}
	}
	if state.BlockedReason != "" {
		code := state.ErrorCode
		if code == "" {
			code = "domain_blocked"
		}
		return &certshipv1.DiagnosticCheck{
			Name:            "management_state",
			Status:          "warn",
			Code:            code,
			Message:         fmt.Sprintf("自动续期已阻塞：%s（手动触发 CreateRenewTask 将清除阻塞并立即重试）", state.BlockedReason),
			SuggestedAction: "确认根因已修复后调用 CreateRenewTask 手动触发一次验证",
		}
	}
	if state.NextRetryAt != nil {
		return &certshipv1.DiagnosticCheck{
			Name:    "management_state",
			Status:  "warn",
			Code:    "retry_backoff",
			Message: fmt.Sprintf("处于退避窗口，下次自动重试时间为 %s", state.NextRetryAt.UTC().Format(time.RFC3339)),
		}
	}
	return &certshipv1.DiagnosticCheck{
		Name:    "management_state",
		Status:  "ok",
		Code:    "ok",
		Message: "托管中，无阻塞或退避",
	}
}

func probeLiveTLS(ctx context.Context, domainName string, cloudCert *discovery.CertInfo) *certshipv1.LiveTlsInfo {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // Diagnostic probe inspects expired/mismatched live certificates explicitly.
			ServerName:         domainName,
		},
	}
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(domainName, "443"))
	if err != nil {
		return &certshipv1.LiveTlsInfo{
			Reachable: false,
			Error:     err.Error(),
		}
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return &certshipv1.LiveTlsInfo{
			Reachable: false,
			Error:     "unexpected connection type",
		}
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return &certshipv1.LiveTlsInfo{
			Reachable: false,
			Error:     "对端未返回任何证书",
		}
	}
	leaf := certs[0]
	sum := sha256.Sum256(leaf.Raw)
	matchesCloud := false
	if cloudCert != nil {
		startDiff := leaf.NotBefore.Sub(cloudCert.ValidStartDate).Abs()
		endDiff := leaf.NotAfter.Sub(cloudCert.ValidEndDate).Abs()
		matchesCloud = startDiff < 24*time.Hour && endDiff < 24*time.Hour
	}

	return &certshipv1.LiveTlsInfo{
		Reachable:         true,
		Subject:           leaf.Subject.CommonName,
		Issuer:            leaf.Issuer.CommonName,
		Sans:              append([]string(nil), leaf.DNSNames...),
		NotBefore:         leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          leaf.NotAfter.UTC().Format(time.RFC3339),
		Sha256Fingerprint: hex.EncodeToString(sum[:]),
		MatchesCloudCert:  matchesCloud,
	}
}

func tlsCheckSummary(live *certshipv1.LiveTlsInfo) *certshipv1.DiagnosticCheck {
	if !live.Reachable {
		return &certshipv1.DiagnosticCheck{
			Name:            "live_tls",
			Status:          "warn",
			Code:            "live_tls_unreachable",
			Message:         fmt.Sprintf("443 端口探测失败: %s", live.Error),
			SuggestedAction: "确认域名公网解析、端口开放或是否仅限内网访问",
		}
	}
	if !live.MatchesCloudCert {
		return &certshipv1.DiagnosticCheck{
			Name:            "live_tls",
			Status:          "warn",
			Code:            "live_tls_mismatch",
			Message:         fmt.Sprintf("线上 443 返回证书（到期 %s）与云端当前记录不一致，可能处于生效延迟或解析指向外部源", live.NotAfter),
			SuggestedAction: "核对当前域名 CNAME 指向是否已切到对应 CDN/OSS 实例",
		}
	}
	return &certshipv1.DiagnosticCheck{
		Name:    "live_tls",
		Status:  "ok",
		Code:    "ok",
		Message: fmt.Sprintf("线上 443 证书与云端一致（到期 %s）", live.NotAfter),
	}
}

func filterCertificates(items []*certshipv1.CertificateItem, req *certshipv1.ListCertificatesRequest, now time.Time) []*certshipv1.CertificateItem {
	if req == nil {
		return items
	}
	accountFilter := strings.TrimSpace(req.GetAccountName())
	queryFilter := strings.ToLower(strings.TrimSpace(req.GetQuery()))
	statusFilter := strings.TrimSpace(req.GetStatus())
	issuesOnly := req.GetIssuesOnly()
	blockedOnly := req.GetBlockedOnly()
	unissuedOnly := req.GetUnissuedOnly()
	issueSet := make(map[string]struct{}, len(req.OwnershipIssues))
	for _, iss := range req.OwnershipIssues {
		if trimmed := strings.TrimSpace(iss); trimmed != "" {
			issueSet[trimmed] = struct{}{}
		}
	}
	hasExpiryFilter := req.ExpiringWithinDays != nil && *req.ExpiringWithinDays > 0
	var expiryCutoff time.Time
	if hasExpiryFilter {
		expiryCutoff = now.Add(time.Duration(*req.ExpiringWithinDays) * 24 * time.Hour)
	}
	hasManagedFilter := req.Managed != nil
	wantManaged := req.GetManaged()

	if accountFilter == "" && queryFilter == "" && statusFilter == "" && !issuesOnly && !blockedOnly && !unissuedOnly && len(issueSet) == 0 && !hasExpiryFilter && !hasManagedFilter {
		return items
	}

	filtered := make([]*certshipv1.CertificateItem, 0, len(items))
	for _, item := range items {
		if accountFilter != "" && !itemInvolvesAccount(item, accountFilter) {
			continue
		}
		if statusFilter != "" && item.Status != statusFilter {
			continue
		}
		if issuesOnly && len(item.OwnershipIssues) == 0 {
			continue
		}
		if blockedOnly && item.BlockedReason == "" {
			continue
		}
		if unissuedOnly && item.ExpiresAt != "" {
			continue
		}
		if len(issueSet) > 0 && !itemHasAnyIssue(item, issueSet) {
			continue
		}
		if hasManagedFilter && item.Managed != wantManaged {
			continue
		}
		if hasExpiryFilter && !itemExpiresBefore(item, expiryCutoff) {
			continue
		}
		if queryFilter != "" && !itemMatchesQuery(item, queryFilter) {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func itemInvolvesAccount(item *certshipv1.CertificateItem, account string) bool {
	return item.AccountName == account ||
		item.OssAccountName == account ||
		item.CdnAccountName == account ||
		item.DnsAccountName == account
}

func itemHasAnyIssue(item *certshipv1.CertificateItem, want map[string]struct{}) bool {
	for _, iss := range item.OwnershipIssues {
		if _, ok := want[iss]; ok {
			return true
		}
	}
	return false
}

func itemExpiresBefore(item *certshipv1.CertificateItem, cutoff time.Time) bool {
	if item.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, item.ExpiresAt)
	if err != nil {
		return false
	}
	return !t.After(cutoff)
}

func itemMatchesQuery(item *certshipv1.CertificateItem, q string) bool {
	fields := []string{
		item.Domain,
		item.Bucket,
		item.AccountName,
		item.OssAccountName,
		item.CdnAccountName,
		item.DnsAccountName,
		item.DnsZone,
		item.ErrorCode,
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// Local state only supplies IDs, intent, retry state and errors. Resource location
// and online certificate validity always come from this cloud observation.
func currentCertificates(snapshot discovery.Result, states map[string]*ent.Domain) []*certshipv1.CertificateItem {
	infos := append([]discovery.DomainInfo(nil), snapshot.Domains...)
	sort.Slice(infos, func(i, j int) bool {
		a, b := infos[i].CloudCert(), infos[j].CloudCert()
		if a == nil && b != nil {
			return true
		}
		if a != nil && b == nil {
			return false
		}
		if a != nil && b != nil && !a.ValidEndDate.Equal(b.ValidEndDate) {
			return a.ValidEndDate.Before(b.ValidEndDate)
		}
		return states[infos[i].Domain].ID < states[infos[j].Domain].ID
	})
	items := make([]*certshipv1.CertificateItem, 0, len(infos))
	for _, info := range infos {
		items = append(items, mapCertificateItem(info, states[info.Domain]))
	}
	return items
}

func mapCertificateItem(info discovery.DomainInfo, state *ent.Domain) *certshipv1.CertificateItem {
	item := &certshipv1.CertificateItem{
		Domain:          info.Domain,
		Bucket:          info.Bucket,
		Region:          info.Region,
		AccountName:     accountName(info.Account),
		DeployTarget:    string(info.DeployTarget()),
		Origin:          string(info.Origin),
		Status:          "pending",
		OssAccountName:  accountName(info.OSSAccount),
		CdnAccountName:  accountName(info.CDNAccount),
		DnsAccountName:  accountName(info.DNSAccount),
		DnsZone:         info.DNSZone,
		DnsStatus:       string(info.DNSStatus),
		DnsNameservers:  append([]string(nil), info.DNSNameservers...),
		OwnershipIssues: issueStrings(info.OwnershipIssues),
	}
	if state != nil {
		item.Id = state.ID
		item.Managed = state.Managed
		item.RetryCount = uint32(state.RetryCount)
		item.ErrorKind = string(state.ErrorKind)
		item.ErrorMessage = state.ErrorMessage
		item.ErrorCode = state.ErrorCode
		item.FailedAccount = state.FailedAccount
		item.BlockedReason = state.BlockedReason
		item.NextRetryAt = formatTime(state.NextRetryAt)
	}
	if cert := info.CloudCert(); cert != nil {
		item.IssuedAt = cert.ValidStartDate.UTC().Format(time.RFC3339)
		item.ExpiresAt = cert.ValidEndDate.UTC().Format(time.RFC3339)
		item.Status = "active"
		if !cert.ValidEndDate.After(time.Now()) {
			item.Status = "error"
		}
	}
	return item
}

func accountName(acc *ent.CloudAccount) string {
	if acc == nil {
		return ""
	}
	return acc.Name
}

func issueStrings(issues []discovery.OwnershipIssue) []string {
	if len(issues) == 0 {
		return nil
	}
	out := make([]string, len(issues))
	for i, issue := range issues {
		out[i] = string(issue)
	}
	return out
}

// SetCertificateManaged 暂停或恢复 certship 对该域名的托管。
//
// 这是"我不想让 certship 管这个域名"的正确表达方式——记录、历史和证书都留着,
// 只是不再自动签发续期。恢复托管时顺带清掉阻塞与退避,让它能立刻重新开始。
func (s *Server) SetCertificateManaged(ctx context.Context, req *certshipv1.SetCertificateManagedRequest) (*certshipv1.SetCertificateManagedResponse, error) {
	id := strings.TrimSpace(req.Id)
	domainName := strings.TrimSpace(req.GetDomain())
	if id == "" && domainName == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "id 或 domain 不能同时为空")
	}

	db := database.GetClient()
	var (
		record *ent.Domain
		err    error
	)
	if id != "" {
		record, err = db.Domain.Get(ctx, id)
	} else {
		record, err = db.Domain.Query().Where(domain.DomainEQ(domainName)).Only(ctx)
	}
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, connect.Errorf(connect.CodeNotFound, "域名记录不存在")
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	updater := record.Update().SetManaged(req.Managed)
	if req.Managed {
		updater = updater.
			SetBlockedReason("").
			SetErrorKind(domain.ErrorKindNone).
			SetErrorCode("").
			SetFailedAccount("").
			SetRetryCount(0).
			ClearNextRetryAt()
	}
	if err := updater.Exec(ctx); err != nil {
		s.logger.Error("更新托管状态失败", zap.String("domain", record.Domain), zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.logger.Info("域名托管状态已变更",
		zap.String("domain", record.Domain),
		zap.Bool("managed", req.Managed),
	)
	return &certshipv1.SetCertificateManagedResponse{}, nil
}

// formatTime 把可空时间格式化为 RFC3339,空值返回空串
func formatTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func formatObservedAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
