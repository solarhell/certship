package certificate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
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
	fcpkg "github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/internal/management"
	osspkg "github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/internal/renewal"
	"github.com/solarhell/certship/internal/renewerr"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
	"github.com/solarhell/certship/pkg/model"
)

// Option 调整 Server 访问云 API 的客户端参数。
type Option func(*Server)

// WithDiscoveryOptions 把 opts 传给云资源观测（[discovery.Run]），如私有化/测试 endpoint。
func WithDiscoveryOptions(opts ...discovery.Option) Option {
	return func(s *Server) { s.discovery = append(s.discovery, opts...) }
}

// WithPreflightOptions 把 OSS / CDN 客户端参数传给 DiagnoseDomain 的目标侧预检，如私有化/测试 endpoint。
func WithPreflightOptions(ossOpts []osspkg.ScannerOption, cdnOpts []cdnpkg.Option) Option {
	return func(s *Server) {
		s.ossOptions = append(s.ossOptions, ossOpts...)
		s.cdnOptions = append(s.cdnOptions, cdnOpts...)
	}
}

// WithFCOptions 把 FC 3.0 客户端参数传给 DiagnoseDomain 的目标侧预检。
func WithFCOptions(opts ...fcpkg.Option) Option {
	return func(s *Server) {
		s.fcOptions = append(s.fcOptions, opts...)
	}
}

func NewServer(opts ...Option) certshipv1connect.CertificateServiceHandler {
	s := &Server{logger: zap.L().Named("certificate"), discovery: nil, ossOptions: nil, cdnOptions: nil, fcOptions: nil}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

type Server struct {
	logger     *zap.Logger
	discovery  []discovery.Option
	ossOptions []osspkg.ScannerOption
	cdnOptions []cdnpkg.Option
	fcOptions  []fcpkg.Option
}

func (s *Server) ListCertificates(ctx context.Context, req *certshipv1.ListCertificatesRequest) (*certshipv1.ListCertificatesResponse, error) {
	if status := strings.TrimSpace(req.GetStatus()); status != "" {
		switch status {
		case certStatusActive, certStatusPending, certStatusError:
		default:
			return nil, connect.Errorf(connect.CodeInvalidArgument, "status 无效，仅支持 active / pending / error")
		}
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, req.GetForceRefresh(), s.discovery...)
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
	if req.GetCursor() != "" {
		id, decodeErr := model.DecodeCursor(req.GetCursor())
		if decodeErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "无效的分页游标")
		}
		found := false
		for i, item := range items {
			if item.GetId() == id {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "云资源列表已变化，请从第一页刷新")
		}
	}
	limit := model.NormalizeLimit(req.GetLimit())
	end := min(start+limit, len(items))
	response := &certshipv1.ListCertificatesResponse{
		Certificates:     items[start:end],
		TotalCount:       model.CountToUint64(len(items)),
		HasMore:          end < len(items),
		NextCursor:       nil,
		ObservedAt:       formatObservedAt(obs.Result.ObservedAt),
		FromCache:        obs.FromCache,
		CoverageComplete: obs.Result.Complete(),
	}
	if response.GetHasMore() {
		next := model.EncodeCursor(items[end-1].GetId())
		response.NextCursor = &next
	}
	return response, nil
}

func (s *Server) GetCertificate(ctx context.Context, req *certshipv1.GetCertificateRequest) (*certshipv1.GetCertificateResponse, error) {
	domainName := strings.TrimSpace(req.GetDomain())
	if domainName == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "domain 不能为空")
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, req.GetForceRefresh(), s.discovery...)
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
		recent = append(recent, &certshipv1.RenewTaskSummary{
			Id:           t.ID,
			Status:       string(t.Status),
			Trigger:      string(t.Trigger),
			ErrorCode:    t.ErrorCode,
			ErrorMessage: t.ErrorMessage,
			CreatedAt:    t.CreatedAt.UTC().Format(time.RFC3339),
			FinishedAt:   formatTime(t.FinishedAt),
			RenewBasis:   string(t.RenewBasis),
		})
	}

	return &certshipv1.GetCertificateResponse{
		Certificate: item,
		ObservedAt:  formatObservedAt(obs.Result.ObservedAt),
		FromCache:   obs.FromCache,
		RecentTasks: recent,
	}, nil
}

func (s *Server) DiagnoseDomain(ctx context.Context, req *certshipv1.DiagnoseDomainRequest) (*certshipv1.DiagnoseDomainResponse, error) {
	domainName := strings.TrimSpace(req.GetDomain())
	if domainName == "" {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "domain 不能为空")
	}

	obs, err := cloudstate.RefreshWithMeta(ctx, s.logger, true, s.discovery...)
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
	if bindingCheck.GetStatus() == statusError {
		readyToRenew = false
	}

	preflightCheck := s.diagnoseTargetPreflight(ctx, info)
	checks = append(checks, preflightCheck)
	if preflightCheck.GetStatus() == statusError {
		readyToRenew = false
	}

	dnsCheck := diagnoseDNSOwnership(info)
	checks = append(checks, dnsCheck)
	if dnsCheck.GetStatus() == statusError {
		readyToRenew = false
	}

	alignCheck := diagnoseAccountAlignment(info)
	checks = append(checks, alignCheck)

	mgmtCheck := diagnoseManagementState(state)
	checks = append(checks, mgmtCheck)
	if mgmtCheck.GetStatus() == statusError {
		readyToRenew = false
	}

	checks = append(checks, diagnoseRenewalSchedule(item, state, time.Now()))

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

// 诊断项名称与状态。
const (
	checkCloudBinding     = "cloud_binding"
	checkTargetPreflight  = "target_preflight"
	checkDNSOwnership     = "dns_ownership"
	checkAccountAlignment = "account_alignment"
	checkManagementState  = "management_state"
	checkRenewalSchedule  = "renewal_schedule"
	checkLiveTLS          = "live_tls"

	statusOK    = "ok"
	statusWarn  = "warn"
	statusError = "error"

	codeOK = "ok"
)

// 证书列表项的状态。
const (
	certStatusActive  = "active"
	certStatusPending = "pending"
	certStatusError   = "error"
)

// newCheck 构造一条诊断结果；suggestedAction 为空表示无需处理。
func newCheck(name, status, code, message, suggestedAction string) *certshipv1.DiagnosticCheck {
	return &certshipv1.DiagnosticCheck{
		Name:            name,
		Status:          status,
		Code:            code,
		Message:         message,
		SuggestedAction: suggestedAction,
	}
}

func diagnoseCloudBinding(res discovery.Result, info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	if !res.Deployable(info) {
		return newCheck(
			checkCloudBinding,
			statusError,
			"deploy_target_unconfirmed",
			"域名云端部署目标尚未确认或存在账号扫描覆盖缺失，暂不可执行续期",
			"检查相关云账号 OSS/CDN 权限并重试",
		)
	}
	acct := accountName(info.Account)
	msg := fmt.Sprintf("部署目标=%s，云账号=%s", info.DeployTarget(), acct)
	if info.Bucket != "" {
		msg += fmt.Sprintf("，Bucket=%s", info.Bucket)
	} else if info.DeployTarget() == discovery.DeployTargetFC && info.Region != "" {
		msg += fmt.Sprintf("，地域=%s", info.Region)
	}
	return newCheck(
		checkCloudBinding,
		statusOK,
		codeOK,
		msg,
		"",
	)
}

func (s *Server) diagnoseTargetPreflight(ctx context.Context, info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	if info.Account == nil {
		return newCheck(
			checkTargetPreflight,
			statusError,
			"target_account_missing",
			"缺少目标云账号信息",
			"检查云账号配置后重试",
		)
	}
	if info.DeployTarget() == discovery.DeployTargetCDN {
		online, err := cdnpkg.NewManager(s.logger, s.cdnOptions...).CheckOnline(info.Account.AccessKeyID, info.Account.AccessKeySecret, info.Domain)
		if err != nil {
			detail := renewerr.Analyze(err)
			return newCheck(
				checkTargetPreflight,
				statusError,
				detail.Code,
				fmt.Sprintf("预检 CDN 域名失败: %v", err),
				detail.SuggestedAction,
			)
		}
		if !online {
			return newCheck(
				checkTargetPreflight,
				statusError,
				"cdn_domain_offline",
				fmt.Sprintf("域名在账号 %s 下并非 online 状态的 CDN 域名", info.Account.Name),
				"确认 CDN 域名状态为 online，或暂停托管",
			)
		}
		return newCheck(
			checkTargetPreflight,
			statusOK,
			codeOK,
			fmt.Sprintf("CDN 域名在账号 %s 下处于 online", info.Account.Name),
			"",
		)
	}

	if info.DeployTarget() == discovery.DeployTargetFC {
		return s.diagnoseFCPreflight(info)
	}

	cname, err := osspkg.NewScanner(s.logger, s.ossOptions...).FindCname(ctx, info.Account, info.Bucket, info.Region, info.Domain)
	if err != nil && !errors.Is(err, osspkg.ErrCnameNotFound) {
		detail := renewerr.Analyze(err)
		return newCheck(
			checkTargetPreflight,
			statusError,
			detail.Code,
			fmt.Sprintf("预检 OSS CNAME 失败: %v", err),
			detail.SuggestedAction,
		)
	}
	if errors.Is(err, osspkg.ErrCnameNotFound) {
		return newCheck(
			checkTargetPreflight,
			statusError,
			"oss_cname_not_found",
			fmt.Sprintf("域名已不在 bucket %s 自定义域名列表内", info.Bucket),
			"确认 OSS Bucket 自定义域名绑定状态",
		)
	}
	if cname.Status != "Enabled" {
		return newCheck(
			checkTargetPreflight,
			statusError,
			"oss_cname_disabled",
			fmt.Sprintf("域名在 bucket %s 上的状态为 %s（非 Enabled）", info.Bucket, cname.Status),
			"在 OSS 控制台确认 CNAME 绑定状态及所有权验证",
		)
	}
	return newCheck(
		checkTargetPreflight,
		statusOK,
		codeOK,
		fmt.Sprintf("OSS CNAME 正常绑定在 bucket %s (%s)", info.Bucket, info.Region),
		"",
	)
}

func (s *Server) diagnoseFCPreflight(info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	detail, found, err := fcpkg.NewManager(s.logger, s.fcOptions...).GetDomain(info.Account.AccessKeyID, info.Account.AccessKeySecret, info.Region, info.Domain)
	if err != nil {
		errDetail := renewerr.Analyze(err)
		return newCheck(
			checkTargetPreflight,
			statusError,
			errDetail.Code,
			fmt.Sprintf("预检 FC 自定义域名失败: %v", err),
			errDetail.SuggestedAction,
		)
	}
	if !found {
		return newCheck(
			checkTargetPreflight,
			statusError,
			"fc_domain_not_found",
			fmt.Sprintf("域名已不在账号 %s (%s) 的 FC 自定义域名列表内", info.Account.Name, info.Region),
			"确认 FC 3.0 自定义域名绑定状态",
		)
	}
	msg := fmt.Sprintf("FC 自定义域名正常绑定在账号 %s (%s)", info.Account.Name, info.Region)
	if detail.Protocol != "" {
		msg += fmt.Sprintf("，协议=%s", detail.Protocol)
	}
	return newCheck(checkTargetPreflight, statusOK, codeOK, msg, "")
}

func diagnoseDNSOwnership(info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	switch info.DNSStatus {
	case discovery.DNSStatusExternalDNS:
		return newCheck(
			checkDNSOwnership,
			statusError,
			string(discovery.IssueDNSExternal),
			fmt.Sprintf("权威 NS (%s) 不在阿里云，无法自动完成 DNS-01 挑战", strings.Join(info.DNSNameservers, ", ")),
			"将域名的权威 NS 迁回阿里云 DNS，或暂停托管该域名",
		)
	case discovery.DNSStatusUnmanagedAccount:
		return newCheck(
			checkDNSOwnership,
			statusError,
			string(discovery.IssueDNSAccountMissing),
			fmt.Sprintf("Zone %s 指向阿里云 NS，但未在已接入云账号中匹配到", info.DNSZone),
			"在「云账号」中添加托管此 Zone 的阿里云账号并授予 AliDNS 权限",
		)
	case discovery.DNSStatusAmbiguous:
		return newCheck(
			checkDNSOwnership,
			statusError,
			string(discovery.IssueDNSAmbiguous),
			fmt.Sprintf("多个已接入阿里云账号下同时存在 Zone %s", info.DNSZone),
			"清理冗余阿里云账号中的同名 Zone，保证归属唯一",
		)
	case discovery.DNSStatusUnknown:
		return newCheck(
			checkDNSOwnership,
			statusError,
			string(discovery.IssueDNSUnknown),
			"未能探测到权威 DNS Zone 或 NS 记录",
			"检查公网递归 DNS 配置及域名权威解析状态",
		)
	case discovery.DNSStatusManaged:
		if slices.Contains(info.OwnershipIssues, discovery.IssueCrossAccountDNS) {
			return newCheck(
				checkDNSOwnership,
				statusWarn,
				string(discovery.IssueCrossAccountDNS),
				fmt.Sprintf("跨账号 DNS：部署账号为 %s，DNS Zone (%s) 位于 %s（可自动使用对应账号完成 DNS-01）", accountName(info.Account), info.DNSZone, accountName(info.DNSAccount)),
				"长期建议统一域名 DNS 与云资源归属到同一阿里云账号",
			)
		}
		return newCheck(
			checkDNSOwnership,
			statusOK,
			codeOK,
			fmt.Sprintf("DNS Zone %s 由 %s 托管，与部署账号一致", info.DNSZone, accountName(info.DNSAccount)),
			"",
		)
	default:
		return newCheck(
			checkDNSOwnership,
			statusWarn,
			"dns_unknown",
			"DNS 状态未识别",
			"",
		)
	}
}

func diagnoseAccountAlignment(info discovery.DomainInfo) *certshipv1.DiagnosticCheck {
	switch {
	case slices.Contains(info.OwnershipIssues, discovery.IssueCrossAccountCDNOSS):
		return newCheck(
			checkAccountAlignment,
			statusWarn,
			string(discovery.IssueCrossAccountCDNOSS),
			fmt.Sprintf("CDN (%s) 与 OSS 源站 (%s) 分属不同阿里云账号", accountName(info.CDNAccount), accountName(info.OSSAccount)),
			"确认跨账号回源与证书归属是否符合预期",
		)
	case slices.Contains(info.OwnershipIssues, discovery.IssueOSSAccountMissing):
		return newCheck(
			checkAccountAlignment,
			statusWarn,
			string(discovery.IssueOSSAccountMissing),
			"CDN 回源 Bucket 未归属任何已接入阿里云账号",
			"如该源站属于己方阿里云账号，请在「云账号」中补齐接入",
		)
	default:
		return newCheck(
			checkAccountAlignment,
			statusOK,
			codeOK,
			"OSS / CDN 账号配置一致",
			"",
		)
	}
}

func diagnoseManagementState(state *ent.Domain) *certshipv1.DiagnosticCheck {
	if state == nil {
		return newCheck(
			checkManagementState,
			statusOK,
			codeOK,
			"域名处于自动托管状态",
			"",
		)
	}
	if !state.Managed {
		return newCheck(
			checkManagementState,
			statusError,
			"domain_unmanaged",
			"域名已暂停托管",
			"调用 SetCertificateManaged 恢复托管后再执行续期",
		)
	}
	if state.BlockedReason != "" {
		code := state.ErrorCode
		if code == "" {
			code = "domain_blocked"
		}
		return newCheck(
			checkManagementState,
			statusWarn,
			code,
			fmt.Sprintf("自动续期已阻塞：%s（手动触发 CreateRenewTask 将清除阻塞并立即重试）", state.BlockedReason),
			"确认根因已修复后调用 CreateRenewTask 手动触发一次验证",
		)
	}
	if state.NextRetryAt != nil {
		return newCheck(
			checkManagementState,
			statusWarn,
			"retry_backoff",
			fmt.Sprintf("处于退避窗口，下次自动重试时间为 %s", state.NextRetryAt.UTC().Format(time.RFC3339)),
			"",
		)
	}
	return newCheck(
		checkManagementState,
		statusOK,
		codeOK,
		"托管中，无阻塞或退避",
		"",
	)
}

// renewalHold 说明自动续期当前为何不会执行:暂停托管、已阻塞或处于退避窗口;都不是时返回空串。
func renewalHold(item *certshipv1.CertificateItem, state *ent.Domain, now time.Time) string {
	switch {
	case !item.GetManaged():
		return "暂停托管"
	case state != nil && state.BlockedReason != "":
		return "自动续期已阻塞"
	case state != nil && state.NextRetryAt != nil && state.NextRetryAt.After(now):
		return "退避至 " + state.NextRetryAt.UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

// nextScan 说明立即续期类计划何时执行。
func nextScan(item *certshipv1.CertificateItem, state *ent.Domain, now time.Time) string {
	switch {
	case !item.GetManaged():
		return "恢复托管后下一轮扫描即续期"
	case state != nil && state.BlockedReason != "":
		return "但自动续期已阻塞，需手动触发 CreateRenewTask"
	case state != nil && state.NextRetryAt != nil && state.NextRetryAt.After(now):
		return "退避结束（" + state.NextRetryAt.UTC().Format(time.RFC3339) + "）后的下一轮扫描续期"
	default:
		return "下一轮扫描即续期"
	}
}

// diagnoseRenewalSchedule 说明下次续期的时间与依据;ARI 查询出错时给出警告,但不阻止续期。
func diagnoseRenewalSchedule(item *certshipv1.CertificateItem, state *ent.Domain, now time.Time) *certshipv1.DiagnosticCheck {
	var message string
	switch renewal.Basis(item.GetRenewBasis()) {
	case renewal.BasisUnknown:
		return newCheck(checkRenewalSchedule, statusWarn, "cloud_cert_unknown",
			"云上证书查询失败，无法确定续期时间，本轮不会自动续期",
			"检查云账号权限或稍后重新诊断")
	case renewal.BasisMissing:
		message = "云上没有证书，" + nextScan(item, state, now)
	case renewal.BasisExpired:
		message = "云上证书已过期，" + nextScan(item, state, now)
	case renewal.BasisUndeployed:
		message = "本地已有更新的证书尚未上线（通常是上次部署失败），" + nextScan(item, state, now)
	case renewal.BasisARI:
		message = fmt.Sprintf("按 CA 的 ARI 建议窗口（%s ~ %s）在 %s 续期", item.GetAriWindowStart(), item.GetAriWindowEnd(), item.GetRenewAt())
		if item.GetAriExplanationUrl() != "" {
			message += "；CA 说明：" + item.GetAriExplanationUrl()
		}
	case renewal.BasisLifetime:
		message = fmt.Sprintf("按证书寿命（到期前 min(寿命/3, 30 天)）在 %s 续期", item.GetRenewAt())
	default:
		message = "续期时间：" + item.GetRenewAt()
	}
	if basis := renewal.Basis(item.GetRenewBasis()); basis == renewal.BasisARI || basis == renewal.BasisLifetime {
		if hold := renewalHold(item, state, now); hold != "" {
			message += "（" + hold + "，期间不会自动续期）"
		}
	}
	if item.GetAriError() != "" {
		return newCheck(checkRenewalSchedule, statusWarn, "ari_unavailable",
			message+"；最近一次查询 ARI 失败："+item.GetAriError(),
			"无需处理：ARI 不可用时按证书寿命续期，CA 恢复后自动改回 ARI")
	}
	return newCheck(checkRenewalSchedule, statusOK, codeOK, message, "")
}

func probeLiveTLS(ctx context.Context, domainName string, cloudCert *discovery.CertInfo) *certshipv1.LiveTlsInfo {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	netDialer := new(net.Dialer)
	netDialer.Timeout = 5 * time.Second
	dialer := &tls.Dialer{
		NetDialer: netDialer,
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // Diagnostic probe inspects expired/mismatched live certificates explicitly.
			ServerName:         domainName,
		},
	}
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(domainName, "443"))
	if err != nil {
		return unreachableTLS(err.Error())
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return unreachableTLS("unexpected connection type")
	}
	certs := tlsConn.ConnectionState().PeerCertificates

	if len(certs) == 0 {
		return unreachableTLS("对端未返回任何证书")
	}
	state := tlsConn.ConnectionState()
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
		Error:             "",
		TlsVersion:        tls.VersionName(state.Version),
		KeyExchange:       keyExchangeName(state.CurveID),
		PostQuantum:       isPostQuantum(state.CurveID),
	}
}

// keyExchangeName 返回密钥交换组名称;TLS 1.2 RSA 密钥交换等没有组时为空。
func keyExchangeName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return id.String()
}

// isPostQuantum 报告密钥交换组是否为后量子混合算法。
func isPostQuantum(id tls.CurveID) bool {
	switch id { //nolint:exhaustive // 只列出后量子混合组
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// unreachableTLS 表示 443 探测失败的结果。
func unreachableTLS(reason string) *certshipv1.LiveTlsInfo {
	return &certshipv1.LiveTlsInfo{
		Reachable:         false,
		Subject:           "",
		Issuer:            "",
		Sans:              nil,
		NotBefore:         "",
		NotAfter:          "",
		Sha256Fingerprint: "",
		MatchesCloudCert:  false,
		Error:             reason,
		TlsVersion:        "",
		KeyExchange:       "",
		PostQuantum:       false,
	}
}

func tlsCheckSummary(live *certshipv1.LiveTlsInfo) *certshipv1.DiagnosticCheck {
	if !live.GetReachable() {
		return newCheck(
			checkLiveTLS,
			statusWarn,
			"live_tls_unreachable",
			fmt.Sprintf("443 端口探测失败: %s", live.GetError()),
			"确认域名公网解析、端口开放或是否仅限内网访问",
		)
	}
	if !live.GetMatchesCloudCert() {
		return newCheck(
			checkLiveTLS,
			statusWarn,
			"live_tls_mismatch",
			fmt.Sprintf("线上 443 返回证书（到期 %s）与云端当前记录不一致，可能处于生效延迟或解析指向外部源", live.GetNotAfter()),
			"核对当前域名 CNAME 指向是否已切到对应 CDN/OSS 实例",
		)
	}
	return newCheck(
		checkLiveTLS,
		statusOK,
		codeOK,
		fmt.Sprintf("线上 443 证书与云端一致（到期 %s）", live.GetNotAfter()),
		"",
	)
}

// certFilter 是 ListCertificates 的筛选条件，零值表示不过滤。
type certFilter struct {
	account      string
	query        string
	status       string
	issuesOnly   bool
	blockedOnly  bool
	unissuedOnly bool
	issues       map[string]struct{}
	hasExpiry    bool
	expiryCutoff time.Time
	hasManaged   bool
	wantManaged  bool
}

func newCertFilter(req *certshipv1.ListCertificatesRequest, now time.Time) certFilter {
	issueSet := make(map[string]struct{}, len(req.GetOwnershipIssues()))
	for _, iss := range req.GetOwnershipIssues() {
		if trimmed := strings.TrimSpace(iss); trimmed != "" {
			issueSet[trimmed] = struct{}{}
		}
	}
	f := certFilter{
		account:      strings.TrimSpace(req.GetAccountName()),
		query:        strings.ToLower(strings.TrimSpace(req.GetQuery())),
		status:       strings.TrimSpace(req.GetStatus()),
		issuesOnly:   req.GetIssuesOnly(),
		blockedOnly:  req.GetBlockedOnly(),
		unissuedOnly: req.GetUnissuedOnly(),
		issues:       issueSet,
		hasExpiry:    req.ExpiringWithinDays != nil && req.GetExpiringWithinDays() > 0,
		expiryCutoff: time.Time{},
		hasManaged:   req.Managed != nil,
		wantManaged:  req.GetManaged(),
	}
	if f.hasExpiry {
		f.expiryCutoff = now.Add(time.Duration(req.GetExpiringWithinDays()) * 24 * time.Hour)
	}
	return f
}

// empty 报告是否没有任何筛选条件。
func (f certFilter) empty() bool {
	return f.account == "" && f.query == "" && f.status == "" &&
		!f.issuesOnly && !f.blockedOnly && !f.unissuedOnly &&
		len(f.issues) == 0 && !f.hasExpiry && !f.hasManaged
}

// matchesFlags 检查状态、问题、阻塞、签发与托管类条件。
func (f certFilter) matchesFlags(item *certshipv1.CertificateItem) bool {
	switch {
	case f.status != "" && item.GetStatus() != f.status:
		return false
	case f.issuesOnly && len(item.GetOwnershipIssues()) == 0:
		return false
	case f.blockedOnly && item.GetBlockedReason() == "":
		return false
	case f.unissuedOnly && item.GetExpiresAt() != "":
		return false
	case len(f.issues) > 0 && !itemHasAnyIssue(item, f.issues):
		return false
	case f.hasManaged && item.GetManaged() != f.wantManaged:
		return false
	default:
		return true
	}
}

func (f certFilter) matches(item *certshipv1.CertificateItem) bool {
	if f.account != "" && !itemInvolvesAccount(item, f.account) {
		return false
	}
	if !f.matchesFlags(item) {
		return false
	}
	if f.hasExpiry && !itemExpiresBefore(item, f.expiryCutoff) {
		return false
	}
	return f.query == "" || itemMatchesQuery(item, f.query)
}

func filterCertificates(items []*certshipv1.CertificateItem, req *certshipv1.ListCertificatesRequest, now time.Time) []*certshipv1.CertificateItem {
	if req == nil {
		return items
	}
	f := newCertFilter(req, now)
	if f.empty() {
		return items
	}
	filtered := make([]*certshipv1.CertificateItem, 0, len(items))
	for _, item := range items {
		if f.matches(item) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func itemInvolvesAccount(item *certshipv1.CertificateItem, account string) bool {
	return item.GetAccountName() == account ||
		item.GetOssAccountName() == account ||
		item.GetCdnAccountName() == account ||
		item.GetFcAccountName() == account ||
		item.GetDnsAccountName() == account
}

func itemHasAnyIssue(item *certshipv1.CertificateItem, want map[string]struct{}) bool {
	for _, iss := range item.GetOwnershipIssues() {
		if _, ok := want[iss]; ok {
			return true
		}
	}
	return false
}

func itemExpiresBefore(item *certshipv1.CertificateItem, cutoff time.Time) bool {
	if item.GetExpiresAt() == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, item.GetExpiresAt())
	if err != nil {
		return false
	}
	return !t.After(cutoff)
}

func itemMatchesQuery(item *certshipv1.CertificateItem, q string) bool {
	fields := []string{
		item.GetDomain(),
		item.GetBucket(),
		item.GetAccountName(),
		item.GetOssAccountName(),
		item.GetCdnAccountName(),
		item.GetFcAccountName(),
		item.GetDnsAccountName(),
		item.GetDnsZone(),
		item.GetErrorCode(),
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
	// 本地状态字段在 state 非空时填充，证书时间与状态在有云端证书时填充
	item := &certshipv1.CertificateItem{
		Id:                "",
		Domain:            info.Domain,
		Bucket:            info.Bucket,
		Region:            info.Region,
		AccountName:       accountName(info.Account),
		Status:            certStatusPending,
		IssuedAt:          "",
		ExpiresAt:         "",
		ErrorMessage:      "",
		DeployTarget:      string(info.DeployTarget()),
		BlockedReason:     "",
		Origin:            string(info.Origin),
		Managed:           false,
		RetryCount:        0,
		NextRetryAt:       "",
		ErrorKind:         "",
		OssAccountName:    accountName(info.OSSAccount),
		CdnAccountName:    accountName(info.CDNAccount),
		DnsAccountName:    accountName(info.DNSAccount),
		DnsZone:           info.DNSZone,
		DnsStatus:         string(info.DNSStatus),
		DnsNameservers:    append([]string(nil), info.DNSNameservers...),
		OwnershipIssues:   issueStrings(info.OwnershipIssues),
		ErrorCode:         "",
		FailedAccount:     "",
		RenewAt:           "",
		RenewBasis:        "",
		AriWindowStart:    "",
		AriWindowEnd:      "",
		AriExplanationUrl: "",
		AriCheckedAt:      "",
		AriError:          "",
		FcAccountName:     accountName(info.FCAccount),
	}
	now := time.Now()
	plan := management.PlanFor(info, state, now)
	if !plan.RenewAt.IsZero() {
		item.RenewAt = plan.RenewAt.UTC().Format(time.RFC3339)
	}
	item.RenewBasis = string(plan.Basis)
	if state != nil && plan.CertID != "" && state.AriCertID == plan.CertID {
		item.AriWindowStart = formatTime(state.AriWindowStart)
		item.AriWindowEnd = formatTime(state.AriWindowEnd)
		item.AriExplanationUrl = state.AriExplanationURL
		item.AriCheckedAt = formatTime(state.AriCheckedAt)
		item.AriError = state.AriError
	}
	if state != nil {
		item.Id = state.ID
		item.Managed = state.Managed
		item.RetryCount = model.ClampUint32(state.RetryCount)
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
		item.Status = certStatusActive
		if !cert.ValidEndDate.After(now) {
			item.Status = certStatusError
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
	id := strings.TrimSpace(req.GetId())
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

	updater := record.Update().SetManaged(req.GetManaged())
	if req.GetManaged() {
		updater = updater.
			SetBlockedReason("").
			SetErrorKind(domain.ErrorKindNone).
			SetErrorCode("").
			SetFailedAccount("").
			SetRetryCount(0).
			ClearNextRetryAt()
	}
	if err = updater.Exec(ctx); err != nil {
		s.logger.Error("更新托管状态失败", zap.String("domain", record.Domain), zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.logger.Info("域名托管状态已变更",
		zap.String("domain", record.Domain),
		zap.Bool("managed", req.GetManaged()),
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
