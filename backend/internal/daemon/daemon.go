package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/alert"
	alidnsutil "github.com/solarhell/certship/internal/alidns"
	cdnpkg "github.com/solarhell/certship/internal/cdn"
	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/discovery"
	fcpkg "github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/internal/renewal"
	"github.com/solarhell/certship/internal/renewerr"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
	entcloudaccount "github.com/solarhell/certship/pkg/ent/cloudaccount"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
	"github.com/solarhell/certship/pkg/ent/renewtask"
	"github.com/solarhell/certship/pkg/model"
)

// renewConcurrency 同时执行的续期任务数。
// 压得低是因为每个任务都要写阿里云 DNS 记录并向 CA 发起订单,两边都有速率限制。
const renewConcurrency = 4

// Option 调整 Daemon 访问云端的方式，主要用于把云 API 指向自定义端点。
type Option func(*Daemon)

// WithDiscoveryOptions 透传给云资源盘点（discovery.Run）的选项。
func WithDiscoveryOptions(opts ...discovery.Option) Option {
	return func(d *Daemon) { d.discovery = append(d.discovery, opts...) }
}

// WithAliDNSOptions 设置定位 DNS 账号时创建 AliDNS 客户端的选项。
func WithAliDNSOptions(opts ...alidnsutil.Option) Option {
	return func(d *Daemon) { d.alidnsOptions = append(d.alidnsOptions, opts...) }
}

// WithACMEOptions 设置创建 ACME 客户端的选项,用于测试接入本地 CA。
func WithACMEOptions(opts ...acme.Option) Option {
	return func(d *Daemon) { d.acmeOptions = append(d.acmeOptions, opts...) }
}

// WithTargetOptions 设置部署与预检时创建 OSS 与 CDN 客户端的选项。
func WithTargetOptions(ossOpts []oss.ScannerOption, cdnOpts []cdnpkg.Option) Option {
	return func(d *Daemon) {
		d.ossOptions = append(d.ossOptions, ossOpts...)
		d.cdnOptions = append(d.cdnOptions, cdnOpts...)
	}
}

// WithFCOptions 设置部署与预检时创建 FC 3.0 客户端的选项。
func WithFCOptions(opts ...fcpkg.Option) Option {
	return func(d *Daemon) { d.fcOptions = append(d.fcOptions, opts...) }
}

type Daemon struct {
	logger          *zap.Logger
	inflight        sync.Map
	discovery       []discovery.Option
	ossOptions      []oss.ScannerOption
	cdnOptions      []cdnpkg.Option
	fcOptions       []fcpkg.Option
	acmeOptions     []acme.Option
	alidnsOptions   []alidnsutil.Option
	settingsChanged chan struct{}
}

func New(logger *zap.Logger, opts ...Option) *Daemon {
	d := &Daemon{
		logger:          logger,
		inflight:        sync.Map{},
		discovery:       nil,
		ossOptions:      nil,
		cdnOptions:      nil,
		fcOptions:       nil,
		acmeOptions:     nil,
		alidnsOptions:   nil,
		settingsChanged: make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// ReloadSettings 通知守护进程重新读取 scan_interval 并立即调整定时器，无需重启服务。
func (d *Daemon) ReloadSettings() {
	if d.settingsChanged == nil {
		return
	}
	select {
	case d.settingsChanged <- struct{}{}:
	default:
	}
}

func (d *Daemon) Run(ctx context.Context) error {
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		return fmt.Errorf("从数据库读取配置失败: %w", err)
	}

	interval, err := database.ParseScanInterval(settings.ScanInterval)
	if err != nil {
		return err
	}

	d.logger.Info("certship 启动",
		zap.Duration("scan_interval", interval),
		zap.String("acme_profile", string(settings.AcmeProfile)),
	)

	d.cycle(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	syncInterval := func() {
		latest, getErr := database.GetAppSettings(ctx)
		if getErr != nil {
			d.logger.Warn("重新读取扫描间隔失败", zap.Error(getErr))
			return
		}
		nextInterval, parseErr := database.ParseScanInterval(latest.ScanInterval)
		if parseErr != nil {
			d.logger.Warn("解析扫描间隔失败", zap.String("scan_interval", latest.ScanInterval), zap.Error(parseErr))
			return
		}
		if nextInterval != interval {
			d.logger.Info("扫描间隔已更新",
				zap.Duration("old_interval", interval),
				zap.Duration("new_interval", nextInterval),
			)
			interval = nextInterval
			ticker.Reset(interval)
		}
	}

	for {
		select {
		case <-ticker.C:
			d.cycle(ctx)
			syncInterval()
		case <-d.settingsChanged:
			syncInterval()
		case <-ctx.Done():
			d.logger.Info("certship 正在停止")
			return nil
		}
	}
}

// ExecuteTaskByID 按任务 ID 立即执行（供 API 层调用）
func (d *Daemon) ExecuteTaskByID(ctx context.Context, taskID string) error {
	db := database.GetClient()
	task, err := db.RenewTask.Get(ctx, taskID)
	if err != nil {
		return fmt.Errorf("查询任务失败: %w", err)
	}
	if task.Status != renewtask.StatusPending {
		return fmt.Errorf("任务状态为 %s，只能执行 pending 状态的任务", task.Status)
	}
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		return fmt.Errorf("读取配置失败: %w", err)
	}
	acmeMgr := d.newACMEManager()
	account, err := d.ensureACMEAccount(ctx, acmeMgr, settings)
	if err != nil {
		return err
	}
	d.executeTask(ctx, task, acmeMgr, account, settings)
	return nil
}

func (d *Daemon) newACMEManager() *acme.Manager {
	return acme.NewManager(d.logger, d.acmeOptions...)
}

// ensureACMEAccount 取出(或首次注册)ACME 账号并持久化。
//
// 单独做一次的原因:并发续期时若每个任务各自注册,会重复向 CA 建账号,
// 还会各自把不同的账号密钥写回同一行配置。
func (d *Daemon) ensureACMEAccount(ctx context.Context, mgr *acme.Manager, settings *ent.AppSettings) (*acme.Account, error) {
	account, err := mgr.EnsureAccount(ctx, settings.AcmeAccountKey, settings.AcmeRegistration)
	if err != nil {
		return nil, fmt.Errorf("准备 ACME 账号失败: %w", err)
	}
	if account.Registered {
		if saveErr := database.SaveACMEAccount(ctx, account.KeyPEM, account.RegistrationJSON); saveErr != nil {
			d.logger.Warn("保存 ACME 账号信息失败", zap.Error(saveErr))
		}
	}
	return account, nil
}

// cycle observes cloud resources, joins local intent, repairs deployment and renews.
func (d *Daemon) cycle(ctx context.Context) {
	d.logger.Info("开始扫描周期")
	settings, err := database.GetAppSettings(ctx)
	if err != nil {
		d.logger.Error("读取配置失败", zap.Error(err))
		return
	}
	snapshot, err := cloudstate.Refresh(ctx, d.logger, true, d.discovery...)
	if err != nil {
		d.logger.Error("获取云资源失败", zap.Error(err))
		return
	}
	if _, err = management.Load(ctx, snapshot); err != nil {
		d.logger.Error("读取托管设置失败", zap.Error(err))
		return
	}
	d.logger.Info("云资源观测完成", zap.Int("domain_count", len(snapshot.Domains)), zap.Bool("complete", snapshot.Complete()))
	d.checkAndRedeploy(ctx, snapshot)
	d.renewCerts(ctx, settings, snapshot)
	d.pruneAuditLogs(ctx)
	d.logger.Info("扫描周期完成")
}

const auditLogRetention = 90 * 24 * time.Hour

func (d *Daemon) pruneAuditLogs(ctx context.Context) {
	cutoff := time.Now().UTC().Add(-auditLogRetention)
	deleted, err := database.GetClient().APIAuditLog.Delete().
		Where(apiauditlog.CreatedAtLT(cutoff)).
		Exec(ctx)
	if err != nil {
		d.logger.Warn("清理过期审计日志失败", zap.Error(err))
		return
	}
	if deleted > 0 {
		d.logger.Info("已清理过期审计日志", zap.Int("deleted", deleted))
	}
}

// notifyDomainState 在状态确实变化（或异常持续足够久）时才发通知
func (d *Daemon) notifyDomainState(ctx context.Context, domainName string, state alert.State, text string) {
	db := database.GetClient()
	dom, err := db.Domain.Query().Where(entdomain.DomainEQ(domainName)).Only(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	if !alert.ShouldNotify(alert.State(dom.NotifiedState), dom.LastNotifiedAt, state, now) {
		return
	}
	database.SendToAllFeishuChannels(ctx, text, d.logger)
	if err = dom.Update().
		SetNotifiedState(string(state)).
		SetLastNotifiedAt(now).
		Exec(ctx); err != nil {
		d.logger.Warn("更新通知状态失败", zap.String("domain", domainName), zap.Error(err))
	}
}

// checkAndRedeploy acts only on current cloud bindings and independently validated
// local certificate material. Database resource fields never select the target.
func (d *Daemon) checkAndRedeploy(ctx context.Context, snapshot discovery.Result) {
	states, err := management.Load(ctx, snapshot)
	if err != nil {
		d.logger.Error("读取托管设置失败", zap.Error(err))
		return
	}
	now := time.Now()
	for _, info := range snapshot.Domains {
		if ctx.Err() != nil {
			return
		}
		dom := states[info.Domain]
		cert, ok := canRedeploy(dom, info, snapshot, now)
		if !ok {
			continue
		}
		tl := &taskLog{ctx: ctx, task: nil, entries: nil}
		if err = d.preflight(ctx, info, tl); err != nil {
			d.logger.Warn("跳过证书补部署", zap.String("domain", dom.Domain), zap.Error(err))
			continue
		}
		if err = d.deploy(ctx, info, dom.CertPem, dom.KeyPem, tl); err != nil {
			d.logger.Warn("补部署证书失败", zap.String("domain", dom.Domain), zap.Error(err))
			continue
		}
		d.logger.Info("补部署证书成功", zap.String("domain", dom.Domain))
		if dom.Status != entdomain.StatusActive || dom.ErrorMessage != "" || dom.ErrorCode != "" || dom.FailedAccount != "" || dom.ErrorKind != entdomain.ErrorKindNone || dom.RetryCount > 0 || dom.NextRetryAt != nil {
			if err = dom.Update().
				SetStatus(entdomain.StatusActive).
				SetErrorMessage("").
				SetErrorCode("").
				SetFailedAccount("").
				SetErrorKind(entdomain.ErrorKindNone).
				SetRetryCount(0).
				ClearNextRetryAt().
				Exec(ctx); err != nil {
				d.logger.Warn("更新补部署域名状态失败", zap.String("domain", dom.Domain), zap.Error(err))
			}
		}
		d.notifyDomainState(ctx, dom.Domain, alert.StateOK,
			fmt.Sprintf("✅ 证书部署成功\n域名: %s\n到期时间: %s", dom.Domain, cert.NotAfter.Format("2006-01-02")))
	}
}

// renewCerts 刷新 ARI 建议,为到续期时间的域名创建任务,然后执行所有 pending 任务。
//
// ACME 账号不可用时跳过 ARI 与执行,但照常按寿命规则建任务,账号恢复后的下一轮即可执行。
func (d *Daemon) renewCerts(ctx context.Context, settings *ent.AppSettings, snapshot discovery.Result) {
	acmeMgr := d.newACMEManager()
	account, err := d.ensureACMEAccount(ctx, acmeMgr, settings)
	if err != nil {
		d.logger.Error("准备 ACME 账号失败,本轮跳过 ARI 查询与续期执行", zap.Error(err))
	} else {
		d.refreshRenewalInfo(ctx, acmeMgr, account, snapshot)
	}
	d.createRenewTasks(ctx, snapshot)
	if account != nil {
		d.executePendingTasks(ctx, acmeMgr, account, settings)
	}
}

// createRenewTasks 查询到续期时间的域名(规则见 renewal 包)，为每个创建 pending 任务。
//
// 过滤掉四类域名：云上已消失的、被人工暂停托管的、已阻塞待人工处理的、还在退避窗口里的。
func (d *Daemon) createRenewTasks(ctx context.Context, snapshot discovery.Result) {
	db := database.GetClient()
	now := time.Now()

	domains, err := db.Domain.Query().
		Where(
			entdomain.ManagedEQ(true),
			// blocked_reason 是可空字段:从未被阻塞过的记录存的是 NULL 而不是空串，
			// 只写 EQ("") 会把它们统统排除在续期之外
			entdomain.Or(
				entdomain.BlockedReasonIsNil(),
				entdomain.BlockedReasonEQ(""),
			),
			entdomain.Or(
				entdomain.NextRetryAtIsNil(),
				entdomain.NextRetryAtLTE(now),
			),
		).
		All(ctx)
	if err != nil {
		d.logger.Error("查询待续期域名失败", zap.Error(err))
		return
	}

	if len(domains) == 0 {
		return
	}

	// 查询已有 pending/running 任务中涉及的域名，避免重复创建
	existingTasks, err := db.RenewTask.Query().
		Where(
			renewtask.StatusIn(renewtask.StatusPending, renewtask.StatusRunning),
		).
		All(ctx)
	if err != nil {
		d.logger.Error("查询现有任务失败", zap.Error(err))
		return
	}

	busyDomains := make(map[string]bool)
	for _, t := range existingTasks {
		busyDomains[t.Domain] = true
	}

	allAccounts, err := db.CloudAccount.Query().Where(entcloudaccount.EnabledEQ(true)).All(ctx)
	if err != nil {
		d.logger.Error("查询启用的云账号失败", zap.Error(err))
		return
	}

	resolvers := database.DNSResolvers(ctx)

	// 为每个需要续期且不在处理中的域名创建独立任务
	for _, dom := range domains {
		info, seen := snapshot.Lookup(dom.Domain)
		if !seen || !snapshot.Deployable(info) || !info.CertKnown {
			continue
		}
		plan := management.PlanFor(info, dom, now)
		if !plan.Due(now) {
			continue
		}
		if busyDomains[dom.Domain] {
			continue
		}

		if !d.dnsReady(ctx, dom, plan.Basis, allAccounts, resolvers) {
			continue
		}

		createErr := db.RenewTask.Create().
			SetDomain(dom.Domain).
			SetTrigger(renewtask.TriggerAuto).
			SetRenewBasis(renewtask.RenewBasis(plan.Basis)).
			Exec(ctx)
		if createErr != nil {
			d.logger.Warn("创建续期任务失败", zap.String("domain", dom.Domain), zap.Error(createErr))
		} else {
			d.logger.Info("已创建续期任务", zap.String("domain", dom.Domain), zap.String("renew_basis", string(plan.Basis)))
		}
	}
}

// dnsReady 提前探测 DNS 账号,zone 不可解析就记失败走退避,避免每轮都白跑一次完整签发。
// 补部署(undeployed)直接复用本地证书、不做 DNS-01,不探测,DNS 账号不可用也不能挡住它。
func (d *Daemon) dnsReady(ctx context.Context, dom *ent.Domain, basis renewal.Basis, accounts []*ent.CloudAccount, resolvers []string) bool {
	if basis == renewal.BasisUndeployed {
		return true
	}
	if _, _, err := alidnsutil.FindAccountForDomain(ctx, d.logger, dom.Domain, accounts, resolvers, d.alidnsOptions...); err != nil {
		d.recordFailure(ctx, dom, "", "", fmt.Errorf("定位 DNS 账号失败: %w", err))
		return false
	}
	return true
}

// executePendingTasks 查询所有 pending 任务并发执行。
//
// 一次 DNS-01 挑战要等 TXT 记录传播,通常几十秒到几分钟,串行跑几十个域名
// 会拖成几个小时。不同域名的挑战记录名互不相同,可以安全并发;
// 并发度压得比较低是为了不打爆阿里云 DNS 的写接口,也避免一次性向 CA 发起过多订单。
func (d *Daemon) executePendingTasks(ctx context.Context, acmeMgr *acme.Manager, account *acme.Account, settings *ent.AppSettings) {
	db := database.GetClient()
	tasks, err := db.RenewTask.Query().
		Where(renewtask.StatusEQ(renewtask.StatusPending)).
		All(ctx)
	if err != nil {
		d.logger.Error("查询 pending 任务失败", zap.Error(err))
		return
	}

	if len(tasks) == 0 {
		return
	}

	d.logger.Info("待执行续期任务数量",
		zap.Int("count", len(tasks)),
		zap.Int("concurrency", renewConcurrency),
	)

	var wg sync.WaitGroup
	sem := make(chan struct{}, renewConcurrency)

	for _, task := range tasks {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(t *ent.RenewTask) {
			defer wg.Done()
			defer func() { <-sem }()
			d.executeTask(ctx, t, acmeMgr, account, settings)
		}(task)
	}
	wg.Wait()
}

// taskLog 用于追加结构化日志到 DB
type taskLog struct {
	ctx     context.Context
	task    *ent.RenewTask
	entries []model.TaskLogEntry
}

func (l *taskLog) appendf(format string, args ...any) {
	l.entries = append(l.entries, model.TaskLogEntry{
		Time:    time.Now(),
		Content: fmt.Sprintf(format, args...),
	})
	if l.task != nil {
		_ = l.task.Update().SetLog(l.entries).Exec(l.ctx)
	}
}

// executeTask 执行单个续期任务:预检 → 拿到可用证书 → 部署到目标侧。
//
// 三段是解耦的:预检不过就绝不去 ACME 签证书,证书够新就直接复用现有的去重试部署。
// 这样"签发成功、部署失败"的域名重试起来不再消耗 Let's Encrypt 配额。
func (d *Daemon) executeTask(ctx context.Context, task *ent.RenewTask, acmeMgr *acme.Manager, acmeAccount *acme.Account, settings *ent.AppSettings) {
	log := d.logger.With(
		zap.String("task_id", task.ID),
		zap.String("domain", task.Domain),
	)
	tl := &taskLog{ctx: ctx, task: task, entries: nil}

	if task.Domain == "" {
		d.failTask(ctx, task, nil, "", log, tl, renewerr.Permanent("任务缺少 domain 字段"))
		return
	}

	// Claim both the domain and the pending task, so API execution and the
	// scheduled worker cannot issue the same task concurrently.
	if _, busy := d.inflight.LoadOrStore(task.Domain, struct{}{}); busy {
		return
	}
	defer d.inflight.Delete(task.Domain)
	if !claimTask(ctx, task, log) {
		return
	}

	tl.appendf("开始执行续期任务,域名: %s", task.Domain)
	log.Info("开始执行续期任务")

	dom, err := loadManagedDomain(ctx, task.Domain)
	if err != nil {
		// 查询失败时 dom 为 nil,只能直报;已暂停托管时 dom 有效,按域名记录失败
		d.failTask(ctx, task, dom, "", log, tl, err)
		return
	}

	info, err := cloudstate.Resolve(ctx, d.logger, dom.Domain, false, d.discovery...)
	if err != nil {
		d.failTask(ctx, task, dom, "", log, tl, err)
		return
	}
	targetAccount := ""
	if info.Account != nil {
		targetAccount = info.Account.Name
	}
	tl.appendf("所属云账号: %s,部署目标: %s", targetAccount, info.DeployTarget())

	// 第一步:目标侧还认不认这个域名
	if err = d.preflight(ctx, info, tl); err != nil {
		d.failTask(ctx, task, dom, targetAccount, log, tl, err)
		return
	}

	// 第二步:拿到一张可用证书(够新就复用,不够才去签)
	material, err := d.ensureCert(ctx, dom, acmeMgr, acmeAccount, settings, tl)
	recordOrderParams(ctx, task, material, log)
	if err != nil {
		failedAcct := targetAccount
		if material.dnsAccountName != "" {
			failedAcct = material.dnsAccountName
		}
		d.failTask(ctx, task, dom, failedAcct, log, tl, err)
		return
	}
	afterIssue := time.Now()

	// 先持久保存签发材料，再调用云写接口；部署失败后可直接复用。
	if err = saveCertificate(ctx, dom, material.certPEM, material.keyPEM); err != nil {
		d.failTask(ctx, task, dom, targetAccount, log, tl, err)
		return
	}
	info, err = d.reconfirmTarget(ctx, dom, material.issued, afterIssue, tl)
	if info.Account != nil {
		targetAccount = info.Account.Name
	}
	if err != nil {
		d.failTask(ctx, task, dom, targetAccount, log, tl, err)
		return
	}

	// 第三步:部署到目标侧
	if err = d.deploy(ctx, info, material.certPEM, material.keyPEM, tl); err != nil {
		d.failTask(ctx, task, dom, targetAccount, log, tl, err)
		return
	}

	d.completeTask(ctx, task, dom, material, log, tl)
}

// recordOrderParams 把签发订单的 profile 与 replaces 写到任务上;复用旧证书时没有订单,不写。
func recordOrderParams(ctx context.Context, task *ent.RenewTask, material certMaterial, log *zap.Logger) {
	if material.profile == "" && material.replacesCertID == "" {
		return
	}
	if err := task.Update().SetProfile(material.profile).SetReplacesCertID(material.replacesCertID).Exec(ctx); err != nil {
		log.Warn("记录签发参数失败", zap.Error(err))
	}
}

// loadManagedDomain 读取域名记录并确认仍在托管中。
// 记录存在但已暂停托管时同时返回记录与错误。
func loadManagedDomain(ctx context.Context, domain string) (*ent.Domain, error) {
	dom, err := database.GetClient().Domain.Query().
		Where(entdomain.DomainEQ(domain)).
		Only(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询域名 %s 失败: %w", domain, err)
	}
	if !dom.Managed {
		return dom, renewerr.Permanent("域名 %s 已暂停托管", domain)
	}
	return dom, nil
}

// claimTask 把 pending 任务原子地改为 running;只有领取成功的调用方继续执行。
func claimTask(ctx context.Context, task *ent.RenewTask, log *zap.Logger) bool {
	claimed, err := database.GetClient().RenewTask.Update().
		Where(renewtask.IDEQ(task.ID), renewtask.StatusEQ(renewtask.StatusPending)).
		SetStatus(renewtask.StatusRunning).
		SetStartedAt(time.Now()).
		Save(ctx)
	if err != nil {
		log.Error("领取续期任务失败", zap.Error(err))
		return false
	}
	return claimed == 1
}

// completeTask 部署成功后更新域名记录、标记任务成功并通知。
func (d *Daemon) completeTask(ctx context.Context, task *ent.RenewTask, dom *ent.Domain, material certMaterial, log *zap.Logger, tl *taskLog) {
	expiry := material.expiry
	// 更新域名记录,清掉全部失败痕迹
	updater := dom.Update().
		SetExpiresAt(expiry).
		SetCertPem(material.certPEM).
		SetKeyPem(material.keyPEM).
		SetStatus(entdomain.StatusActive).
		SetErrorMessage("").
		SetErrorCode("").
		SetFailedAccount("").
		SetErrorKind(entdomain.ErrorKindNone).
		SetRetryCount(0).
		ClearNextRetryAt().
		SetBlockedReason("")
	if err := updater.Exec(ctx); err != nil {
		log.Warn("更新域名记录失败", zap.Error(err))
	}

	// 标记任务成功
	tl.appendf("✅ 任务完成")
	finished := time.Now()
	_ = task.Update().
		SetStatus(renewtask.StatusSuccess).
		SetFinishedAt(finished).
		SetErrorMessage("").
		SetErrorCode("").
		SetFailedAccount("").
		SetLog(tl.entries).
		Exec(ctx)

	d.notifyDomainState(ctx, dom.Domain, alert.StateOK,
		fmt.Sprintf("✅ 证书部署成功\n域名: %s\n到期时间: %s", task.Domain, expiry.Format("2006-01-02")))

	log.Info("续期任务执行成功", zap.Time("expires_at", expiry))
}

// reconfirmTarget 在签发后、写入云端前再次确认部署目标:DNS 挑战期间绑定位置或托管意图可能变化。
//
// 新签发的证书要求观测不早于 afterIssue;复用旧证书时允许使用缓存观测。
// 云上解析成功后返回的 DomainInfo 即使伴随错误也有效,调用方据此记录失败账号。
func (d *Daemon) reconfirmTarget(ctx context.Context, dom *ent.Domain, issued bool, afterIssue time.Time, tl *taskLog) (discovery.DomainInfo, error) {
	var info discovery.DomainInfo
	var err error
	if issued {
		info, err = cloudstate.ResolveSince(ctx, d.logger, dom.Domain, afterIssue, d.discovery...)
	} else {
		info, err = cloudstate.Resolve(ctx, d.logger, dom.Domain, false, d.discovery...)
	}
	if err != nil {
		return discovery.DomainInfo{}, err
	}
	current, err := database.GetClient().Domain.Get(ctx, dom.ID)
	if err != nil {
		return info, err
	}
	if !current.Managed {
		return info, renewerr.Permanent("域名 %s 已暂停托管", dom.Domain)
	}
	if err = d.preflight(ctx, info, tl); err != nil {
		return info, err
	}
	return info, nil
}

// preflight 部署前确认目标侧还接受这个域名。
//
// 这是最省钱的一道闸:域名早就从 bucket 解绑、或从 CDN 下线时,
// 阿里云一定会在绑定阶段拒绝——没必要先去 Let's Encrypt 签一张注定用不上的证书。
func (d *Daemon) preflight(ctx context.Context, info discovery.DomainInfo, tl *taskLog) error {
	account := info.Account
	current, err := database.GetClient().CloudAccount.Get(ctx, account.ID)
	if err != nil {
		return err
	}
	if !current.Enabled || current.AccessKeyID != account.AccessKeyID || current.AccessKeySecret != account.AccessKeySecret {
		return fmt.Errorf("云账号配置已变更，请重新扫描后重试")
	}
	switch info.DeployTarget() {
	case discovery.DeployTargetCDN:
		return d.preflightCDN(account, info, tl)
	case discovery.DeployTargetFC:
		return d.preflightFC(account, current, info, tl)
	case discovery.DeployTargetOSS:
		return d.preflightOSS(ctx, account, info, tl)
	default:
		return d.preflightOSS(ctx, account, info, tl)
	}
}

func (d *Daemon) preflightCDN(account *ent.CloudAccount, info discovery.DomainInfo, tl *taskLog) error {
	online, checkErr := cdnpkg.NewManager(d.logger, d.cdnOptions...).CheckOnline(account.AccessKeyID, account.AccessKeySecret, info.Domain)
	if checkErr != nil {
		return fmt.Errorf("预检 CDN 域名 %s 失败: %w", info.Domain, checkErr)
	}
	if !online {
		return renewerr.Permanent("域名 %s 已不是账号 %s 下 online 的 CDN 加速域名", info.Domain, account.Name)
	}
	tl.appendf("✓ 预检通过: %s 在 CDN 上处于 online", info.Domain)
	return nil
}

func (d *Daemon) preflightFC(account, current *ent.CloudAccount, info discovery.DomainInfo, tl *taskLog) error {
	if !slices.Contains(current.FcRegions, info.Region) {
		return fmt.Errorf("云账号 FC 地域配置已变更，请重新扫描后重试")
	}
	online, checkErr := cdnpkg.NewManager(d.logger, d.cdnOptions...).CheckOnline(account.AccessKeyID, account.AccessKeySecret, info.Domain)
	if checkErr != nil {
		return fmt.Errorf("确认 FC 域名未迁往 CDN: %w", checkErr)
	}
	if online {
		return fmt.Errorf("域名 %s 已迁往 CDN，请重新扫描后重试", info.Domain)
	}
	_, found, getErr := fcpkg.NewManager(d.logger, d.fcOptions...).GetDomain(account.AccessKeyID, account.AccessKeySecret, info.Region, info.Domain)
	if getErr != nil {
		return fmt.Errorf("预检 FC 域名 %s (%s) 失败: %w", info.Domain, info.Region, getErr)
	}
	if !found {
		return renewerr.Permanent("域名 %s 已不在 FC (%s) 自定义域名列表中", info.Domain, info.Region)
	}
	tl.appendf("✓ 预检通过: %s 仍绑定在 FC (%s)", info.Domain, info.Region)
	return nil
}

func (d *Daemon) preflightOSS(ctx context.Context, account *ent.CloudAccount, info discovery.DomainInfo, tl *taskLog) error {
	online, err := cdnpkg.NewManager(d.logger, d.cdnOptions...).CheckOnline(account.AccessKeyID, account.AccessKeySecret, info.Domain)
	if err != nil {
		return fmt.Errorf("确认 OSS 域名未迁往 CDN: %w", err)
	}
	if online {
		return fmt.Errorf("域名 %s 已迁往 CDN，请重新扫描后重试", info.Domain)
	}

	cname, err := oss.NewScanner(d.logger, d.ossOptions...).FindCname(ctx, account, info.Bucket, info.Region, info.Domain)
	if errors.Is(err, oss.ErrCnameNotFound) {
		return renewerr.Permanent("域名 %s 已不在 bucket %s 的自定义域名列表中", info.Domain, info.Bucket)
	}
	if err != nil {
		return fmt.Errorf("预检 OSS 域名 %s 失败: %w", info.Domain, err)
	}
	if cname.Status != "Enabled" {
		return renewerr.Permanent("域名 %s 在 bucket %s 上的状态为 %s,非 Enabled", info.Domain, info.Bucket, cname.Status)
	}
	tl.appendf("✓ 预检通过: %s 仍绑定在 bucket %s 上", info.Domain, info.Bucket)
	return nil
}

// certMaterial 是一张可用于部署的证书。
// issued 表示是否是本次新签发的——复用旧证书时不该刷新 issued_at。
// dnsAccountName 是做 DNS-01 挑战的账号,签发失败时也可能有值,用于记录失败账号。
// profile / replacesCertID 是签发订单的参数,复用旧证书时为空。
type certMaterial struct {
	certPEM        string
	keyPEM         string
	expiry         time.Time
	issued         bool
	dnsAccountName string
	profile        string
	replacesCertID string
}

// ensureCert 返回一张可用于部署的证书。
func (d *Daemon) ensureCert(
	ctx context.Context,
	dom *ent.Domain,
	acmeMgr *acme.Manager,
	acmeAccount *acme.Account,
	settings *ent.AppSettings,
	tl *taskLog,
) (certMaterial, error) {
	now := time.Now()
	if cert, reuseErr := usableCertificate(dom.Domain, dom.CertPem, dom.KeyPem, now); reuseErr == nil && !management.LocalDue(dom, cert, now) {
		tl.appendf("复用已有证书(到期 %s),跳过签发", cert.NotAfter.Format("2006-01-02"))
		return certMaterial{
			certPEM: dom.CertPem, keyPEM: dom.KeyPem, expiry: cert.NotAfter, issued: false,
			dnsAccountName: "", profile: "", replacesCertID: "",
		}, nil
	}

	db := database.GetClient()
	allAccounts, err := db.CloudAccount.Query().Where(entcloudaccount.EnabledEQ(true)).All(ctx)
	if err != nil {
		return certMaterial{}, fmt.Errorf("查询启用的云账号失败: %w", err)
	}

	// DNS-01 挑战所用账号可能与部署账号不同,探测 zone 实际所在账号
	resolvers := alidnsutil.ParseResolvers(settings.DNSResolvers)
	dnsAccount, zone, err := alidnsutil.FindAccountForDomain(ctx, d.logger, dom.Domain, allAccounts, resolvers, d.alidnsOptions...)
	if err != nil {
		return certMaterial{}, fmt.Errorf("定位 DNS 账号失败: %w", err)
	}
	profile := string(settings.AcmeProfile)
	replaces := replacedCertID(dom, now)
	failed := certMaterial{
		certPEM: "", keyPEM: "", expiry: time.Time{}, issued: false,
		dnsAccountName: dnsAccount.Name, profile: profile, replacesCertID: replaces,
	}
	tl.appendf("DNS zone %s，使用账号 %s 做 DNS-01 挑战", zone, dnsAccount.Name)

	tl.appendf("正在申请证书 (DNS-01, profile %s)...", profile)
	if replaces != "" {
		tl.appendf("声明替换旧证书 %s", replaces)
	}
	result, err := acmeMgr.ObtainCert(ctx, acmeAccount, acme.ObtainOptions{
		Domains:         []string{dom.Domain},
		AccessKeyID:     dnsAccount.AccessKeyID,
		AccessKeySecret: dnsAccount.AccessKeySecret,
		Resolvers:       resolvers,
		Profile:         profile,
		ReplacesCertID:  replaces,
	})
	if err != nil {
		if rejected, ok := errors.AsType[*acme.ReplacesRejectedError](err); ok {
			tl.appendf("⚠ CA 拒绝替换关系，已改为普通订单: %s", rejected.Reason)
			failed.replacesCertID = ""
		}
		return failed, fmt.Errorf("申请证书失败: %w", err)
	}
	if result.ReplacesRejected != "" {
		tl.appendf("⚠ CA 拒绝替换关系，已改为普通订单签发: %s", result.ReplacesRejected)
	}

	expiry, err := acme.ParseCertExpiry(result.CertPEM)
	if err != nil {
		return failed, fmt.Errorf("解析证书到期时间失败: %w", err)
	}
	tl.appendf("证书申请成功,到期时间: %s", expiry.Format("2006-01-02"))
	return certMaterial{
		certPEM: result.CertPEM, keyPEM: result.KeyPEM, expiry: expiry, issued: true,
		dnsAccountName: dnsAccount.Name, profile: profile, replacesCertID: result.ReplacesCertID,
	}, nil
}

// replacedCertID 返回本次签发要声明替换的旧证书 ARI ID:本地仍未过期的签发材料,没有则为空。
func replacedCertID(dom *ent.Domain, now time.Time) string {
	local, err := usableCertificate(dom.Domain, dom.CertPem, dom.KeyPem, now)
	if err != nil {
		return ""
	}
	id, err := acme.CertID(local)
	if err != nil {
		return ""
	}
	return id
}

// deploy 把证书部署到域名的目标侧
func (d *Daemon) deploy(ctx context.Context, info discovery.DomainInfo, certPEM, keyPEM string, tl *taskLog) error {
	switch info.DeployTarget() {
	case discovery.DeployTargetCDN:
		return d.deployCDN(ctx, info, certPEM, keyPEM, tl)
	case discovery.DeployTargetFC:
		return d.deployFC(info, certPEM, keyPEM, tl)
	case discovery.DeployTargetOSS:
	default:
	}

	tl.appendf("绑定证书到 OSS 自定义域名 %s...", info.Domain)
	binding := ossBinding(info.Domain, info.Bucket, info.Region, info.Account)
	if err := oss.NewCertBinder(d.logger).BindCert(ctx, binding, certPEM, keyPEM); err != nil {
		return fmt.Errorf("绑定证书到 OSS %s 失败: %w", info.Domain, err)
	}
	tl.appendf("✓ OSS 证书绑定成功: %s (bucket: %s)", info.Domain, info.Bucket)
	return nil
}

// deployFC 把证书部署到 FC 3.0 自定义域名。
func (d *Daemon) deployFC(info discovery.DomainInfo, certPEM, keyPEM string, tl *taskLog) error {
	account := info.Account
	tl.appendf("部署证书到 FC 自定义域名 %s (%s)...", info.Domain, info.Region)
	if err := fcpkg.NewManager(d.logger, d.fcOptions...).DeployCert(account.AccessKeyID, account.AccessKeySecret, info.Region, info.Domain, certPEM, keyPEM); err != nil {
		return fmt.Errorf("部署证书到 FC %s (%s) 失败: %w", info.Domain, info.Region, err)
	}
	tl.appendf("✓ FC 证书部署成功: %s (%s)", info.Domain, info.Region)
	return nil
}

// deployCDN 把证书部署到 CDN 域名;域名同时绑在 bucket 上时再清掉 OSS 侧的旧证书。
func (d *Daemon) deployCDN(ctx context.Context, info discovery.DomainInfo, certPEM, keyPEM string, tl *taskLog) error {
	account := info.Account
	tl.appendf("部署证书到 CDN 域名 %s...", info.Domain)
	if err := cdnpkg.NewManager(d.logger, d.cdnOptions...).DeployCert(account.AccessKeyID, account.AccessKeySecret, info.Domain, certPEM, keyPEM); err != nil {
		return fmt.Errorf("部署证书到 CDN %s 失败: %w", info.Domain, err)
	}
	tl.appendf("✓ CDN 证书部署成功: %s", info.Domain)

	// 域名同时绑在 bucket 上时清掉 OSS 侧的旧证书,避免两处过期时间不一致
	if info.Origin == discovery.OriginBoth && info.OSSAccount != nil && info.OSSBucket != "" {
		d.clearOSSCert(ctx, ossBinding(info.Domain, info.OSSBucket, info.OSSRegion, info.OSSAccount), tl)
	}
	return nil
}

// clearOSSCert 删除 OSS 自定义域名上已绑定的证书;失败只记日志,不影响 CDN 部署结果。
func (d *Daemon) clearOSSCert(ctx context.Context, binding oss.DomainInfo, tl *taskLog) {
	if oss.NewScanner(d.logger, d.ossOptions...).GetDomainCert(ctx, binding.Account, binding.Bucket, binding.Region, binding.Domain) == nil {
		return
	}
	if err := oss.NewCertBinder(d.logger).DeleteCert(ctx, binding); err != nil {
		tl.appendf("⚠ 删除 OSS 侧证书失败: %v", err)
		return
	}
	tl.appendf("✓ 已清理 OSS 侧证书: %s", binding.Domain)
}

// ossBinding 构造写 OSS 绑定所需的最小域名信息。
func ossBinding(domain, bucket, region string, account *ent.CloudAccount) oss.DomainInfo {
	return oss.DomainInfo{Domain: domain, Bucket: bucket, Region: region, Account: account, OSSCert: nil, CertKnown: false}
}

// failTask 标记任务失败，并按错误分类更新域名的重试状态
func (d *Daemon) failTask(ctx context.Context, task *ent.RenewTask, dom *ent.Domain, accountName string, log *zap.Logger, tl *taskLog, err error) {
	detail := renewerr.Analyze(err)
	log.Error("续期任务失败", zap.String("error_code", detail.Code), zap.String("account", accountName), zap.Error(err))
	tl.appendf("❌ 任务失败 [%s]: %v", detail.Code, err)

	finished := time.Now()
	_ = task.Update().
		SetStatus(renewtask.StatusFailed).
		SetFinishedAt(finished).
		SetErrorMessage(err.Error()).
		SetErrorCode(detail.Code).
		SetFailedAccount(accountName).
		SetLog(tl.entries).
		Exec(ctx)

	if dom == nil {
		// 域名记录都查不到，只能直报
		database.SendToAllFeishuChannels(ctx,
			fmt.Sprintf("❌ 证书续期失败\n域名: %s\n错误码: %s\n任务 ID: %s\n错误: %s", task.Domain, detail.Code, task.ID, err.Error()), d.logger)
		return
	}
	d.recordFailure(ctx, dom, task.ID, accountName, err)
}

// recordFailure 按错误分类推进域名的重试状态，并在必要时告警。
//
// 可重试的错误按指数退避排下一次；重试到头或本就无解的错误写入 blocked_reason，
// 从此不再自动排任务——等人工修好后手动触发续期来解除。
func (d *Daemon) recordFailure(ctx context.Context, dom *ent.Domain, taskID, accountName string, err error) {
	detail := renewerr.Analyze(err)
	kind := detail.Kind
	attempts := dom.RetryCount + 1
	now := time.Now()
	next := renewerr.Backoff(kind, attempts, now)

	updater := dom.Update().
		SetStatus(entdomain.StatusError).
		SetErrorMessage(err.Error()).
		SetErrorCode(detail.Code).
		SetFailedAccount(accountName).
		SetErrorKind(kind).
		SetRetryCount(attempts)

	state := alert.StateFailed
	text := fmt.Sprintf("❌ 证书续期失败\n域名: %s\n错误码: %s", dom.Domain, detail.Code)
	if accountName != "" {
		text += fmt.Sprintf("\n账号: %s", accountName)
	}
	if taskID != "" {
		text += fmt.Sprintf("\n任务 ID: %s", taskID)
	}
	text += fmt.Sprintf("\n错误: %s", err.Error())

	if next != nil {
		updater = updater.SetNextRetryAt(*next)
		text += fmt.Sprintf("\n第 %d 次失败，将在 %s 后重试", attempts, next.Format("2006-01-02 15:04"))
	} else {
		state = alert.StateBlocked
		updater = updater.
			ClearNextRetryAt().
			SetBlockedReason(err.Error())
		text += fmt.Sprintf("\n第 %d 次失败，已停止自动重试（%s），需人工处理后手动触发续期", attempts, kindLabel(kind))
	}

	if execErr := updater.Exec(ctx); execErr != nil {
		d.logger.Warn("更新域名失败状态出错", zap.String("domain", dom.Domain), zap.Error(execErr))
	}

	d.notifyDomainState(ctx, dom.Domain, state, text)
}

func kindLabel(kind entdomain.ErrorKind) string {
	switch kind {
	case entdomain.ErrorKindPermanent:
		return "需人工介入的错误"
	case entdomain.ErrorKindRateLimited:
		return "被限速"
	case entdomain.ErrorKindTransient:
		return "重试次数已用尽"
	case entdomain.ErrorKindNone:
		return string(kind)
	default:
		return string(kind)
	}
}
