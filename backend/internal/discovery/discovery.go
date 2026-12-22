// Package discovery 把 OSS 自定义域名、CDN 加速域名与 FC 3.0 自定义域名统一成一份"云上现状"快照,
// 资源仅来自本轮观测，查询不完整时保留明确的完整性标记。
package discovery

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/alidns"
	cdnpkg "github.com/solarhell/certship/internal/cdn"
	fcpkg "github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/pkg/ent"
)

type Origin string

const (
	OriginOSS   Origin = "oss"
	OriginCDN   Origin = "cdn"
	OriginFC    Origin = "fc"
	OriginBoth  Origin = "both"
	OriginCDNFC Origin = "cdn_fc"
)

type DeploymentTarget string

const (
	DeployTargetOSS DeploymentTarget = "oss"
	DeployTargetCDN DeploymentTarget = "cdn"
	DeployTargetFC  DeploymentTarget = "fc"
)

const (
	// cdnCertConcurrency 查询 CDN 证书信息的并发度
	cdnCertConcurrency = 8
	// dnsInspectConcurrency 查询域名权威 zone 与 NS 的并发度
	dnsInspectConcurrency = 8
)

// CertInfo 云上已绑定证书的有效期
type CertInfo struct {
	ValidStartDate time.Time
	ValidEndDate   time.Time
}

// DomainInfo 一个被发现的自定义域名及其在云上的现状
type DomainInfo struct {
	Domain               string
	Bucket               string // 源站/绑定的 bucket,源站非 OSS 的纯 CDN 域名为空
	Region               string
	Account              *ent.CloudAccount
	Origin               Origin
	OSSAccount           *ent.CloudAccount // 实际 OSS 绑定或 CDN 回源 bucket 所属账号，可能与 CDN 部署账号不同
	CDNAccount           *ent.CloudAccount // 部署目标为 CDN 时的 CDN 账号
	FCAccount            *ent.CloudAccount // 域名在 FC 3.0 自定义域名列表时所属账号
	DNSAccount           *ent.CloudAccount // DNS zone 实际所在的已接入阿里云账号（仅 DNSStatusManaged 时非空）
	DNSZone              string
	DNSStatus            DNSStatus
	DNSNameservers       []string
	OwnershipIssues      []OwnershipIssue
	OSSBucket, OSSRegion string
	FCProtocol           string // FC 自定义域名当前协议（HTTP / HTTPS / HTTP,HTTPS）
	CertKnown            bool   // 区分无证书与证书查询失败
	Ambiguous            bool

	// OSSCert / CDNCert / FCCert 为 nil 表示对应侧未绑证书
	OSSCert *CertInfo
	CDNCert *CertInfo
	FCCert  *CertInfo
}

// DeployTarget 返回该域名应当部署证书的目标。
// 只要域名出现在 CDN 加速域名列表里就走 CDN——此时 OSS 侧的 bucket 只是回源源站，FC 侧也退居源站。
func (d DomainInfo) DeployTarget() DeploymentTarget {
	if d.Origin == OriginCDN || d.Origin == OriginBoth || d.Origin == OriginCDNFC {
		return DeployTargetCDN
	}
	if d.Origin == OriginFC {
		return DeployTargetFC
	}
	return DeployTargetOSS
}

func (d DomainInfo) CloudCert() *CertInfo {
	switch d.DeployTarget() {
	case DeployTargetCDN:
		return d.CDNCert
	case DeployTargetFC:
		return d.FCCert
	case DeployTargetOSS:
		return d.OSSCert
	default:
		return d.OSSCert
	}
}

// Coverage tracks completeness, including successful empty inventories. Query
// failure is unknown, never evidence that a resource or certificate is absent.
type Coverage struct {
	ossAccounts map[string]struct{}
	cdnAccounts map[string]struct{}
	fcAccounts  map[string]struct{}
	dnsAccounts map[string]struct{}
	accounts    map[string]struct{}
}

func newCoverage() Coverage {
	return Coverage{
		ossAccounts: make(map[string]struct{}),
		cdnAccounts: make(map[string]struct{}),
		fcAccounts:  make(map[string]struct{}),
		dnsAccounts: make(map[string]struct{}),
		accounts:    make(map[string]struct{}),
	}
}
func (c Coverage) addCDNAccount(account string)   { c.cdnAccounts[account] = struct{}{} }
func (c Coverage) HasOSS(accountName string) bool { _, ok := c.ossAccounts[accountName]; return ok }
func (c Coverage) HasCDN(accountName string) bool { _, ok := c.cdnAccounts[accountName]; return ok }
func (c Coverage) HasFC(accountName string) bool  { _, ok := c.fcAccounts[accountName]; return ok }
func (c Coverage) HasDNS(accountName string) bool { _, ok := c.dnsAccounts[accountName]; return ok }
func (c Coverage) CDNComplete() bool {
	for account := range c.accounts {
		if _, ok := c.cdnAccounts[account]; !ok {
			return false
		}
	}
	return true
}

func (c Coverage) OSSComplete() bool {
	for account := range c.accounts {
		if _, ok := c.ossAccounts[account]; !ok {
			return false
		}
	}
	return true
}

func (c Coverage) FCComplete() bool {
	for account := range c.accounts {
		if _, ok := c.fcAccounts[account]; !ok {
			return false
		}
	}
	return true
}

func (c Coverage) IsEmpty() bool {
	return len(c.ossAccounts) == 0 && len(c.cdnAccounts) == 0 && len(c.fcAccounts) == 0
}

// Result 一轮发现的完整结果
type Result struct {
	Domains    []DomainInfo
	Coverage   Coverage
	ObservedAt time.Time
}

func (r Result) Lookup(domain string) (DomainInfo, bool) {
	for _, info := range r.Domains {
		if info.Domain == domain {
			return info, true
		}
	}
	return DomainInfo{}, false
}

func (r Result) Deployable(info DomainInfo) bool {
	return !info.Ambiguous && (info.DeployTarget() == DeployTargetCDN || r.Coverage.CDNComplete())
}

// Complete includes all pages, all enabled accounts, all bucket CNAMEs and
// certificate observations. An empty account or empty bucket list is complete.
func (r Result) Complete() bool {
	if !r.Coverage.CDNComplete() || !r.Coverage.OSSComplete() || !r.Coverage.FCComplete() {
		return false
	}
	for _, info := range r.Domains {
		if !r.Deployable(info) || !info.CertKnown {
			return false
		}
	}
	return true
}

// sources 是一轮发现所依赖的云端查询入口。
type sources struct {
	scanOSS      func(context.Context, *ent.CloudAccount) (oss.ScanResult, error)
	scanFC       func(context.Context, *ent.CloudAccount) (fcpkg.ScanResult, error)
	listCDN      func(string, string) ([]cdnpkg.DomainInfo, error)
	describeCert func(string, string, string) (*cdnpkg.CertInfo, error)
	listDNSZones func(context.Context, *ent.CloudAccount) ([]string, error)
	inspectZone  func(context.Context, string) (alidns.ZoneInfo, error)
}

// runOptions 是 Run 访问各云 API 时使用的客户端参数。
type runOptions struct {
	oss    []oss.ScannerOption
	cdn    []cdnpkg.Option
	fc     []fcpkg.Option
	alidns []alidns.Option
}

// Option 调整 Run 访问云 API 的客户端参数。
type Option func(*runOptions)

// WithOSSOptions 把 opts 传给 OSS 扫描客户端（如私有化/测试 endpoint）。
func WithOSSOptions(opts ...oss.ScannerOption) Option {
	return func(o *runOptions) { o.oss = append(o.oss, opts...) }
}

// WithCDNOptions 把 opts 传给 CDN OpenAPI 客户端（如私有化/测试 endpoint）。
func WithCDNOptions(opts ...cdnpkg.Option) Option {
	return func(o *runOptions) { o.cdn = append(o.cdn, opts...) }
}

// WithFCOptions 把 opts 传给 FC 3.0 OpenAPI 客户端（如私有化/测试 endpoint）。
func WithFCOptions(opts ...fcpkg.Option) Option {
	return func(o *runOptions) { o.fc = append(o.fc, opts...) }
}

// WithAliDNSOptions 把 opts 传给 AliDNS OpenAPI 客户端（如私有化/测试 endpoint）。
func WithAliDNSOptions(opts ...alidns.Option) Option {
	return func(o *runOptions) { o.alidns = append(o.alidns, opts...) }
}

// Run 扫描所有账号的 OSS、CDN、FC 与 AliDNS,合并成统一快照。
// 单个账号、单侧失败只是缩小 Coverage,不会中断整轮。
// resolvers 是探测权威 zone 与 NS 时使用的递归 DNS(host:port),为空时用系统解析器。
func Run(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, resolvers []string, opts ...Option) Result {
	var o runOptions
	for _, opt := range opts {
		opt(&o)
	}
	scanner := oss.NewScanner(logger, o.oss...)
	manager := cdnpkg.NewManager(logger, o.cdn...)
	fcManager := fcpkg.NewManager(logger, o.fc...)
	return run(ctx, logger, accounts, sources{
		scanOSS:      scanner.ScanAccount,
		scanFC:       fcManager.ScanAccount,
		listCDN:      manager.ListDomains,
		describeCert: manager.DescribeCert,
		listDNSZones: func(ctx context.Context, acc *ent.CloudAccount) ([]string, error) {
			return alidns.ListZones(ctx, acc.AccessKeyID, acc.AccessKeySecret, o.alidns...)
		},
		inspectZone: func(ctx context.Context, domain string) (alidns.ZoneInfo, error) {
			return alidns.InspectZoneDetails(ctx, domain, resolvers)
		},
	})
}

// inventory 是一轮发现过程中逐账号累积的中间状态。
type inventory struct {
	logger              *zap.Logger
	cloud               sources
	result              Result
	byDomain            map[string]*DomainInfo
	bucketOwners        map[string]*ent.CloudAccount
	zoneAccounts        map[string][]*ent.CloudAccount
	dnsAccountsComplete bool
	order               []string
}

// accountObservation 是单个账号并发拉取 OSS、AliDNS、CDN、FC 的原始结果，
// 拉取完成后按 accounts 切片顺序串行合并进 inventory，保持归属与冲突判定确定性。
type accountObservation struct {
	account    *ent.CloudAccount
	ossScan    oss.ScanResult
	ossErr     error
	fcScan     fcpkg.ScanResult
	fcErr      error
	dnsZones   []string
	dnsErr     error
	cdnDomains []cdnpkg.DomainInfo
	cdnCerts   map[string]certObservation
	cdnErr     error
}

// run 执行一轮发现,云端查询由 cloud 提供。
func run(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, cloud sources) Result {
	inv := &inventory{
		logger:              logger,
		cloud:               cloud,
		result:              Result{Domains: nil, Coverage: newCoverage(), ObservedAt: time.Time{}},
		byDomain:            make(map[string]*DomainInfo),
		bucketOwners:        make(map[string]*ent.CloudAccount),
		zoneAccounts:        make(map[string][]*ent.CloudAccount),
		dnsAccountsComplete: true,
		order:               nil,
	}
	for _, account := range accounts {
		inv.result.Coverage.accounts[account.Name] = struct{}{}
	}

	observations := make([]accountObservation, len(accounts))
	var wg sync.WaitGroup
	for i, account := range accounts {
		observations[i].account = account
		wg.Add(1)
		go func(obs *accountObservation) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			var inner sync.WaitGroup
			inner.Add(4)
			go func() {
				defer inner.Done()
				obs.ossScan, obs.ossErr = cloud.scanOSS(ctx, obs.account)
			}()
			go func() {
				defer inner.Done()
				if cloud.scanFC != nil {
					obs.fcScan, obs.fcErr = cloud.scanFC(ctx, obs.account)
				}
			}()
			go func() {
				defer inner.Done()
				if cloud.listDNSZones != nil {
					obs.dnsZones, obs.dnsErr = cloud.listDNSZones(ctx, obs.account)
				}
			}()
			go func() {
				defer inner.Done()
				cdnDomains, err := cloud.listCDN(obs.account.AccessKeyID, obs.account.AccessKeySecret)
				obs.cdnErr = err
				if err != nil {
					return
				}
				obs.cdnDomains = cdnDomains
				obs.cdnCerts = fetchCDNCerts(ctx, cloud.describeCert, obs.account, cdnDomains)
			}()
			inner.Wait()
		}(&observations[i])
	}
	wg.Wait()
	if ctx.Err() != nil {
		return inv.result
	}

	for _, obs := range observations {
		inv.mergeOSS(obs.account, obs.ossScan, obs.ossErr)
		inv.mergeFC(obs.account, obs.fcScan, obs.fcErr)
		inv.mergeDNSZones(obs.account, obs.dnsZones, obs.dnsErr)
		inv.mergeCDN(obs.account, obs.cdnDomains, obs.cdnCerts, obs.cdnErr)
	}
	return inv.finish(ctx)
}

// mergeOSS 合并单个账号的 OSS 自定义域名。
func (inv *inventory) mergeOSS(account *ent.CloudAccount, scan oss.ScanResult, err error) {
	if err != nil {
		inv.logger.Error("扫描账号 OSS 失败,本轮 OSS 观测不完整",
			zap.String("account", account.Name),
			zap.Error(err),
		)
		return
	}
	for _, b := range scan.Buckets {
		if _, exists := inv.bucketOwners[b]; !exists {
			inv.bucketOwners[b] = account
		}
	}
	if len(scan.Buckets) == len(scan.CoveredBuckets) {
		inv.result.Coverage.ossAccounts[account.Name] = struct{}{}
	}
	for _, d := range scan.Domains {
		inv.addOSSDomain(account, d)
	}
	inv.logger.Info("账号 OSS 扫描完成",
		zap.String("account", account.Name),
		zap.Int("domain_count", len(scan.Domains)),
		zap.Int("covered_buckets", len(scan.CoveredBuckets)),
	)
}

func (inv *inventory) addOSSDomain(account *ent.CloudAccount, d oss.DomainInfo) {
	var ossCert *CertInfo
	if d.OSSCert != nil {
		ossCert = &CertInfo{ValidStartDate: d.OSSCert.ValidStartDate, ValidEndDate: d.OSSCert.ValidEndDate}
	}
	if existing, dup := inv.byDomain[d.Domain]; dup {
		if existing.DeployTarget() == DeployTargetCDN {
			existing.Origin = OriginBoth
			existing.OSSAccount = account
			existing.OSSBucket, existing.OSSRegion = d.Bucket, d.Region
			existing.OSSCert = ossCert
			return
		}
		existing.Ambiguous = true
		inv.logger.Warn("同一域名在多处绑定,保留先发现的一条", zap.String("domain", d.Domain))
		return
	}
	inv.byDomain[d.Domain] = &DomainInfo{
		Domain:          d.Domain,
		Bucket:          d.Bucket,
		Region:          d.Region,
		Account:         account,
		Origin:          OriginOSS,
		OSSAccount:      account,
		CDNAccount:      nil,
		FCAccount:       nil,
		DNSAccount:      nil,
		DNSZone:         "",
		DNSStatus:       "",
		DNSNameservers:  nil,
		OwnershipIssues: nil,
		OSSBucket:       d.Bucket,
		OSSRegion:       d.Region,
		FCProtocol:      "",
		CertKnown:       d.CertKnown,
		Ambiguous:       false,
		OSSCert:         ossCert,
		CDNCert:         nil,
		FCCert:          nil,
	}
	inv.order = append(inv.order, d.Domain)
}

// mergeFC 合并单个账号的 FC 3.0 自定义域名。
func (inv *inventory) mergeFC(account *ent.CloudAccount, scan fcpkg.ScanResult, err error) {
	if err != nil {
		inv.logger.Error("扫描账号 FC 失败,本轮 FC 观测不完整",
			zap.String("account", account.Name),
			zap.Error(err),
		)
		return
	}
	if len(scan.Regions) == len(scan.CoveredRegions) {
		inv.result.Coverage.fcAccounts[account.Name] = struct{}{}
	}
	for _, d := range scan.Domains {
		inv.addFCDomain(account, d)
	}
	if len(scan.Regions) > 0 {
		inv.logger.Info("账号 FC 扫描完成",
			zap.String("account", account.Name),
			zap.Int("domain_count", len(scan.Domains)),
			zap.Int("covered_regions", len(scan.CoveredRegions)),
		)
	}
}

func (inv *inventory) addFCDomain(account *ent.CloudAccount, d fcpkg.DomainInfo) {
	var fcCert *CertInfo
	if d.Cert != nil {
		fcCert = &CertInfo{ValidStartDate: d.Cert.ValidStartDate, ValidEndDate: d.Cert.ValidEndDate}
	}
	if existing, dup := inv.byDomain[d.Domain]; dup {
		inv.mergeDuplicateFCDomain(existing, account, d, fcCert)
		return
	}
	inv.byDomain[d.Domain] = &DomainInfo{
		Domain:          d.Domain,
		Bucket:          "",
		Region:          d.Region,
		Account:         account,
		Origin:          OriginFC,
		OSSAccount:      nil,
		CDNAccount:      nil,
		FCAccount:       account,
		DNSAccount:      nil,
		DNSZone:         "",
		DNSStatus:       "",
		DNSNameservers:  nil,
		OwnershipIssues: nil,
		OSSBucket:       "",
		OSSRegion:       "",
		FCProtocol:      d.Protocol,
		CertKnown:       d.CertKnown,
		Ambiguous:       false,
		OSSCert:         nil,
		CDNCert:         nil,
		FCCert:          fcCert,
	}
	inv.order = append(inv.order, d.Domain)
}

func (inv *inventory) mergeDuplicateFCDomain(existing *DomainInfo, account *ent.CloudAccount, d fcpkg.DomainInfo, fcCert *CertInfo) {
	if existing.DeployTarget() != DeployTargetCDN {
		existing.Ambiguous = true
		inv.logger.Warn("同一域名在多处绑定,保留先发现的一条", zap.String("domain", d.Domain))
		return
	}
	if existing.FCAccount != nil {
		existing.Ambiguous = true
		inv.logger.Warn("同一域名在多处 FC 绑定,标记冲突", zap.String("domain", d.Domain))
		return
	}
	if existing.Origin == OriginCDN {
		existing.Origin = OriginCDNFC
	}
	existing.FCAccount = account
	existing.FCCert = fcCert
	existing.FCProtocol = d.Protocol
}

// mergeDNSZones 记录单个账号在 AliDNS 下托管的 zone。
func (inv *inventory) mergeDNSZones(account *ent.CloudAccount, zones []string, err error) {
	if inv.cloud.listDNSZones == nil {
		return
	}
	if err != nil {
		inv.dnsAccountsComplete = false
		inv.logger.Warn("扫描账号 AliDNS 域名列表失败",
			zap.String("account", account.Name),
			zap.Error(err),
		)
		return
	}
	inv.result.Coverage.dnsAccounts[account.Name] = struct{}{}
	for _, z := range zones {
		zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if zone == "" {
			continue
		}
		if !containsAccount(inv.zoneAccounts[zone], account) {
			inv.zoneAccounts[zone] = append(inv.zoneAccounts[zone], account)
		}
	}
}

// mergeCDN 合并单个账号的 CDN 加速域名及其证书。
func (inv *inventory) mergeCDN(account *ent.CloudAccount, cdnDomains []cdnpkg.DomainInfo, certs map[string]certObservation, err error) {
	if err != nil {
		inv.logger.Error("扫描账号 CDN 失败,本轮 CDN 观测不完整",
			zap.String("account", account.Name),
			zap.Error(err),
		)
		return
	}
	inv.result.Coverage.addCDNAccount(account.Name)

	for _, d := range cdnDomains {
		inv.addCDNDomain(account, d, certs[d.Domain])
	}
	inv.logger.Info("账号 CDN 扫描完成",
		zap.String("account", account.Name),
		zap.Int("domain_count", len(cdnDomains)),
	)
}

func (inv *inventory) addCDNDomain(account *ent.CloudAccount, d cdnpkg.DomainInfo, cert certObservation) {
	if existing, ok := inv.byDomain[d.Domain]; ok {
		if existing.DeployTarget() == DeployTargetCDN {
			existing.Ambiguous = true
			return
		}
		if existing.DeployTarget() == DeployTargetFC {
			existing.Origin = OriginCDNFC
		} else {
			// 两侧都有:身份不变,但部署目标是 CDN,OSS 侧的 bucket 降格为源站
			existing.Origin = OriginBoth
		}
		existing.Account = account
		existing.CDNAccount = account
		existing.Ambiguous = false
		existing.CDNCert = cert.cert
		existing.CertKnown = cert.known
		existing.Bucket, existing.Region = d.SourceBucket, d.SourceRegion
		return
	}
	inv.byDomain[d.Domain] = &DomainInfo{
		Domain:          d.Domain,
		Bucket:          d.SourceBucket,
		Region:          d.SourceRegion,
		Account:         account,
		Origin:          OriginCDN,
		OSSAccount:      nil,
		CDNAccount:      account,
		FCAccount:       nil,
		DNSAccount:      nil,
		DNSZone:         "",
		DNSStatus:       "",
		DNSNameservers:  nil,
		OwnershipIssues: nil,
		OSSBucket:       "",
		OSSRegion:       "",
		FCProtocol:      "",
		CertKnown:       cert.known,
		Ambiguous:       false,
		OSSCert:         nil,
		CDNCert:         cert.cert,
		FCCert:          nil,
	}
	inv.order = append(inv.order, d.Domain)
}

// finish 补齐回源账号与 DNS 归属,输出按发现顺序排列的快照。
func (inv *inventory) finish(ctx context.Context) Result {
	// 为纯 CDN 域名补齐回源 bucket 所属 OSS 账号（保持 OSSBucket 为空，避免误清未绑定的 OSS 证书）
	for _, name := range inv.order {
		info := inv.byDomain[name]
		if info.Origin == OriginCDN && info.Bucket != "" && info.OSSAccount == nil {
			if owner, ok := inv.bucketOwners[info.Bucket]; ok {
				info.OSSAccount = owner
			}
		}
	}

	// 并发探测权威 zone 与 NS，归属到 AliDNS 账号并计算错配诊断
	if inv.cloud.inspectZone != nil && len(inv.order) > 0 {
		resolveDNSOwnership(ctx, inv.logger, inv.order, inv.byDomain, inv.zoneAccounts, inv.dnsAccountsComplete, inv.cloud.inspectZone)
	}

	result := inv.result
	ossComplete := result.Coverage.OSSComplete()
	result.Domains = make([]DomainInfo, 0, len(inv.order))
	for _, name := range inv.order {
		info := inv.byDomain[name]
		info.OwnershipIssues = computeOwnershipIssues(*info, ossComplete)
		result.Domains = append(result.Domains, *info)
	}
	result.ObservedAt = time.Now()
	return result
}

func containsAccount(list []*ent.CloudAccount, target *ent.CloudAccount) bool {
	for _, item := range list {
		if sameAccount(item, target) {
			return true
		}
	}
	return false
}

func resolveDNSOwnership(
	ctx context.Context,
	logger *zap.Logger,
	order []string,
	byDomain map[string]*DomainInfo,
	zoneAccounts map[string][]*ent.CloudAccount,
	dnsAccountsComplete bool,
	inspectZone func(context.Context, string) (alidns.ZoneInfo, error),
) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, dnsInspectConcurrency)
	for _, name := range order {
		info := byDomain[name]
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(d *DomainInfo) {
			defer wg.Done()
			defer func() { <-sem }()

			z, err := inspectZone(ctx, d.Domain)
			d.DNSZone = z.Zone
			d.DNSNameservers = z.Nameservers
			if err != nil {
				d.DNSStatus = DNSStatusUnknown
				logger.Debug("探测域名 DNS 归属失败", zap.String("domain", d.Domain), zap.Error(err))
				return
			}
			if !z.AliyunNS {
				d.DNSStatus = DNSStatusExternalDNS
				return
			}
			owners := zoneAccounts[strings.ToLower(z.Zone)]
			switch {
			case len(owners) == 1:
				d.DNSStatus = DNSStatusManaged
				d.DNSAccount = owners[0]
			case len(owners) > 1:
				d.DNSStatus = DNSStatusAmbiguous
			case !dnsAccountsComplete:
				d.DNSStatus = DNSStatusUnknown
			default:
				d.DNSStatus = DNSStatusUnmanagedAccount
			}
		}(info)
	}
	wg.Wait()
}

type certObservation struct {
	cert  *CertInfo
	known bool
}

// fetchCDNCerts 并发查询 CDN 域名上已配置证书的有效期
func fetchCDNCerts(ctx context.Context, describe func(string, string, string) (*cdnpkg.CertInfo, error), account *ent.CloudAccount, domains []cdnpkg.DomainInfo) map[string]certObservation {
	certs := make(map[string]certObservation, len(domains))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, cdnCertConcurrency)

	for _, d := range domains {
		if !d.SSLOn {
			mu.Lock()
			certs[d.Domain] = certObservation{cert: nil, known: true}
			mu.Unlock()
			continue
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return certs
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(domain string) {
			defer wg.Done()
			defer func() { <-sem }()

			cert, err := describe(account.AccessKeyID, account.AccessKeySecret, domain)
			mu.Lock()
			defer mu.Unlock()
			// ErrNoCert 是确认结果:域名未配置证书,不是查询失败
			observation := certObservation{known: err == nil || errors.Is(err, cdnpkg.ErrNoCert), cert: nil}
			if cert != nil {
				observation.cert = &CertInfo{ValidStartDate: cert.ValidStartDate, ValidEndDate: cert.ValidEndDate}
			}
			certs[domain] = observation
		}(d.Domain)
	}
	wg.Wait()
	return certs
}
