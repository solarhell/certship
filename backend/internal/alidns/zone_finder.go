// Package alidns 提供阿里云 DNS 相关辅助能力。
package alidns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	alidnssdk "github.com/go-acme/alidns-20150109/v5/client"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/solarhell/certship/pkg/ent"
)

var (
	// ErrExternalDNS indicates the domain's authoritative nameservers do not point to Aliyun DNS.
	ErrExternalDNS = errors.New("external dns")
	// ErrDNSAccountMissing indicates Aliyun NS is active, but none of the configured accounts owns the zone.
	ErrDNSAccountMissing = errors.New("dns account missing")
	// ErrDNSZoneAmbiguous indicates multiple configured accounts hold the zone.
	ErrDNSZoneAmbiguous = errors.New("dns zone ambiguous")
)

// 阿里云 DNS 的权威 NS 域名后缀。
// 免费版:dns*.hichina.com;付费/企业版:ns*.alidns.com。
const (
	aliyunFreeNSSuffix = ".hichina.com."
	aliyunPaidNSSuffix = ".alidns.com."
)

// dnsQueryTimeout 单次 DNS 查询的超时
const dnsQueryTimeout = 10 * time.Second

// ZoneInfo 描述一个域名所在权威 zone 的公开 DNS 归属线索。
type ZoneInfo struct {
	Zone        string
	AliyunNS    bool
	Nameservers []string
}

// FindAccountForDomain 在 accounts 里找到一个 AliDNS 真正托管 domain 所在 zone 的账号。
//
// 判定:
//  1. 查 zone 的权威 NS,必须指向阿里云(*.hichina.com / *.alidns.com)——
//     排除"域名注册在阿里云但 NS 改到 Cloudflare/DNSPod"。
//  2. 该 zone 在某个 enabled 账号的 AliDNS 下(DescribeDomainInfo 能查到)。
//
// resolvers 是显式指定的递归 DNS(host:port)。不走系统解析器是有意的:
// 服务器上的 /etc/resolv.conf 可能指向内网 DNS 或被劫持,拿到的 SOA/NS 与公网不一致,
// 会让 zone 判定张冠李戴——而这个判定的结果直接决定用哪个账号做 DNS-01 挑战。
//
// 返回匹配的账号和 zone(不含末尾点);没有匹配返回 error。
func FindAccountForDomain(
	ctx context.Context,
	logger *zap.Logger,
	domain string,
	accounts []*ent.CloudAccount,
	resolvers []string,
	opts ...Option,
) (*ent.CloudAccount, string, error) {
	zone, aliyunNS, err := InspectZone(ctx, domain, resolvers)
	if err != nil {
		if zone == "" {
			return nil, "", fmt.Errorf("查询 %s 的 zone 失败: %w", domain, err)
		}
		return nil, zone, fmt.Errorf("查询 zone %s 的 NS 失败: %w", zone, err)
	}
	if !aliyunNS {
		return nil, zone, fmt.Errorf("%w: zone %s 的 NS 未指向阿里云 DNS", ErrExternalDNS, zone)
	}

	for _, acc := range accounts {
		if !acc.Enabled {
			continue
		}
		client, clientErr := newClient(acc.AccessKeyID, acc.AccessKeySecret, opts...)
		if clientErr != nil {
			logger.Warn("创建 AliDNS client 失败", zap.String("account", acc.Name), zap.Error(clientErr))
			continue
		}
		req := new(alidnssdk.DescribeDomainInfoRequest).SetDomainName(zone)
		if _, describeErr := alidnssdk.DescribeDomainInfoWithContext(ctx, client, req, new(dara.RuntimeOptions)); describeErr != nil {
			logger.Debug("账号不持有 zone",
				zap.String("account", acc.Name),
				zap.String("zone", zone),
				zap.Error(describeErr),
			)
			continue
		}
		return acc, zone, nil
	}
	return nil, zone, fmt.Errorf("%w: zone %s 的 NS 指向阿里云,但不在已添加的任何云账号下(请添加持有此 zone 的阿里云账号)", ErrDNSAccountMissing, zone)
}

// InspectZone 找出 domain 所属的权威 zone,并判断该 zone 的 NS 是否指向阿里云。
//
// 单独导出是因为"这个域名被判到了哪个 zone"是排查签发失败时最先要问的问题,
// 而它只依赖 DNS,不需要任何云账号。
func InspectZone(ctx context.Context, domain string, resolvers []string) (string, bool, error) {
	info, err := InspectZoneDetails(ctx, domain, resolvers)
	return info.Zone, info.AliyunNS, err
}

// InspectZoneDetails 找出 domain 所属权威 zone、规范化后的权威 NS 列表以及是否由阿里云托管 DNS。
func InspectZoneDetails(ctx context.Context, domain string, resolvers []string) (ZoneInfo, error) {
	fqdn := dns.Fqdn(domain)

	opts := dns01.NewOptions()
	opts.RecursiveNameservers = resolvers
	opts.Timeout = dnsQueryTimeout
	// zone 探测使用独立 client，不修改并发签发正在使用的全局解析器。
	client := dns01.NewClient(opts)
	authZone, err := client.FindZoneByFqdn(ctx, fqdn)
	if err != nil {
		return ZoneInfo{}, err
	}

	zone := strings.ToLower(dns01.UnFqdn(authZone))
	nss, err := lookupNS(ctx, zone, resolvers)
	if err != nil {
		return ZoneInfo{Zone: zone, AliyunNS: false, Nameservers: nil}, err
	}
	if len(nss) == 0 {
		return ZoneInfo{Zone: zone, AliyunNS: false, Nameservers: nil}, fmt.Errorf("zone %s 没有查到 NS 记录", zone)
	}

	normalized := normalizeNameservers(nss)
	return ZoneInfo{
		Zone:        zone,
		AliyunNS:    hasAliyunNS(normalized),
		Nameservers: normalized,
	}, nil
}

// ListZones 列举指定阿里云账号下 AliDNS 托管的全部顶级 zone（小写、不含末尾点）。
func ListZones(ctx context.Context, accessKeyID, accessKeySecret string, opts ...Option) ([]string, error) {
	client, err := newClient(accessKeyID, accessKeySecret, opts...)
	if err != nil {
		return nil, err
	}

	const pageSize int64 = 100
	var zones []string
	for page := int64(1); ; page++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		req := new(alidnssdk.DescribeDomainsRequest).
			SetPageNumber(page).
			SetPageSize(pageSize)
		resp, describeErr := alidnssdk.DescribeDomainsWithContext(ctx, client, req, new(dara.RuntimeOptions))
		if describeErr != nil {
			return nil, fmt.Errorf("describe domains page %d: %w", page, describeErr)
		}
		pageZones := zoneNamesFromPage(resp)
		zones = append(zones, pageZones...)

		var total int64
		if resp.Body != nil && resp.Body.TotalCount != nil {
			total = *resp.Body.TotalCount
		}
		if len(pageZones) == 0 || int64(len(zones)) >= total || int64(len(pageZones)) < pageSize {
			break
		}
	}

	slices.Sort(zones)
	return slices.Compact(zones), nil
}

// zoneNamesFromPage 取出一页 DescribeDomains 结果里的 zone 名（小写、不含末尾点）。
func zoneNamesFromPage(resp *alidnssdk.DescribeDomainsResponse) []string {
	if resp.Body == nil || resp.Body.Domains == nil {
		return nil
	}
	var names []string
	for _, item := range resp.Body.Domains.Domain {
		if item == nil || item.DomainName == nil {
			continue
		}
		name := strings.ToLower(dns01.UnFqdn(strings.TrimSpace(*item.DomainName)))
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func normalizeNameservers(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func hasAliyunNS(hosts []string) bool {
	for _, host := range hosts {
		fqdn := host + "."
		for _, suffix := range [...]string{aliyunFreeNSSuffix, aliyunPaidNSSuffix} {
			if strings.HasSuffix(fqdn, suffix) {
				return true
			}
		}
	}
	return false
}

// lookupNS 依次向 resolvers 查询 zone 的 NS 记录,返回第一个成功的结果
func lookupNS(ctx context.Context, zone string, resolvers []string) ([]string, error) {
	if len(resolvers) == 0 {
		return systemLookupNS(ctx, zone)
	}

	msg := new(dns.Msg).SetQuestion(dns.Fqdn(zone), dns.TypeNS)
	client := new(dns.Client)
	client.Timeout = dnsQueryTimeout

	var lastErr error
	for _, server := range resolvers {
		resp, _, err := client.ExchangeContext(ctx, msg, server)
		if err != nil {
			lastErr = fmt.Errorf("向 %s 查询 %s 的 NS 失败: %w", server, zone, err)
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			lastErr = fmt.Errorf("向 %s 查询 %s 的 NS 返回 %s", server, zone, dns.RcodeToString[resp.Rcode])
			continue
		}
		var hosts []string
		for _, rr := range resp.Answer {
			if ns, ok := rr.(*dns.NS); ok {
				hosts = append(hosts, ns.Ns)
			}
		}
		return hosts, nil
	}
	return nil, lastErr
}

// clientOptions 是 AliDNS OpenAPI 客户端的可选参数,零值即默认公网 endpoint。
type clientOptions struct {
	protocol   string
	endpoint   string
	httpClient dara.HttpClient
}

// Option 调整 AliDNS OpenAPI 客户端参数。
type Option func(*clientOptions)

// WithEndpoint 让 AliDNS OpenAPI 请求发往 baseURL（如 http://host:port）并用 httpClient 发送。
// 用于私有化/测试 endpoint；默认按 region 访问阿里云公网 endpoint。
func WithEndpoint(baseURL *url.URL, httpClient *http.Client) Option {
	return func(o *clientOptions) {
		o.protocol = baseURL.Scheme
		o.endpoint = baseURL.Host
		o.httpClient = stdHTTPClient{client: httpClient}
	}
}

// stdHTTPClient 把 *[http.Client] 适配成阿里云 SDK 的 HttpClient。
type stdHTTPClient struct {
	client *http.Client
}

func (c stdHTTPClient) Call(request *http.Request, _ *http.Transport) (*http.Response, error) {
	return c.client.Do(request) //nolint:gosec // G704: 只转发 SDK 按配置 endpoint 构造的请求，URL 不来自外部输入
}

func newClient(accessKeyID, accessKeySecret string, opts ...Option) (*alidnssdk.Client, error) {
	o := clientOptions{protocol: "", endpoint: "", httpClient: nil}
	for _, opt := range opts {
		opt(&o)
	}
	cfg := new(openapi.Config).
		SetRegionId("cn-hangzhou").
		SetAccessKeyId(accessKeyID).
		SetAccessKeySecret(accessKeySecret)
	if o.endpoint != "" {
		cfg.SetEndpoint(o.endpoint)
	}
	if o.protocol != "" {
		cfg.SetProtocol(o.protocol)
	}
	if o.httpClient != nil {
		cfg.HttpClient = o.httpClient
	}
	return alidnssdk.NewClient(cfg)
}
