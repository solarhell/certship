// Package alidns 提供阿里云 DNS 相关辅助能力。
package alidns

import (
	"context"
	"errors"
	"fmt"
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
var aliyunNSSuffixes = []string{".hichina.com.", ".alidns.com."}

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
		client, err := newClient(acc.AccessKeyID, acc.AccessKeySecret)
		if err != nil {
			logger.Warn("创建 AliDNS client 失败", zap.String("account", acc.Name), zap.Error(err))
			continue
		}
		req := new(alidnssdk.DescribeDomainInfoRequest).SetDomainName(zone)
		if _, err := alidnssdk.DescribeDomainInfoWithContext(ctx, client, req, &dara.RuntimeOptions{}); err != nil {
			logger.Debug("账号不持有 zone",
				zap.String("account", acc.Name),
				zap.String("zone", zone),
				zap.Error(err),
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
func InspectZone(ctx context.Context, domain string, resolvers []string) (zone string, aliyunNS bool, err error) {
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
		return ZoneInfo{Zone: zone}, err
	}
	if len(nss) == 0 {
		return ZoneInfo{Zone: zone}, fmt.Errorf("zone %s 没有查到 NS 记录", zone)
	}

	normalized := normalizeNameservers(nss)
	return ZoneInfo{
		Zone:        zone,
		AliyunNS:    hasAliyunNS(normalized),
		Nameservers: normalized,
	}, nil
}

// ListZones 列举指定阿里云账号下 AliDNS 托管的全部顶级 zone（小写、不含末尾点）。
func ListZones(ctx context.Context, accessKeyID, accessKeySecret string) ([]string, error) {
	client, err := newClient(accessKeyID, accessKeySecret)
	if err != nil {
		return nil, err
	}

	const pageSize int64 = 100
	var zones []string
	for page := int64(1); ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req := new(alidnssdk.DescribeDomainsRequest).
			SetPageNumber(page).
			SetPageSize(pageSize)
		resp, err := alidnssdk.DescribeDomainsWithContext(ctx, client, req, &dara.RuntimeOptions{})
		if err != nil {
			return nil, fmt.Errorf("describe domains page %d: %w", page, err)
		}
		var pageZones []string
		if resp.Body != nil && resp.Body.Domains != nil {
			for _, item := range resp.Body.Domains.Domain {
				if item == nil || item.DomainName == nil {
					continue
				}
				name := strings.ToLower(dns01.UnFqdn(strings.TrimSpace(*item.DomainName)))
				if name != "" {
					pageZones = append(pageZones, name)
				}
			}
		}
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
		for _, suffix := range aliyunNSSuffixes {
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
	client := &dns.Client{Timeout: dnsQueryTimeout}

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

func newClient(accessKeyID, accessKeySecret string) (*alidnssdk.Client, error) {
	cfg := new(openapi.Config).
		SetRegionId("cn-hangzhou").
		SetAccessKeyId(accessKeyID).
		SetAccessKeySecret(accessKeySecret)
	return alidnssdk.NewClient(cfg)
}
