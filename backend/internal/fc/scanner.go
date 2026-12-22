package fc

import (
	"context"
	"fmt"
	"strings"
	"sync"

	fcclient "github.com/alibabacloud-go/fc-20230330/v4/client"
	"go.uber.org/zap"

	"github.com/solarhell/certship/pkg/ent"
)

const (
	regionScanConcurrency = 4
	certFetchConcurrency  = 8
	listPageLimit         = int32(100)
)

// ScanResult 是一次账号级 FC 3.0 扫描的结果。
// Regions 是需要扫描的全部地域，CoveredRegions 是完整拉取成功的地域；
// 两者长度相等才表示该账号的 FC 观测完整。
type ScanResult struct {
	Domains        []DomainInfo
	Regions        []string
	CoveredRegions []string
}

type regionScan struct {
	region  string
	domains []DomainInfo
	err     error
}

// ScanAccount 按账号配置的 FcRegions 并发扫描 FC 3.0 自定义域名。
// 未配置 FcRegions 时直接返回空的完整结果。
func (m *Manager) ScanAccount(ctx context.Context, account *ent.CloudAccount) (ScanResult, error) {
	regions, err := NormalizeRegions(account.FcRegions)
	if err != nil {
		return ScanResult{Domains: nil, Regions: nil, CoveredRegions: nil}, err
	}
	if len(regions) == 0 {
		return ScanResult{Domains: nil, Regions: nil, CoveredRegions: nil}, nil
	}

	results := make([]regionScan, len(regions))
	var wg sync.WaitGroup
	sem := make(chan struct{}, regionScanConcurrency)

	for i, region := range regions {
		select {
		case <-ctx.Done():
			wg.Wait()
			return ScanResult{Domains: nil, Regions: regions, CoveredRegions: nil}, ctx.Err()
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, reg string) {
			defer wg.Done()
			defer func() { <-sem }()
			domains, scanErr := m.scanRegion(ctx, account.AccessKeyID, account.AccessKeySecret, reg)
			results[idx] = regionScan{region: reg, domains: domains, err: scanErr}
		}(i, region)
	}
	wg.Wait()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ScanResult{Domains: nil, Regions: regions, CoveredRegions: nil}, ctxErr
	}

	out := ScanResult{
		Domains:        nil,
		Regions:        regions,
		CoveredRegions: make([]string, 0, len(regions)),
	}
	for _, r := range results {
		if r.err != nil {
			m.logger.Error("扫描账号 FC 地域失败，本轮 FC 观测不完整",
				zap.String("account", account.Name),
				zap.String("region", r.region),
				zap.Error(r.err),
			)
			continue
		}
		out.CoveredRegions = append(out.CoveredRegions, r.region)
		out.Domains = append(out.Domains, r.domains...)
	}
	return out, nil
}

func (m *Manager) scanRegion(ctx context.Context, accessKeyID, accessKeySecret, region string) ([]DomainInfo, error) {
	client, err := m.newClient(accessKeyID, accessKeySecret, region)
	if err != nil {
		return nil, fmt.Errorf("创建 FC 客户端失败 (%s): %w", region, err)
	}

	var (
		domains      []DomainInfo
		missingCerts []int
		nextToken    string
	)
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		page, token, pageErr := m.listRegionPage(client, region, nextToken)
		if pageErr != nil {
			return nil, pageErr
		}
		domains, missingCerts = m.appendRegionPage(domains, missingCerts, page, region)
		nextToken = token
		if nextToken == "" {
			break
		}
	}

	if len(missingCerts) > 0 {
		m.backfillCerts(ctx, accessKeyID, accessKeySecret, region, domains, missingCerts)
	}
	return domains, nil
}

func (m *Manager) listRegionPage(client *fcclient.Client, region, nextToken string) ([]*fcclient.CustomDomain, string, error) {
	req := new(fcclient.ListCustomDomainsRequest).SetLimit(listPageLimit)
	if nextToken != "" {
		req.SetNextToken(nextToken)
	}
	resp, err := client.ListCustomDomains(req)
	if err != nil {
		return nil, "", fmt.Errorf("查询 FC 自定义域名列表失败 (%s): %w", region, err)
	}
	if resp == nil || resp.Body == nil {
		return nil, "", fmt.Errorf("查询 FC 自定义域名列表返回不完整响应 (%s)", region)
	}
	return resp.Body.CustomDomains, strings.TrimSpace(deref(resp.Body.NextToken)), nil
}

func (m *Manager) appendRegionPage(domains []DomainInfo, missingCerts []int, items []*fcclient.CustomDomain, region string) ([]DomainInfo, []int) {
	for _, item := range items {
		info, needBackfill, ok := m.parseListDomain(item, region)
		if !ok {
			continue
		}
		idx := len(domains)
		domains = append(domains, info)
		if needBackfill {
			missingCerts = append(missingCerts, idx)
		}
	}
	return domains, missingCerts
}

func (m *Manager) parseListDomain(item *fcclient.CustomDomain, region string) (DomainInfo, bool, bool) {
	if item == nil {
		return DomainInfo{Domain: "", Region: "", Protocol: "", Cert: nil, CertKnown: false}, false, false
	}
	name := strings.ToLower(strings.TrimSpace(deref(item.DomainName)))
	if name == "" {
		return DomainInfo{Domain: "", Region: "", Protocol: "", Cert: nil, CertKnown: false}, false, false
	}
	// CertShip 当前按精确主机名做 DNS-01、本地校验证书与 443 探测，暂跳过通配符 FC 自定义域名。
	if strings.HasPrefix(name, "*.") {
		m.logger.Warn("跳过通配符 FC 自定义域名（暂不支持自动签发）",
			zap.String("domain", name),
			zap.String("region", region),
		)
		return DomainInfo{Domain: "", Region: "", Protocol: "", Cert: nil, CertKnown: false}, false, false
	}
	cert, known, parseErr := parseCertConfig(item.CertConfig)
	if parseErr != nil {
		m.logger.Warn("解析 FC 列表证书失败",
			zap.String("domain", name),
			zap.String("region", region),
			zap.Error(parseErr),
		)
	}
	// 列表响应只含 certName 未内联 PEM 时，回查 GetCustomDomain 获取证书正文。
	needBackfill := !known && parseErr == nil
	return DomainInfo{
		Domain:    name,
		Region:    region,
		Protocol:  deref(item.Protocol),
		Cert:      cert,
		CertKnown: known,
	}, needBackfill, true
}

func (m *Manager) backfillCerts(
	ctx context.Context,
	accessKeyID, accessKeySecret, region string,
	domains []DomainInfo,
	indices []int,
) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, certFetchConcurrency)
	for _, idx := range indices {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			detail, found, err := m.GetDomain(accessKeyID, accessKeySecret, region, domains[i].Domain)
			if err != nil {
				m.logger.Warn("回查 FC 域名证书详情失败",
					zap.String("domain", domains[i].Domain),
					zap.String("region", region),
					zap.Error(err),
				)
				return
			}
			if !found {
				domains[i].Cert = nil
				domains[i].CertKnown = true
				return
			}
			domains[i].Cert = detail.Cert
			domains[i].CertKnown = detail.CertKnown
			if detail.Protocol != "" {
				domains[i].Protocol = detail.Protocol
			}
		}(idx)
	}
	wg.Wait()
}
