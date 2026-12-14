package oss

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	alioss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/certtime"
	"github.com/solarhell/certship/pkg/ent"
)

// ErrCnameNotFound 表示域名确认已不在该 bucket 的自定义域名列表中，区别于查询失败。
var ErrCnameNotFound = errors.New("oss cname not found")

// CertInfo 从 OSS ListCname 接口读取的现有证书信息
type CertInfo struct {
	ValidStartDate time.Time
	ValidEndDate   time.Time
}

// DomainInfo 描述一个 OSS bucket 绑定的自定义域名及其所属账号信息
type DomainInfo struct {
	Domain  string
	Bucket  string
	Region  string // 如 "cn-hangzhou"
	Account *ent.CloudAccount
	// OSSCert 为 nil 表示该域名在 OSS 侧未绑定证书
	OSSCert   *CertInfo
	CertKnown bool
}

// ScanResult 单个账号的扫描结果。
//
// CoveredBuckets 只包含 ListCname 成功（含确认空结果）的 bucket；
// 和完整 Buckets 清单比较可判断是否有被查询失败遗漏的资源。
type ScanResult struct {
	Domains        []DomainInfo
	CoveredBuckets []string
	// 完整无过滤的 bucket 清单，只有全部分页成功才返回。
	Buckets []string
}

// Scanner 负责扫描阿里云 OSS bucket 和自定义域名
type Scanner struct {
	logger *zap.Logger
	client func(string, string, string) *alioss.Client
}

// ScannerOption 调整 Scanner 的构造参数。
type ScannerOption func(*Scanner)

// WithEndpoint 让 Scanner 以 path-style 访问指定 OSS endpoint，并用 httpClient 发送请求。
// 用于私有化/测试 endpoint；默认按 region 访问阿里云公网 endpoint。
func WithEndpoint(endpoint string, httpClient *http.Client) ScannerOption {
	return func(s *Scanner) {
		s.client = func(accessKeyID, accessKeySecret, region string) *alioss.Client {
			return alioss.NewClient(newConfig(accessKeyID, accessKeySecret, region).
				WithEndpoint(endpoint).
				WithUsePathStyle(true).
				WithHttpClient(httpClient))
		}
	}
}

func NewScanner(logger *zap.Logger, opts ...ScannerOption) *Scanner {
	s := &Scanner{logger: logger, client: newClient}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// bucketCnameConcurrency 单账号内并发查询 bucket CNAME 的上限，
// 既能大幅缩短多 bucket 扫描耗时，也避免瞬时打满 OSS 管控接口或连接数。
const bucketCnameConcurrency = 8

type bucketEntry struct {
	name   string
	region string
}

type bucketCnameOutcome struct {
	domains []DomainInfo
	err     error
}

// ScanAccount 扫描单个账号下所有 bucket 的自定义域名。
// 列 bucket 失败时返回 error(整个账号不可信);单个 bucket 的 ListCname 失败只是
// 不计入 CoveredBuckets,不影响其它 bucket。
func (s *Scanner) ScanAccount(ctx context.Context, account *ent.CloudAccount) (ScanResult, error) {
	listClient := s.client(account.AccessKeyID, account.AccessKeySecret, "cn-hangzhou")

	var buckets []bucketEntry
	p := listClient.NewListBucketsPaginator(new(alioss.ListBucketsRequest))
	for p.HasNext() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return ScanResult{}, fmt.Errorf("list buckets: %w", err)
		}
		for _, bucket := range page.Buckets {
			bucketName := alioss.ToString(bucket.Name)
			location := alioss.ToString(bucket.Location)
			region := strings.TrimPrefix(location, "oss-")
			buckets = append(buckets, bucketEntry{name: bucketName, region: region})
		}
	}
	if err := ctx.Err(); err != nil {
		return ScanResult{}, err
	}

	// 按 region 复用 OSS client，避免为每个 bucket 重复建立 TCP/TLS 连接池。
	clientsByRegion := make(map[string]*alioss.Client)
	clientsByRegion["cn-hangzhou"] = listClient
	for _, b := range buckets {
		if _, ok := clientsByRegion[b.region]; !ok {
			clientsByRegion[b.region] = s.client(account.AccessKeyID, account.AccessKeySecret, b.region)
		}
	}

	outcomes := make([]bucketCnameOutcome, len(buckets))
	sem := make(chan struct{}, bucketCnameConcurrency)
	var wg sync.WaitGroup
	for i, b := range buckets {
		select {
		case <-ctx.Done():
			wg.Wait()
			return ScanResult{}, ctx.Err()
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, entry bucketEntry, client *alioss.Client) {
			defer wg.Done()
			defer func() { <-sem }()
			domains, listErr := s.listBucketCnamesWithClient(ctx, client, account, entry.name, entry.region)
			outcomes[idx] = bucketCnameOutcome{domains: domains, err: listErr}
		}(i, b, clientsByRegion[b.region])
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return ScanResult{}, err
	}

	result := ScanResult{
		Domains:        nil,
		CoveredBuckets: make([]string, 0, len(buckets)),
		Buckets:        make([]string, 0, len(buckets)),
	}
	for i, b := range buckets {
		result.Buckets = append(result.Buckets, b.name)
		if outcomes[i].err != nil {
			s.logger.Warn("获取 bucket CNAME 失败，本轮资源观测不完整",
				zap.String("bucket", b.name),
				zap.String("region", b.region),
				zap.Error(outcomes[i].err),
			)
			continue
		}
		result.Domains = append(result.Domains, outcomes[i].domains...)
		result.CoveredBuckets = append(result.CoveredBuckets, b.name)
	}
	return result, nil
}

func (s *Scanner) listBucketCnamesWithClient(ctx context.Context, client *alioss.Client, account *ent.CloudAccount, bucket, region string) ([]DomainInfo, error) {
	result, err := client.ListCname(ctx, &alioss.ListCnameRequest{
		Bucket:        new(bucket),
		RequestCommon: noRequestCommon(),
	})
	if err != nil {
		if isNoSuchCname(err) {
			return nil, nil
		}
		return nil, err
	}

	var domains []DomainInfo
	for _, cname := range result.Cnames {
		domain := alioss.ToString(cname.Domain)
		status := alioss.ToString(cname.Status)
		if domain == "" || status != "Enabled" {
			if domain != "" {
				s.logger.Debug("跳过非 Enabled 状态的 CNAME",
					zap.String("domain", domain),
					zap.String("status", status),
				)
			}
			continue
		}

		// 读取 OSS 侧已绑定的证书信息
		ossCert := parseCert(cname.Certificate)
		info := DomainInfo{
			Domain:    domain,
			Bucket:    bucket,
			Region:    region,
			Account:   account,
			OSSCert:   ossCert,
			CertKnown: cname.Certificate == nil || alioss.ToString(cname.Certificate.Status) == "Disabled" || ossCert != nil,
		}

		domains = append(domains, info)
	}
	return domains, nil
}

// CnameInfo 一条 OSS 自定义域名绑定的现状
type CnameInfo struct {
	Domain string
	Status string
	Cert   *CertInfo
}

// FindCname 查询某个域名当前是否还绑定在该 bucket 上。
//
// 三种返回要分清楚:
//   - (info, nil)   域名确实绑着
//   - (nil, ErrCnameNotFound) 域名确实不在这个 bucket 上了
//   - (nil, err)    查不到,不能据此下任何结论
//
// 部署前拿它做预检:域名早已解绑时直接放弃,不必先去 Let's Encrypt 白签一张证书。
func (s *Scanner) FindCname(ctx context.Context, account *ent.CloudAccount, bucket, region, domain string) (*CnameInfo, error) {
	if bucket == "" {
		return nil, fmt.Errorf("域名 %s 没有关联的 bucket", domain)
	}
	client := s.client(account.AccessKeyID, account.AccessKeySecret, region)
	result, err := client.ListCname(ctx, &alioss.ListCnameRequest{
		Bucket:        new(bucket),
		RequestCommon: noRequestCommon(),
	})
	if err != nil {
		if isNoSuchCname(err) {
			return nil, ErrCnameNotFound
		}
		return nil, fmt.Errorf("list cname for %s: %w", bucket, err)
	}
	for _, cname := range result.Cnames {
		if alioss.ToString(cname.Domain) != domain {
			continue
		}
		return &CnameInfo{
			Domain: domain,
			Status: alioss.ToString(cname.Status),
			Cert:   parseCert(cname.Certificate),
		}, nil
	}
	return nil, ErrCnameNotFound
}

// isNoSuchCname 判断 ListCname 错误是否表示 bucket 上没有任何自定义域名。
func isNoSuchCname(err error) bool {
	serviceErr, ok := errors.AsType[*alioss.ServiceError](err)
	return ok && serviceErr.Code == "NoSuchCname"
}

// GetDomainCert 查询指定域名在 OSS 侧的证书信息,查不到返回 nil
func (s *Scanner) GetDomainCert(ctx context.Context, account *ent.CloudAccount, bucket, region, domain string) *CertInfo {
	info, err := s.FindCname(ctx, account, bucket, region, domain)
	if err != nil || info == nil {
		return nil
	}
	return info.Cert
}

// parseCert 把 ListCname 返回的证书信息转成 CertInfo，读不出有效期时返回 nil
func parseCert(cert *alioss.CnameCertificate) *CertInfo {
	if cert == nil || alioss.ToString(cert.Status) == "Disabled" {
		return nil
	}
	end, ok := certtime.Parse(alioss.ToString(cert.ValidEndDate))
	if !ok {
		return nil
	}
	// 起始时间解析失败时保持零值
	start, _ := certtime.Parse(alioss.ToString(cert.ValidStartDate))
	return &CertInfo{ValidStartDate: start, ValidEndDate: end}
}

func newClient(accessKeyID, accessKeySecret, region string) *alioss.Client {
	return alioss.NewClient(newConfig(accessKeyID, accessKeySecret, region))
}

func newConfig(accessKeyID, accessKeySecret, region string) *alioss.Config {
	return alioss.LoadDefaultConfig().
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			accessKeyID,
			accessKeySecret,
			"",
		)).WithReadWriteTimeout(15 * time.Second).
		WithRegion(region)
}
