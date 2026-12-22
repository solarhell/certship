// Package fc 负责阿里云函数计算 FC 3.0 自定义域名的发现与 HTTPS 证书部署。
package fc

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	fcclient "github.com/alibabacloud-go/fc-20230330/v4/client"
	dara "github.com/alibabacloud-go/tea/dara"
	tea "github.com/alibabacloud-go/tea/tea"
	"go.uber.org/zap"
)

const (
	errDomainNotFound = "DomainNameNotFound"
	maxCertNameLen    = 128
)

// CertInfo 描述 FC 自定义域名上已配置证书的有效期。
type CertInfo struct {
	ValidStartDate time.Time
	ValidEndDate   time.Time
}

// DomainInfo 描述一个阿里云 FC 3.0 自定义域名及其当前证书观测结果。
type DomainInfo struct {
	Domain    string
	Region    string
	Protocol  string
	Cert      *CertInfo
	CertKnown bool
}

// Manager 负责阿里云 FC 3.0 自定义域名扫描、查询与证书部署。
type Manager struct {
	logger     *zap.Logger
	protocol   string
	endpoint   string
	httpClient dara.HttpClient
}

// Option 调整 Manager 的构造参数。
type Option func(*Manager)

// WithEndpoint 让 Manager 访问 baseURL（如 http://host:port）指定的 FC OpenAPI endpoint，
// 并用 httpClient 发送请求。用于私有化/测试 endpoint；默认按 region 访问阿里云公网 endpoint。
func WithEndpoint(baseURL *url.URL, httpClient *http.Client) Option {
	return func(m *Manager) {
		m.protocol = baseURL.Scheme
		m.endpoint = baseURL.Host
		m.httpClient = stdHTTPClient{client: httpClient}
	}
}

// NewManager 创建 FC 3.0 管理器。
func NewManager(logger *zap.Logger, opts ...Option) *Manager {
	m := &Manager{logger: logger, protocol: "", endpoint: "", httpClient: nil}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// NormalizeRegions 规范化并校验 FC 地域列表（去空格、小写、排序去重）。
func NormalizeRegions(regions []string) ([]string, error) {
	if len(regions) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(regions))
	for _, raw := range regions {
		r := strings.ToLower(strings.TrimSpace(raw))
		if r == "" {
			continue
		}
		if !isValidRegionID(r) {
			return nil, fmt.Errorf("无效的 FC 地域 ID: %q", raw)
		}
		out = append(out, r)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// EndpointForRegion 返回官方 FC 3.0 SDK 为 region 解析出的公网 endpoint（已修正空白字符）。
func EndpointForRegion(region string) (string, error) {
	config := new(openapi.Config).
		SetAccessKeyId("placeholder").
		SetAccessKeySecret("placeholder").
		SetRegionId(strings.ToLower(strings.TrimSpace(region)))
	client, err := fcclient.NewClient(config)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(dara.StringValue(client.Endpoint)), nil
}

func (m *Manager) newClient(accessKeyID, accessKeySecret, region string) (*fcclient.Client, error) {
	config := new(openapi.Config).
		SetAccessKeyId(accessKeyID).
		SetAccessKeySecret(accessKeySecret).
		SetRegionId(region).
		SetReadTimeout(15000).
		SetConnectTimeout(5000)
	if m.endpoint != "" {
		config.SetEndpoint(m.endpoint)
	}
	if m.protocol != "" {
		config.SetProtocol(m.protocol)
	}
	if m.httpClient != nil {
		config.HttpClient = m.httpClient
	}
	client, err := fcclient.NewClient(config)
	if err != nil {
		return nil, err
	}
	// fc-20230330/v4 内置 EndpointMap 中 ap-southeast-5 末尾带 \t，统一去空白。
	if client.Endpoint != nil {
		client.Endpoint = new(strings.TrimSpace(dara.StringValue(client.Endpoint)))
	}
	return client, nil
}

// stdHTTPClient 把 *[http.Client] 适配成阿里云 SDK 的 HttpClient。
type stdHTTPClient struct {
	client *http.Client
}

func (c stdHTTPClient) Call(request *http.Request, _ *http.Transport) (*http.Response, error) {
	return c.client.Do(request) //nolint:gosec // G704: 只转发 SDK 按配置 endpoint 构造的请求，URL 不来自外部输入
}

// GetDomain 查询指定地域下单个 FC 自定义域名的当前配置与证书状态。
//
// 返回 (nil, false, nil) 表示确认域名不存在；返回 error 表示查不到（如限流或权限不足）。
func (m *Manager) GetDomain(accessKeyID, accessKeySecret, region, domain string) (*DomainInfo, bool, error) {
	client, err := m.newClient(accessKeyID, accessKeySecret, region)
	if err != nil {
		return nil, false, fmt.Errorf("创建 FC 客户端失败: %w", err)
	}
	resp, err := client.GetCustomDomain(new(domain))
	if err != nil {
		if isDomainNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("查询 FC 自定义域名 %s (%s) 失败: %w", domain, region, err)
	}
	if resp == nil || resp.Body == nil {
		return nil, false, fmt.Errorf("查询 FC 自定义域名 %s (%s) 返回不完整响应", domain, region)
	}
	cert, known, parseErr := parseCertConfig(resp.Body.CertConfig)
	if parseErr != nil {
		m.logger.Warn("解析 FC 域名证书失败", zap.String("domain", domain), zap.String("region", region), zap.Error(parseErr))
	}
	return &DomainInfo{
		Domain:    domain,
		Region:    region,
		Protocol:  deref(resp.Body.Protocol),
		Cert:      cert,
		CertKnown: known,
	}, true, nil
}

// DeployCert 通过 Read-Modify-Write 更新 FC 自定义域名证书，完整保留原有路由、TLS、WAF、CORS 与鉴权配置。
func (m *Manager) DeployCert(accessKeyID, accessKeySecret, region, domain, certPEM, keyPEM string) error {
	client, err := m.newClient(accessKeyID, accessKeySecret, region)
	if err != nil {
		return fmt.Errorf("创建 FC 客户端失败: %w", err)
	}

	getResp, err := client.GetCustomDomain(new(domain))
	if err != nil {
		return fmt.Errorf("读取 FC 自定义域名 %s (%s) 配置失败: %w", domain, region, err)
	}
	if getResp == nil || getResp.Body == nil {
		return fmt.Errorf("读取 FC 自定义域名 %s (%s) 返回空响应", domain, region)
	}

	current := getResp.Body
	certCfg := new(fcclient.CertConfig).
		SetCertName(buildCertName(domain, time.Now())).
		SetCertificate(strings.TrimSpace(certPEM)).
		SetPrivateKey(strings.TrimSpace(keyPEM))

	input := new(fcclient.UpdateCustomDomainInput).
		SetProtocol(targetProtocol(deref(current.Protocol))).
		SetCertConfig(certCfg)
	if current.AuthConfig != nil {
		input.SetAuthConfig(current.AuthConfig)
	}
	if current.CorsConfig != nil {
		input.SetCorsConfig(current.CorsConfig)
	}
	if current.RouteConfig != nil {
		input.SetRouteConfig(current.RouteConfig)
	}
	if current.TlsConfig != nil {
		input.SetTlsConfig(current.TlsConfig)
	}
	if current.WafConfig != nil {
		input.SetWafConfig(current.WafConfig)
	}

	req := new(fcclient.UpdateCustomDomainRequest).SetBody(input)
	if _, err = client.UpdateCustomDomain(new(domain), req); err != nil {
		return fmt.Errorf("部署证书到 FC 自定义域名 %s (%s) 失败: %w", domain, region, err)
	}

	m.logger.Info("证书已部署到 FC 自定义域名", zap.String("domain", domain), zap.String("region", region))
	return nil
}

func targetProtocol(current string) string {
	trimmed := strings.TrimSpace(current)
	if strings.Contains(strings.ToUpper(trimmed), "HTTPS") {
		return trimmed
	}
	return "HTTP,HTTPS"
}

func buildCertName(domain string, now time.Time) string {
	suffix := "-" + now.UTC().Format("20060102-150405")
	prefix := "certship-"
	clean := sanitizeCertName(strings.ToLower(domain))
	maxDomainLen := maxCertNameLen - len(prefix) - len(suffix)
	if len(clean) > maxDomainLen {
		clean = clean[:maxDomainLen]
	}
	return prefix + clean + suffix
}

func isValidRegionID(region string) bool {
	if region == "" {
		return false
	}
	for i := range len(region) {
		ch := region[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' {
			continue
		}
		return false
	}
	return true
}

func sanitizeCertName(domain string) string {
	var b strings.Builder
	b.Grow(len(domain))
	for i := range len(domain) {
		ch := domain[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func parseCertConfig(cfg *fcclient.CertConfig) (*CertInfo, bool, error) {
	if cfg == nil {
		return nil, true, nil
	}
	certName := strings.TrimSpace(deref(cfg.CertName))
	certPEM := strings.TrimSpace(deref(cfg.Certificate))
	if certName == "" && certPEM == "" {
		return nil, true, nil
	}
	if certPEM == "" {
		return nil, false, nil
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, false, err
	}
	return cert, true, nil
}

func parseCertPEM(certPEM string) (*CertInfo, error) {
	rest := []byte(certPEM)
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 PEM 证书失败: %w", err)
		}
		return &CertInfo{
			ValidStartDate: leaf.NotBefore,
			ValidEndDate:   leaf.NotAfter,
		}, nil
	}
	return nil, errors.New("PEM 证书内容不包含 CERTIFICATE 块")
}

func isDomainNotFound(err error) bool {
	if teaErr, ok := errors.AsType[*tea.SDKError](err); ok {
		return deref(teaErr.Code) == errDomainNotFound
	}
	if daraErr, ok := errors.AsType[*dara.SDKError](err); ok {
		return deref(daraErr.Code) == errDomainNotFound
	}
	return false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
