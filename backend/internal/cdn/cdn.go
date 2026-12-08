package cdn

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	dara "github.com/alibabacloud-go/tea/dara"
	tea "github.com/alibabacloud-go/tea/tea"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/certtime"
)

// Manager 负责阿里云 CDN 域名检测和证书部署
type Manager struct {
	logger     *zap.Logger
	protocol   string
	endpoint   string
	httpClient dara.HttpClient
}

// Option 调整 Manager 的构造参数。
type Option func(*Manager)

// WithEndpoint 让 Manager 访问 baseURL（如 http://host:port）指定的 CDN OpenAPI endpoint，
// 并用 httpClient 发送请求。用于私有化/测试 endpoint；默认访问 https://cdn.aliyuncs.com。
func WithEndpoint(baseURL *url.URL, httpClient *http.Client) Option {
	return func(m *Manager) {
		m.protocol = baseURL.Scheme
		m.endpoint = baseURL.Host
		m.httpClient = stdHTTPClient{client: httpClient}
	}
}

func NewManager(logger *zap.Logger, opts ...Option) *Manager {
	m := &Manager{logger: logger, protocol: "", endpoint: "cdn.aliyuncs.com", httpClient: nil}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

func (m *Manager) newClient(accessKeyID, accessKeySecret string) (*cdn.Client, error) {
	config := new(openapi.Config).
		SetAccessKeyId(accessKeyID).
		SetAccessKeySecret(accessKeySecret).
		SetEndpoint(m.endpoint).
		SetReadTimeout(15000).
		SetConnectTimeout(5000)
	if m.protocol != "" {
		config.SetProtocol(m.protocol)
	}
	if m.httpClient != nil {
		config.HttpClient = m.httpClient
	}
	return cdn.NewClient(config)
}

// stdHTTPClient 把 *[http.Client] 适配成阿里云 SDK 的 HttpClient。
type stdHTTPClient struct {
	client *http.Client
}

func (c stdHTTPClient) Call(request *http.Request, _ *http.Transport) (*http.Response, error) {
	return c.client.Do(request) //nolint:gosec // G704: 只转发 SDK 按配置 endpoint 构造的请求，URL 不来自外部输入
}

// errDomainNotFound 是阿里云对"域名不在该账号 CDN 下"返回的错误码
const errDomainNotFound = "InvalidDomain.NotFound"

// CheckOnline 检查域名当前是否是该账号下处于 online 状态的 CDN 加速域名。
//
// 返回 (false, nil) 表示确认域名不在或未上线;返回 error 表示查不到,
// 调用方不能把它当成"域名不存在"——限流和权限问题都会走到这里。
func (m *Manager) CheckOnline(accessKeyID, accessKeySecret, domain string) (bool, error) {
	client, err := m.newClient(accessKeyID, accessKeySecret)
	if err != nil {
		return false, fmt.Errorf("创建 CDN 客户端失败: %w", err)
	}

	req := new(cdn.DescribeCdnDomainDetailRequest).SetDomainName(domain)

	resp, err := client.DescribeCdnDomainDetail(req)
	if err != nil {
		if isDomainNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("查询 CDN 域名 %s 详情失败: %w", domain, err)
	}
	if resp == nil || resp.Body == nil || resp.Body.GetDomainDetailModel == nil {
		return false, fmt.Errorf("查询 CDN 域名 %s 返回不完整响应", domain)
	}
	return deref(resp.Body.GetDomainDetailModel.DomainStatus) == "online", nil
}

// isDomainNotFound 判断错误是否为"域名不存在"
func isDomainNotFound(err error) bool {
	if teaErr, ok := errors.AsType[*tea.SDKError](err); ok {
		return deref(teaErr.Code) == errDomainNotFound
	}
	if daraErr, ok := errors.AsType[*dara.SDKError](err); ok {
		return deref(daraErr.Code) == errDomainNotFound
	}
	return false
}

// NeedDeploy 检查 CDN 域名的证书是否过期或未配置，需要重新部署
func (m *Manager) NeedDeploy(accessKeyID, accessKeySecret, domain string) bool {
	client, err := m.newClient(accessKeyID, accessKeySecret)
	if err != nil {
		return false
	}

	req := new(cdn.DescribeDomainCertificateInfoRequest).SetDomainName(domain)

	resp, err := client.DescribeDomainCertificateInfo(req)
	if err != nil {
		// 读不到就不写:重新部署本身不是幂等无代价的操作,
		// 因为一次查询抖动就去覆盖线上证书,比晚一个周期发现问题更糟
		m.logger.Warn("查询 CDN 证书信息失败,本轮跳过重新部署", zap.String("domain", domain), zap.Error(err))
		return false
	}

	if resp.Body == nil || resp.Body.CertInfos == nil || len(resp.Body.CertInfos.CertInfo) == 0 {
		return true // 没有证书信息
	}

	certInfo := resp.Body.CertInfos.CertInfo[0]

	// 检查 SSL 是否开启
	if certInfo.ServerCertificateStatus != nil && *certInfo.ServerCertificateStatus != "on" {
		return true
	}

	// 检查证书是否过期。读不出有效期时不动它——
	// 把「解析不了」当成「已过期」会让每轮都白重新部署一次
	if expiry, ok := certtime.Parse(deref(certInfo.CertExpireTime)); ok && expiry.Before(time.Now()) {
		m.logger.Info("CDN 域名证书已过期", zap.String("domain", domain), zap.String("expire_time", deref(certInfo.CertExpireTime)))
		return true
	}

	return false
}

// DeployCert 调用 SetCdnDomainSSLCertificate 部署证书到 CDN 域名
func (m *Manager) DeployCert(accessKeyID, accessKeySecret, domain, certPEM, keyPEM string) error {
	client, err := m.newClient(accessKeyID, accessKeySecret)
	if err != nil {
		return fmt.Errorf("创建 CDN 客户端失败: %w", err)
	}

	req := new(cdn.SetCdnDomainSSLCertificateRequest).
		SetDomainName(domain).
		SetSSLProtocol("on").
		SetCertType("upload").
		SetSSLPub(certPEM).
		SetSSLPri(keyPEM)

	_, err = client.SetCdnDomainSSLCertificate(req)
	if err != nil {
		return fmt.Errorf("部署证书到 CDN 域名 %s 失败: %w", domain, err)
	}

	m.logger.Info("证书已部署到 CDN 域名", zap.String("domain", domain))
	return nil
}
