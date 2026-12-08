package oss

import (
	"context"
	"fmt"

	alioss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"go.uber.org/zap"
)

// CertBinder 负责将 SSL 证书绑定到 OSS bucket 的自定义域名
type CertBinder struct {
	logger *zap.Logger
}

func NewCertBinder(logger *zap.Logger) *CertBinder {
	return &CertBinder{logger: logger}
}

// BindCert 将 PEM 格式的证书和私钥绑定到 OSS bucket 的指定自定义域名
func (b *CertBinder) BindCert(ctx context.Context, info DomainInfo, certPEM, keyPEM string) error {
	client := newClient(info.Account.AccessKeyID, info.Account.AccessKeySecret, info.Region)

	_, err := client.PutCname(ctx, putCnameRequest(info.Bucket, info.Domain, &alioss.CertificateConfiguration{
		CertId:            nil,
		Certificate:       new(certPEM),
		PrivateKey:        new(keyPEM),
		PreviousCertId:    nil,
		Force:             new(true),
		DeleteCertificate: nil,
	}))
	if err != nil {
		return fmt.Errorf("put cname with cert for %s/%s: %w", info.Bucket, info.Domain, err)
	}

	b.logger.Info("证书已绑定到 OSS 自定义域名",
		zap.String("bucket", info.Bucket),
		zap.String("domain", info.Domain),
		zap.String("region", info.Region),
	)
	return nil
}

// DeleteCert 删除 OSS bucket 自定义域名上绑定的证书
func (b *CertBinder) DeleteCert(ctx context.Context, info DomainInfo) error {
	client := newClient(info.Account.AccessKeyID, info.Account.AccessKeySecret, info.Region)

	_, err := client.PutCname(ctx, putCnameRequest(info.Bucket, info.Domain, &alioss.CertificateConfiguration{
		CertId:            nil,
		Certificate:       nil,
		PrivateKey:        nil,
		PreviousCertId:    nil,
		Force:             nil,
		DeleteCertificate: new(true),
	}))
	if err != nil {
		return fmt.Errorf("delete cert for %s/%s: %w", info.Bucket, info.Domain, err)
	}

	b.logger.Info("已删除 OSS 自定义域名上的证书",
		zap.String("bucket", info.Bucket),
		zap.String("domain", info.Domain),
	)
	return nil
}

// putCnameRequest 构造只携带 Cname 的 PutCname 请求。
// BucketCnameConfiguration 顶层的 Domain / CertificateConfiguration 已被 SDK 废弃，保持为空。
func putCnameRequest(bucket, domain string, certCfg *alioss.CertificateConfiguration) *alioss.PutCnameRequest {
	body := new(alioss.BucketCnameConfiguration)
	body.Cname = &alioss.Cname{
		Domain:                   new(domain),
		CertificateConfiguration: certCfg,
		IsWildCard:               nil,
	}
	return &alioss.PutCnameRequest{
		Bucket:                   new(bucket),
		BucketCnameConfiguration: body,
		RequestCommon:            noRequestCommon(),
	}
}

// noRequestCommon 返回不附加额外 header / query / payload 的公共请求参数。
func noRequestCommon() alioss.RequestCommon {
	return alioss.RequestCommon{Headers: nil, Parameters: nil, Payload: nil}
}
