package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	json "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns/alidns"
	"github.com/go-acme/lego/v5/registration"
	"go.uber.org/zap"
)

// accountEmail 是向 CA 注册时使用的联系邮箱,固定不可配置。
//
// directoryURL 同样不对用户开放:它是全局设置,改成 staging 会让所有域名签出不被信任的证书
// 并自动部署到线上;而且 ACME 账号是绑 CA 的,切换后存量注册信息立刻失效。
// 要演练就另起一个实例连独立的库,不要在生产实例上切开关。WithDirectory 只供测试接入本地 CA。
const (
	accountEmail = "acme@certship.dev"
	directoryURL = lego.DirectoryURLLetsEncrypt
)

// user 实现 registration.User 接口
type user struct {
	Email        string
	Registration *legoacme.ExtendedAccount
	key          crypto.Signer
}

func (u *user) GetEmail() string { return u.Email }

func (u *user) GetRegistration() *legoacme.ExtendedAccount { return u.Registration }

func (u *user) GetPrivateKey() crypto.Signer { return u.key }

// CertResult 保存申请结果，AccountKeyPEM 和 RegistrationJSON 应持久化回数据库
type CertResult struct {
	CertPEM          string
	KeyPEM           string
	AccountKeyPEM    string // 账号私钥 PEM（每次均返回，供调用方持久化）
	RegistrationJSON string // 注册信息 JSON（每次均返回）
	// ReplacesCertID 是订单声明替换的证书 ID;CA 不接受 replaces 字段而改下普通订单时为空。
	// 被替换证书已被标记替换(alreadyReplaced)时,lego 会自动去掉 replaces 重下订单,这里仍为声明值。
	ReplacesCertID string
	// ReplacesRejected 记录 CA 不接受 replaces 字段的原因,未拒绝时为空。
	ReplacesRejected string
}

type Manager struct {
	logger       *zap.Logger
	directoryURL string
	httpClient   *http.Client
	dns01        challenge.Provider
}

// Option 调整 Manager 访问 CA 与完成 DNS-01 的方式,只用于测试接入本地 CA。
type Option func(*Manager)

// WithDirectory 把 ACME 目录指向 url,并用 client 访问它(nil 表示默认客户端)。
func WithDirectory(url string, client *http.Client) Option {
	return func(m *Manager) {
		m.directoryURL = url
		m.httpClient = client
	}
}

// WithDNS01Provider 用 provider 代替阿里云 DNS 完成 DNS-01,并跳过 TXT 传播检查。
// 只适用于不校验挑战的测试 CA。
func WithDNS01Provider(provider challenge.Provider) Option {
	return func(m *Manager) { m.dns01 = provider }
}

func NewManager(logger *zap.Logger, opts ...Option) *Manager {
	m := &Manager{logger: logger, directoryURL: directoryURL, httpClient: nil, dns01: nil}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Account 是一个已注册的 ACME 账号,可安全地被多个并发签发共用。
//
// 拆出来是为了让"注册"只发生一次:并发续期时若每个任务各自注册,
// 会重复向 CA 建账号,也会各自把不同的账号密钥写回数据库。
type Account struct {
	user *user
	// KeyPEM / RegistrationJSON 需要持久化回数据库
	KeyPEM           string
	RegistrationJSON string
	// Registered 表示本次是新注册的,调用方据此决定是否写库
	Registered bool
}

// ObtainOptions 描述一次证书申请所需的全部输入
type ObtainOptions struct {
	Domains         []string
	AccessKeyID     string
	AccessKeySecret string
	// Resolvers 是校验 TXT 记录是否传播时使用的递归 DNS(host:port)。
	// 与 zone 探测用同一组,避免"这边说记录好了、那边说没看到"的割裂。
	Resolvers []string
	// Profile 是向 CA 申请的证书 profile,空表示 CA 默认。
	Profile string
	// ReplacesCertID 是被替换证书的 ARI 证书 ID(RFC 9773),空表示不声明替换关系。
	ReplacesCertID string
}

// EnsureAccount 复用数据库里的 ACME 账号,没有则注册一个。
//
// accountKeyPEM / registrationJSON 从数据库传入(首次为空)。
// 返回的账号可以并发用于多个 ObtainCert。
func (m *Manager) EnsureAccount(ctx context.Context, accountKeyPEM, registrationJSON string) (*Account, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	u, err := m.buildUser(accountKeyPEM, registrationJSON)
	if err != nil {
		return nil, fmt.Errorf("build acme user: %w", err)
	}

	keyPEMBytes := pem.EncodeToMemory(certcrypto.PEMBlock(u.key))
	account := &Account{user: u, KeyPEM: string(keyPEMBytes), RegistrationJSON: "", Registered: false}

	if u.Registration != nil {
		account.RegistrationJSON = registrationJSON
		return account, nil
	}

	client, release, err := m.newClient(u)
	if err != nil {
		return nil, err
	}
	defer release()
	reg, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, fmt.Errorf("register acme account: %w", err)
	}
	u.Registration = reg
	m.logger.Info("ACME 账号注册成功", zap.String("email", accountEmail))

	regJSON, err := json.Marshal(reg)
	if err != nil {
		return nil, fmt.Errorf("marshal acme registration: %w", err)
	}
	account.RegistrationJSON = string(regJSON)
	account.Registered = true
	return account, nil
}

// ObtainCert 使用阿里云 DNS-01 挑战为 opts.Domains 申请证书（支持 SAN 多域名）。
// account 由 EnsureAccount 提供,可被并发调用共用。
func (m *Manager) ObtainCert(ctx context.Context, account *Account, opts ObtainOptions) (*CertResult, error) {
	release, err := dnsResolvers.acquire(ctx, opts.Resolvers)
	if err != nil {
		return nil, err
	}
	defer release()

	client, release, err := m.newClient(account.user)
	if err != nil {
		return nil, err
	}
	defer release()
	if err = m.setDNS01(client, opts); err != nil {
		return nil, err
	}

	m.logger.Info("开始申请证书", zap.Strings("domains", opts.Domains), zap.String("profile", opts.Profile), zap.String("replaces", opts.ReplacesCertID))
	replaces := opts.ReplacesCertID
	certs, err := client.Certificate.Obtain(ctx, obtainRequest(opts, replaces))
	rejected := ""
	if err != nil && replaces != "" && replacesRejected(err) {
		// 替换关系只影响 CA 侧的配额与续期窗口记账,CA 不接受 replaces 字段不该挡住签发;
		// 去掉 replaces 重下一次订单。alreadyReplaced 由 lego 自行处理。
		rejected = err.Error()
		m.logger.Warn("CA 拒绝替换关系,改为普通订单重试", zap.Strings("domains", opts.Domains), zap.Error(err))
		replaces = ""
		certs, err = client.Certificate.Obtain(ctx, obtainRequest(opts, replaces))
	}
	if err != nil {
		err = fmt.Errorf("obtain cert for %v: %w", opts.Domains, err)
		if rejected != "" {
			return nil, &ReplacesRejectedError{Reason: rejected, Err: err}
		}
		return nil, err
	}
	m.logger.Info("证书申请成功", zap.Strings("domains", opts.Domains))

	return &CertResult{
		CertPEM:          string(certs.Certificate),
		KeyPEM:           string(certs.PrivateKey),
		AccountKeyPEM:    account.KeyPEM,
		RegistrationJSON: account.RegistrationJSON,
		ReplacesCertID:   replaces,
		ReplacesRejected: rejected,
	}, nil
}

// setDNS01 配置 DNS-01 挑战:默认写阿里云 DNS 并以权威 DNS 判定传播。
func (m *Manager) setDNS01(client *lego.Client, opts ObtainOptions) error {
	if m.dns01 != nil {
		skip := dns01.WrapPreCheck(func(context.Context, string, string, string, dns01.PreCheckFunc) (bool, error) { return true, nil })
		if err := client.Challenge.SetDNS01Provider(m.dns01, skip); err != nil {
			return fmt.Errorf("set dns01 provider: %w", err)
		}
		return nil
	}
	dnsCfg := alidns.NewDefaultConfig()
	dnsCfg.APIKey = opts.AccessKeyID
	dnsCfg.SecretKey = opts.AccessKeySecret
	provider, err := alidns.NewDNSProviderConfig(dnsCfg)
	if err != nil {
		return fmt.Errorf("create alidns provider: %w", err)
	}
	// 以权威 DNS 的 TXT 传播结果为准，避免公共递归解析器的
	// NXDOMAIN 负缓存导致有效挑战超时。
	if err = client.Challenge.SetDNS01Provider(provider, dns01.DisableRecursiveNSsPropagationRequirement()); err != nil {
		return fmt.Errorf("set dns01 provider: %w", err)
	}
	return nil
}

// ReplacesRejectedError 表示 CA 不接受 replaces、改下的普通订单也失败了。
// 调用方据此知道失败的订单并未声明替换关系。
type ReplacesRejectedError struct {
	Reason string
	Err    error
}

func (e *ReplacesRejectedError) Error() string { return e.Err.Error() }

func (e *ReplacesRejectedError) Unwrap() error { return e.Err }

func obtainRequest(opts ObtainOptions, replaces string) certificate.ObtainRequest {
	return certificate.ObtainRequest{
		Domains:                        opts.Domains,
		MustStaple:                     false,
		EmailAddresses:                 nil,
		PrivateKey:                     nil, // 每次签发生成新私钥
		KeyType:                        certcrypto.RSA2048,
		NotBefore:                      time.Time{},
		NotAfter:                       time.Time{},
		Bundle:                         true,
		PreferredChain:                 "",
		EnableCommonName:               false,
		Profile:                        opts.Profile,
		AlwaysDeactivateAuthorizations: false,
		ReplacesCertID:                 replaces,
	}
}

// replacesRejected 判断订单是否因 replaces 字段被拒:CA 以 malformed 拒绝无法解析或不认识的 ARI 证书 ID。
func replacesRejected(err error) bool {
	problem, ok := errors.AsType[*legoacme.ProblemDetails](err)
	if !ok || problem.Type != legoacme.MalformedErrorType {
		return false
	}
	detail := strings.ToLower(problem.Detail)
	return strings.Contains(detail, "replace") || strings.Contains(detail, "certid")
}

// idleCloser 返回关闭 c 底层 Transport 空闲连接的函数。
// 必须在 lego.NewClient 之前取:lego 会把 Transport 换成不支持 CloseIdleConnections 的包装,
// 之后再调 c.CloseIdleConnections 什么也不做。
func idleCloser(c *http.Client) func() {
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
		return closer.CloseIdleConnections
	}
	return func() {}
}

// newClient 建立指向 ACME 目录(默认 Let's Encrypt 生产环境)的 lego client。
// 每次调用都新建 HTTP 客户端;release 关闭其空闲连接,调用方用完即调用,避免连接池在两轮扫描之间滞留。
func (m *Manager) newClient(u *user) (*lego.Client, func(), error) {
	legoCfg := lego.NewConfig(u)
	legoCfg.CADirURL = m.directoryURL
	if m.httpClient != nil {
		// lego 会改写传入客户端的 Transport,每个 lego client 用一份浅拷贝,避免并发互相覆盖
		client := *m.httpClient
		legoCfg.HTTPClient = &client
	}
	release := idleCloser(legoCfg.HTTPClient)
	client, err := lego.NewClient(legoCfg)
	if err != nil {
		release()
		return nil, nil, fmt.Errorf("create lego client: %w", err)
	}
	return client, release, nil
}

func (m *Manager) buildUser(accountKeyPEM, registrationJSON string) (*user, error) {
	if registrationJSON != "" && accountKeyPEM == "" {
		return nil, fmt.Errorf("stored ACME registration is missing its account key")
	}
	var privateKey crypto.Signer

	if accountKeyPEM != "" {
		key, err := certcrypto.ParsePEMPrivateKey([]byte(accountKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("parse account key: %w", err)
		}
		privateKey = key
	} else {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate account key: %w", err)
		}
		privateKey = key
		m.logger.Info("已生成新的 ACME 账号密钥")
	}

	u := &user{Email: accountEmail, Registration: nil, key: privateKey}

	if registrationJSON != "" {
		reg, err := parseRegistration(registrationJSON)
		if err != nil {
			return nil, err
		}
		u.Registration = reg
	}

	return u, nil
}

// parseRegistration validates the persisted Lego v5 account before use.
func parseRegistration(raw string) (*legoacme.ExtendedAccount, error) {
	var account legoacme.ExtendedAccount
	if err := json.Unmarshal([]byte(raw), &account); err != nil {
		return nil, fmt.Errorf("parse acme registration: %w", err)
	}
	if account.Location == "" {
		return nil, fmt.Errorf("stored ACME registration is missing its account URL")
	}
	return &account, nil
}

// ParseCertExpiry 解析 PEM 格式证书的到期时间
func ParseCertExpiry(certPEM string) (time.Time, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return time.Time{}, fmt.Errorf("failed to decode PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}
