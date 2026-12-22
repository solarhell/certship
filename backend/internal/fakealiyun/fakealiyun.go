// Package fakealiyun 提供测试用的假阿里云：OSS、CDN/AliDNS OpenAPI 与权威 DNS。
//
// 各云客户端经 WithEndpoint 类选项指向这里，测试即可走真实的盘点、预检与部署流程而不访问外网。
package fakealiyun

import (
	"crypto/x509"
	json "encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/solarhell/certship/internal/alidns"
	"github.com/solarhell/certship/internal/cdn"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/internal/oss"
)

// certLifetime 是假证书的有效期长度，用于由到期时间倒推生效时间。
const certLifetime = 90 * 24 * time.Hour

// Cname 是 OSS bucket 上的一个自定义域名；CertEnd 为零值表示未绑定证书。
type Cname struct {
	Domain  string
	CertEnd time.Time
}

// CDNDomain 是 CDN 上一个 online、已开 HTTPS 的加速域名；CertEnd 为零值表示未绑定证书。
type CDNDomain struct {
	Domain  string
	Source  string // 回源地址，如 bucket.oss-cn-hangzhou.aliyuncs.com
	CertEnd time.Time
}

// FCDomain 是 FC 3.0 上的一个自定义域名；CertPEM 为空表示未绑定证书。
type FCDomain struct {
	Domain   string
	Protocol string
	CertPEM  string
}

// Account 是按 AccessKeyID 区分的一个阿里云账号在各云 API 上的现状。
type Account struct {
	Buckets    map[string][]Cname // bucket -> 自定义域名
	CDNDomains []CDNDomain
	FCDomains  []FCDomain
	Zones      []string // AliDNS 托管的 zone
}

// Cloud 是一组假的阿里云服务。
type Cloud struct {
	Accounts map[string]Account  // AccessKeyID -> 账号现状
	DNSZones map[string][]string // zone -> 权威 NS

	mu       sync.Mutex
	deployed []string
	// certs 记录经 SetCdnDomainSSLCertificate 部署的证书有效期,之后的查询以它为准。
	certs map[string][2]time.Time
	// fcCerts 记录经 UpdateCustomDomain 部署的 FC 证书 PEM 与协议。
	fcCerts map[string]FCDomain
	// dnsDown 为 true 时 AliDNS 接口一律报错,模拟 DNS 账号不可用。
	dnsDown bool
}

// SetAliDNSDown 设置 AliDNS 接口是否不可用。
func (c *Cloud) SetAliDNSDown(down bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dnsDown = down
}

func (c *Cloud) aliDNSDown() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dnsDown
}

// Endpoints 是启动后的假云服务入口。
type Endpoints struct {
	Resolver string // 权威 DNS 地址，填入设置里的递归 DNS
	OSS      []oss.ScannerOption
	CDN      []cdn.Option
	FC       []fc.Option
	AliDNS   []alidns.Option
}

// Discovery 返回让云资源盘点访问假云的选项。
func (e Endpoints) Discovery() []discovery.Option {
	return []discovery.Option{
		discovery.WithOSSOptions(e.OSS...),
		discovery.WithCDNOptions(e.CDN...),
		discovery.WithFCOptions(e.FC...),
		discovery.WithAliDNSOptions(e.AliDNS...),
	}
}

// Start 启动假云服务，测试结束时自动关闭。
func (c *Cloud) Start(t *testing.T) Endpoints {
	t.Helper()
	ossServer := httptest.NewTestServer(t, http.HandlerFunc(c.serveOSS))
	ossClient := ossServer.Client()
	apiServer := httptest.NewTestServer(t, http.HandlerFunc(c.serveOpenAPI))
	apiClient := apiServer.Client()
	apiURL, err := url.Parse(apiServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	return Endpoints{
		Resolver: StartDNS(t, c.DNSZones),
		OSS:      []oss.ScannerOption{oss.WithEndpoint(ossServer.URL, ossClient)},
		CDN:      []cdn.Option{cdn.WithEndpoint(apiURL, apiClient)},
		FC:       []fc.Option{fc.WithEndpoint(apiURL, apiClient)},
		AliDNS:   []alidns.Option{alidns.WithEndpoint(apiURL, apiClient)},
	}
}

// Deployed 返回经 SetCdnDomainSSLCertificate 部署过证书的 CDN 域名（按调用顺序，可重复）。
func (c *Cloud) Deployed() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.deployed)
}

// ResetDeployed 清空部署记录与已部署的证书,域名回到初始配置的证书状态。
func (c *Cloud) ResetDeployed() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deployed = nil
	c.certs = nil
	c.fcCerts = nil
}

// account 返回 accessKeyID 对应账号现状的快照。
func (c *Cloud) account(accessKeyID string) Account {
	c.mu.Lock()
	defer c.mu.Unlock()
	acc := c.Accounts[accessKeyID]
	acc.CDNDomains = slices.Clone(acc.CDNDomains)
	acc.FCDomains = slices.Clone(acc.FCDomains)
	return acc
}

// AddCDNDomain 在运行中的假云账号上新增一个 CDN 加速域名。
func (c *Cloud) AddCDNDomain(accessKeyID string, domain CDNDomain) {
	c.mu.Lock()
	defer c.mu.Unlock()
	acc := c.Accounts[accessKeyID]
	acc.CDNDomains = append(slices.Clone(acc.CDNDomains), domain)
	c.Accounts[accessKeyID] = acc
}

// SetCDNCert 把 domain 在 CDN 上的证书改成 certPEM,不计入部署记录;用于模拟线上仍是旧证书。
func (c *Cloud) SetCDNCert(domain, certPEM string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.storeCert(domain, certPEM)
}

// recordDeploy 记录一次 CDN 证书部署;证书可解析时保存其有效期。
func (c *Cloud) recordDeploy(domain, certPEM string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deployed = append(c.deployed, domain)
	c.storeCert(domain, certPEM)
}

// storeCert 保存 certPEM 的有效期,调用方持有 c.mu。
func (c *Cloud) storeCert(domain, certPEM string) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	if c.certs == nil {
		c.certs = make(map[string][2]time.Time)
	}
	// 与真实 CDN 一样只返回到秒
	c.certs[domain] = [2]time.Time{cert.NotBefore.Truncate(time.Second), cert.NotAfter.Truncate(time.Second)}
}

func (c *Cloud) deployedCert(domain string) (time.Time, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.certs[domain]
	return v[0], v[1], ok
}

// AccessKeyID 从 OSS V4 / ACS3 签名的 Credential 字段取出 AccessKeyID。
func AccessKeyID(r *http.Request) string {
	_, cred, ok := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	if !ok {
		return ""
	}
	end := strings.IndexAny(cred, "/,")
	if end < 0 {
		return cred
	}
	return cred[:end]
}

// opensslTime 按 OSS ListCname 的 OpenSSL 风格格式化证书时间。
func opensslTime(t time.Time) string {
	return t.UTC().Format("Jan _2 15:04:05 2006 MST")
}

// serveOSS 以 path-style 应答 ListBuckets（GET /）与 ListCname（GET /<bucket>/?cname）。
func (c *Cloud) serveOSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml")
	acc := c.account(AccessKeyID(r))
	bucketName := strings.Trim(r.URL.Path, "/")
	var b strings.Builder
	if bucketName == "" {
		b.WriteString(`<ListAllMyBucketsResult><Buckets>`)
		for name := range acc.Buckets {
			fmt.Fprintf(&b, `<Bucket><Name>%s</Name><Location>oss-cn-hangzhou</Location></Bucket>`, name)
		}
		b.WriteString(`</Buckets><IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	cnames, ok := acc.Buckets[bucketName]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<Error><Code>NoSuchBucket</Code><Message>fixture</Message><RequestId>test</RequestId></Error>`))
		return
	}
	b.WriteString(`<ListCnameResult>`)
	for _, cname := range cnames {
		fmt.Fprintf(&b, `<Cname><Domain>%s</Domain><Status>Enabled</Status>`, cname.Domain)
		if !cname.CertEnd.IsZero() {
			fmt.Fprintf(&b, `<Certificate><Status>Enabled</Status><ValidStartDate>%s</ValidStartDate><ValidEndDate>%s</ValidEndDate></Certificate>`,
				opensslTime(cname.CertEnd.Add(-certLifetime)), opensslTime(cname.CertEnd))
		}
		b.WriteString(`</Cname>`)
	}
	b.WriteString(`</ListCnameResult>`)
	_, _ = w.Write([]byte(b.String()))
}

// writeUnsupported 对未模拟的 OpenAPI 动作返回阿里云格式的错误。
func writeUnsupported(w http.ResponseWriter) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"RequestId":"r","Code":"UnsupportedAction","Message":"not simulated by fakealiyun"}`))
}

// serveOpenAPI 按 X-Acs-Action 应答 CDN 与 AliDNS 的 OpenAPI 请求。
func (c *Cloud) serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	acc := c.account(AccessKeyID(r))
	action := r.Header.Get("X-Acs-Action")
	if (action == "DescribeDomains" || action == "DescribeDomainInfo") && c.aliDNSDown() {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"RequestId":"r","Code":"Forbidden.RAM","Message":"alidns unavailable"}`))
		return
	}
	switch action {
	case "DescribeDomains":
		items := make([]string, 0, len(acc.Zones))
		for _, zone := range acc.Zones {
			items = append(items, fmt.Sprintf(`{"DomainName":%q}`, zone))
		}
		_, _ = fmt.Fprintf(w, `{"RequestId":"r","TotalCount":%d,"PageNumber":1,"PageSize":100,"Domains":{"Domain":[%s]}}`,
			len(items), strings.Join(items, ","))
	case "DescribeDomainInfo":
		if !slices.Contains(acc.Zones, r.FormValue("DomainName")) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"RequestId":"r","Code":"InvalidDomainName.NoExist","Message":"domain not in account"}`))
			return
		}
		_, _ = w.Write([]byte(`{"RequestId":"r"}`))
	case "DescribeUserDomains":
		items := make([]string, 0, len(acc.CDNDomains))
		for _, d := range acc.CDNDomains {
			items = append(items, fmt.Sprintf(`{"DomainName":%q,"DomainStatus":"online","SslProtocol":"on","Sources":{"Source":[{"Content":%q}]}}`,
				d.Domain, d.Source))
		}
		_, _ = fmt.Fprintf(w, `{"RequestId":"r","PageNumber":1,"PageSize":50,"TotalCount":%d,"Domains":{"PageData":[%s]}}`,
			len(items), strings.Join(items, ","))
	case "DescribeDomainCertificateInfo":
		if start, end, ok := c.deployedCert(r.FormValue("DomainName")); ok {
			_, _ = fmt.Fprintf(w, `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"on","CertStartTime":%q,"CertExpireTime":%q}]}}`,
				start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
			return
		}
		for _, d := range acc.CDNDomains {
			if d.Domain == r.FormValue("DomainName") && !d.CertEnd.IsZero() {
				_, _ = fmt.Fprintf(w, `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"on","CertStartTime":%q,"CertExpireTime":%q}]}}`,
					d.CertEnd.Add(-certLifetime).UTC().Format(time.RFC3339), d.CertEnd.UTC().Format(time.RFC3339))
				return
			}
		}
		_, _ = w.Write([]byte(`{"RequestId":"r","CertInfos":{"CertInfo":[]}}`))
	case "DescribeCdnDomainDetail":
		_, _ = w.Write([]byte(`{"RequestId":"r","GetDomainDetailModel":{"DomainStatus":"online"}}`))
	case "SetCdnDomainSSLCertificate":
		c.recordDeploy(r.FormValue("DomainName"), r.FormValue("SSLPub"))
		_, _ = w.Write([]byte(`{"RequestId":"r"}`))
	case "ListCustomDomains":
		c.serveFCList(w, acc)
	case "GetCustomDomain":
		c.serveFCGet(w, r, acc)
	case "UpdateCustomDomain":
		c.serveFCUpdate(w, r, acc)
	default:
		writeUnsupported(w)
	}
}

func (c *Cloud) fcState(d FCDomain) FCDomain {
	c.mu.Lock()
	defer c.mu.Unlock()
	if updated, ok := c.fcCerts[d.Domain]; ok {
		return updated
	}
	return d
}

func fcDomainPayload(d FCDomain) map[string]any {
	proto := d.Protocol
	if proto == "" {
		proto = "HTTP"
	}
	item := map[string]any{
		"domainName": d.Domain,
		"protocol":   proto,
		"routeConfig": map[string]any{
			"routes": []map[string]any{{"path": "/*", "functionName": "fn"}},
		},
	}
	if d.CertPEM != "" {
		item["certConfig"] = map[string]any{
			"certName":    "cert-" + d.Domain,
			"certificate": d.CertPEM,
		}
	}
	return item
}

func (c *Cloud) serveFCList(w http.ResponseWriter, acc Account) {
	items := make([]map[string]any, 0, len(acc.FCDomains))
	for _, d := range acc.FCDomains {
		items = append(items, fcDomainPayload(c.fcState(d)))
	}
	body, _ := json.Marshal(map[string]any{"customDomains": items})
	_, _ = w.Write(body)
}

func fcPathDomain(r *http.Request) string {
	return strings.TrimPrefix(r.URL.Path, "/2023-03-30/custom-domains/")
}

func (c *Cloud) serveFCGet(w http.ResponseWriter, r *http.Request, acc Account) {
	domain := fcPathDomain(r)
	for _, d := range acc.FCDomains {
		if d.Domain == domain {
			body, _ := json.Marshal(fcDomainPayload(c.fcState(d)))
			_, _ = w.Write(body)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"RequestId":"r","Code":"DomainNameNotFound","Message":"not found"}`))
}

func (c *Cloud) serveFCUpdate(w http.ResponseWriter, r *http.Request, acc Account) {
	domain := fcPathDomain(r)
	found := false
	for _, d := range acc.FCDomains {
		if d.Domain == domain {
			found = true
			break
		}
	}
	if !found {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"RequestId":"r","Code":"DomainNameNotFound","Message":"not found"}`))
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var payload struct {
		Protocol   string `json:"protocol"`
		CertConfig *struct {
			Certificate string `json:"certificate"`
		} `json:"certConfig"`
	}
	_ = json.Unmarshal(raw, &payload)
	certPEM := ""
	if payload.CertConfig != nil {
		certPEM = payload.CertConfig.Certificate
	}
	c.mu.Lock()
	if c.fcCerts == nil {
		c.fcCerts = make(map[string]FCDomain)
	}
	c.fcCerts[domain] = FCDomain{Domain: domain, Protocol: payload.Protocol, CertPEM: certPEM}
	c.deployed = append(c.deployed, domain)
	c.mu.Unlock()
	body, _ := json.Marshal(fcDomainPayload(FCDomain{Domain: domain, Protocol: payload.Protocol, CertPEM: certPEM}))
	_, _ = w.Write(body)
}

// StartDNS 启动一个只认 zones 的权威 DNS：zone 顶点应答 SOA 与 NS，其余名字返回 NXDOMAIN。
// 返回其 UDP 地址，测试结束时自动关闭。
func StartDNS(t *testing.T, zones map[string][]string) string {
	t.Helper()
	conn, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := new(dns.Server)
	server.PacketConn = conn
	server.NotifyStartedFunc = func() { close(started) }
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		_ = w.WriteMsg(dnsAnswer(req, zones))
	})
	go func() {
		if serveErr := server.ActivateAndServe(); serveErr != nil {
			t.Errorf("DNS server failed: %v", serveErr)
		}
	}()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func dnsAnswer(req *dns.Msg, zones map[string][]string) *dns.Msg {
	resp := new(dns.Msg).SetReply(req)
	q := req.Question[0]
	nameservers, ok := zones[strings.TrimSuffix(strings.ToLower(q.Name), ".")]
	if !ok {
		resp.Rcode = dns.RcodeNameError
		return resp
	}
	switch q.Qtype {
	case dns.TypeSOA:
		resp.Answer = []dns.RR{&dns.SOA{
			Hdr:     rrHeader(q.Name, dns.TypeSOA),
			Ns:      dns.Fqdn(nameservers[0]),
			Mbox:    "hostmaster." + q.Name,
			Serial:  1,
			Refresh: 0,
			Retry:   0,
			Expire:  0,
			Minttl:  0,
		}}
	case dns.TypeNS:
		for _, ns := range nameservers {
			resp.Answer = append(resp.Answer, &dns.NS{Hdr: rrHeader(q.Name, dns.TypeNS), Ns: dns.Fqdn(ns)})
		}
	default:
	}
	return resp
}

func rrHeader(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 0, Rdlength: 0}
}
