package discovery_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/alidns"
	"github.com/solarhell/certship/internal/cdn"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/fakealiyun"
	"github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/pkg/ent"
)

// certMode 描述假 CDN 对 DescribeDomainCertificateInfo 的应答。
type certMode int

const (
	// certNone 表示 CDN 确认域名未配置证书。
	certNone certMode = iota
	// certValid 表示 CDN 返回一张 90 天后到期的证书。
	certValid
	// certQueryFails 表示证书查询被限流。
	certQueryFails
)

// fakeBucket 是假 OSS 上的一个 bucket 及其自定义域名。
type fakeBucket struct {
	name       string
	cnameFails bool
	domains    []string
}

// fakeCDNDomain 是假 CDN 上一个 online 的加速域名。
type fakeCDNDomain struct {
	domain string
	source string // 回源地址，如 bucket.oss-cn-hangzhou.aliyuncs.com
	sslOn  bool
}

// fakeFCDomain 是假 FC 3.0 上的一个自定义域名。
type fakeFCDomain struct {
	domain   string
	protocol string
}

// fakeAccount 是按 AccessKeyID 区分的一个阿里云账号在各云 API 上的现状。
type fakeAccount struct {
	bucketListFails bool
	buckets         []fakeBucket
	cdnFails        bool
	cdnDomains      []fakeCDNDomain
	fcFails         bool
	fcDomains       []fakeFCDomain
	cert            certMode
	zonesFail       bool
	zones           []string
}

// cloudAccount 返回各云 API 都成功且没有任何资源的账号现状，再由 opts 按需修改。
func cloudAccount(opts ...func(*fakeAccount)) fakeAccount {
	acc := fakeAccount{
		bucketListFails: false,
		buckets:         nil,
		cdnFails:        false,
		cdnDomains:      nil,
		fcFails:         false,
		fcDomains:       nil,
		cert:            certNone,
		zonesFail:       false,
		zones:           nil,
	}
	for _, opt := range opts {
		opt(&acc)
	}
	return acc
}

// bucket 返回一个 ListCname 成功、绑定 domains 的 bucket。
func bucket(name string, domains ...string) fakeBucket {
	return fakeBucket{name: name, cnameFails: false, domains: domains}
}

// cdnDomain 返回一个回源到 source 的 online CDN 加速域名。
func cdnDomain(domain, source string, sslOn bool) fakeCDNDomain {
	return fakeCDNDomain{domain: domain, source: source, sslOn: sslOn}
}

func withBuckets(buckets ...fakeBucket) func(*fakeAccount) {
	return func(a *fakeAccount) { a.buckets = buckets }
}

func withCDN(domains ...fakeCDNDomain) func(*fakeAccount) {
	return func(a *fakeAccount) { a.cdnDomains = domains }
}

func withFC(domains ...fakeFCDomain) func(*fakeAccount) {
	return func(a *fakeAccount) { a.fcDomains = domains }
}

func withCert(mode certMode) func(*fakeAccount) {
	return func(a *fakeAccount) { a.cert = mode }
}

func withZones(zones ...string) func(*fakeAccount) {
	return func(a *fakeAccount) { a.zones = zones }
}

func failBucketList(a *fakeAccount) { a.bucketListFails = true }

func failCDN(a *fakeAccount) { a.cdnFails = true }

func failFC(a *fakeAccount) { a.fcFails = true }

func failZones(a *fakeAccount) { a.zonesFail = true }

// fakeCloud 是一轮发现所需的假 OSS、CDN/AliDNS OpenAPI 与权威 DNS。
type fakeCloud struct {
	accounts map[string]fakeAccount // AccessKeyID -> 账号现状
	dnsZones map[string][]string    // zone -> 权威 NS
}

// account 返回只设置 ID / 名称 / AccessKey 的云账号。
func account(id, name, accessKeyID string) *ent.CloudAccount {
	acc := new(ent.CloudAccount)
	acc.ID = id
	acc.Name = name
	acc.AccessKeyID = accessKeyID
	acc.AccessKeySecret = "secret-" + accessKeyID
	acc.Enabled = true
	return acc
}

// ossSource 返回 bucket 在杭州 region 的 OSS 回源地址。
func ossSource(bucket string) string {
	return bucket + ".oss-cn-hangzhou.aliyuncs.com"
}

// run 启动假云服务，经 discovery.Run 扫描 accounts 并返回快照。
func (c fakeCloud) run(t *testing.T, accounts []*ent.CloudAccount) discovery.Result {
	t.Helper()
	ossServer := httptest.NewTestServer(t, http.HandlerFunc(c.serveOSS))
	ossClient := ossServer.Client()
	apiServer := httptest.NewTestServer(t, http.HandlerFunc(c.serveOpenAPI))
	apiClient := apiServer.Client()
	apiURL, err := url.Parse(apiServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := fakealiyun.StartDNS(t, c.dnsZones)
	return discovery.Run(t.Context(), zap.NewNop(), accounts, []string{resolver},
		discovery.WithOSSOptions(oss.WithEndpoint(ossServer.URL, ossClient)),
		discovery.WithCDNOptions(cdn.WithEndpoint(apiURL, apiClient)),
		discovery.WithFCOptions(fc.WithEndpoint(apiURL, apiClient)),
		discovery.WithAliDNSOptions(alidns.WithEndpoint(apiURL, apiClient)),
	)
}

func writeOSSError(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<Error><Code>%s</Code><Message>fixture</Message><RequestId>test</RequestId></Error>`, code)
}

// serveOSS 以 path-style 应答 ListBuckets（GET /）与 ListCname（GET /<bucket>/?cname）。
func (c fakeCloud) serveOSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml")
	acc := c.accounts[fakealiyun.AccessKeyID(r)]
	bucketName := strings.Trim(r.URL.Path, "/")
	if bucketName == "" {
		if acc.bucketListFails {
			writeOSSError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		var b strings.Builder
		b.WriteString(`<ListAllMyBucketsResult><Buckets>`)
		for _, bucket := range acc.buckets {
			fmt.Fprintf(&b, `<Bucket><Name>%s</Name><Location>oss-cn-hangzhou</Location></Bucket>`, bucket.name)
		}
		b.WriteString(`</Buckets><IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	for _, bucket := range acc.buckets {
		if bucket.name != bucketName {
			continue
		}
		if bucket.cnameFails {
			writeOSSError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		var b strings.Builder
		b.WriteString(`<ListCnameResult>`)
		for _, domain := range bucket.domains {
			fmt.Fprintf(&b, `<Cname><Domain>%s</Domain><Status>Enabled</Status></Cname>`, domain)
		}
		b.WriteString(`</ListCnameResult>`)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	writeOSSError(w, http.StatusNotFound, "NoSuchBucket")
}

func writeAPIError(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"RequestId":"r","Code":%q,"Message":"fixture"}`, code)
}

// serveOpenAPI 按 X-Acs-Action 应答 CDN 与 AliDNS 的 OpenAPI 请求。
func (c fakeCloud) serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	acc := c.accounts[fakealiyun.AccessKeyID(r)]
	switch action := r.Header.Get("X-Acs-Action"); action {
	case "DescribeDomains":
		if acc.zonesFail {
			writeAPIError(w, http.StatusBadRequest, "Throttling.User")
			return
		}
		items := make([]string, 0, len(acc.zones))
		for _, zone := range acc.zones {
			items = append(items, fmt.Sprintf(`{"DomainName":%q}`, zone))
		}
		_, _ = fmt.Fprintf(w, `{"RequestId":"r","TotalCount":%d,"PageNumber":1,"PageSize":100,"Domains":{"Domain":[%s]}}`,
			len(items), strings.Join(items, ","))
	case "DescribeUserDomains":
		if acc.cdnFails {
			writeAPIError(w, http.StatusForbidden, "Forbidden")
			return
		}
		items := make([]string, 0, len(acc.cdnDomains))
		for _, d := range acc.cdnDomains {
			ssl := "off"
			if d.sslOn {
				ssl = "on"
			}
			items = append(items, fmt.Sprintf(`{"DomainName":%q,"DomainStatus":"online","SslProtocol":%q,"Sources":{"Source":[{"Content":%q}]}}`,
				d.domain, ssl, d.source))
		}
		_, _ = fmt.Fprintf(w, `{"RequestId":"r","PageNumber":1,"PageSize":50,"TotalCount":%d,"Domains":{"PageData":[%s]}}`,
			len(items), strings.Join(items, ","))
	case "DescribeDomainCertificateInfo":
		c.serveCert(w, acc.cert)
	case "ListCustomDomains":
		if acc.fcFails {
			writeAPIError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		items := make([]string, 0, len(acc.fcDomains))
		for _, d := range acc.fcDomains {
			proto := d.protocol
			if proto == "" {
				proto = "HTTP"
			}
			items = append(items, fmt.Sprintf(`{"domainName":%q,"protocol":%q}`, d.domain, proto))
		}
		_, _ = fmt.Fprintf(w, `{"customDomains":[%s]}`, strings.Join(items, ","))
	default:
		writeAPIError(w, http.StatusBadRequest, "UnexpectedAction."+action)
	}
}

func (c fakeCloud) serveCert(w http.ResponseWriter, mode certMode) {
	switch mode {
	case certValid:
		end := time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"on","CertExpireTime":%q}]}}`, end)
	case certQueryFails:
		writeAPIError(w, http.StatusBadRequest, "Throttling.User")
	case certNone:
		_, _ = w.Write([]byte(`{"RequestId":"r","CertInfos":{"CertInfo":[]}}`))
	default:
		writeAPIError(w, http.StatusBadRequest, "UnexpectedCertMode")
	}
}
