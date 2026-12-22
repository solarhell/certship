package certificate_test

import (
	"slices"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/fakealiyun"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/logic/certificate"
)

// 假阿里云上的域名：
//   - ossSoon / ossBare 绑在账号 A 的 bucket 上，前者证书 10 天后到期，后者未绑证书；
//   - cdnCross 是账号 B 的 CDN，回源账号 A 的 bucket，DNS zone 也在账号 A（跨账号）；
//   - extDNS 是账号 B 的 CDN，权威 NS 在 Cloudflare（外部 DNS）。
const (
	accountA = "阿里云 A"
	accountB = "阿里云 B"

	ossSoon  = "soon.wolo.test"
	ossBare  = "bare.wolo.test"
	cdnCross = "cdn.wolo.test"
	extDNS   = "ext.other.test"

	bucketA = "bucket-a"
)

// allDomains 按列表排序规则排列：无证书在前，其余按到期时间升序。
func allDomains() []string {
	return []string{ossBare, ossSoon, extDNS, cdnCross}
}

// seedFakeAliyun 启动假阿里云，写入两个启用的云账号、递归 DNS 配置与本地托管意图，
// 返回让 certificate.Server 访问假云的选项。
func seedFakeAliyun(t *testing.T, db *ent.Client) []certificate.Option {
	t.Helper()
	now := time.Now()
	cloud := &fakealiyun.Cloud{
		Accounts: map[string]fakealiyun.Account{
			"ak-a": {
				Buckets: map[string][]fakealiyun.Cname{bucketA: {
					{Domain: ossSoon, CertEnd: now.Add(10 * 24 * time.Hour)},
					{Domain: ossBare, CertEnd: time.Time{}},
				}},
				CDNDomains: nil,
				FCDomains:  nil,
				Zones:      []string{"wolo.test"},
			},
			"ak-b": {
				Buckets: nil,
				CDNDomains: []fakealiyun.CDNDomain{
					{Domain: cdnCross, Source: bucketA + ".oss-cn-hangzhou.aliyuncs.com", CertEnd: now.Add(90 * 24 * time.Hour)},
					{Domain: extDNS, Source: "origin.other.test", CertEnd: now.Add(60 * 24 * time.Hour)},
				},
				FCDomains: nil,
				Zones:     nil,
			},
		},
		DNSZones: map[string][]string{
			"wolo.test":  {"dns9.hichina.com", "dns10.hichina.com"},
			"other.test": {"ns1.cloudflare.com"},
		},
	}
	endpoints := cloud.Start(t)

	ctx := t.Context()
	for _, acc := range []struct{ name, ak string }{{accountA, "ak-a"}, {accountB, "ak-b"}} {
		if err := db.CloudAccount.Create().SetName(acc.name).SetAccessKeyID(acc.ak).SetAccessKeySecret("secret-" + acc.ak).SetEnabled(true).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.AppSettings.UpdateOneID(database.AppSettingsID).SetDNSResolvers(endpoints.Resolver).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Domain.Create().SetDomain(ossBare).SetManaged(false).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Domain.Create().SetDomain(extDNS).SetBlockedReason("dns external").SetErrorCode("dns_external").Exec(ctx); err != nil {
		t.Fatal(err)
	}
	return []certificate.Option{
		certificate.WithDiscoveryOptions(endpoints.Discovery()...),
		certificate.WithPreflightOptions(endpoints.OSS, endpoints.CDN),
		certificate.WithFCOptions(endpoints.FC...),
	}
}

func domainsOf(resp *certshipv1.ListCertificatesResponse) []string {
	out := make([]string, 0, len(resp.GetCertificates()))
	for _, item := range resp.GetCertificates() {
		out = append(out, item.GetDomain())
	}
	return out
}

// testCloudInventory 经 Connect 入口验证筛选、排序、条目映射与 DNS 归属诊断。
func testCloudInventory(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	t.Run("sorted by expiry with uncertified first", func(t *testing.T) {
		t.Parallel()
		resp, err := client.ListCertificates(t.Context(), listRequest())
		if err != nil {
			t.Fatal(err)
		}
		if got := domainsOf(resp); !slices.Equal(got, allDomains()) {
			t.Fatalf("order = %v, want %v", got, allDomains())
		}
	})
	t.Run("pagination", func(t *testing.T) {
		t.Parallel()
		testPagination(t, client)
	})
	t.Run("filters", func(t *testing.T) {
		t.Parallel()
		testFilters(t, client)
	})
	t.Run("item mapping", func(t *testing.T) {
		t.Parallel()
		testItemMapping(t, client)
	})
	t.Run("dns ownership diagnosis", func(t *testing.T) {
		t.Parallel()
		testDNSOwnershipDiagnosis(t, client)
	})
}

func testPagination(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	req := listRequest()
	req.Limit = 3
	first, err := client.ListCertificates(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !first.GetHasMore() || first.NextCursor == nil || !slices.Equal(domainsOf(first), allDomains()[:3]) {
		t.Fatalf("first page = %v has_more=%v", domainsOf(first), first.GetHasMore())
	}
	req.Cursor = first.NextCursor
	second, err := client.ListCertificates(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if second.GetHasMore() || !slices.Equal(domainsOf(second), allDomains()[3:]) {
		t.Fatalf("second page = %v has_more=%v", domainsOf(second), second.GetHasMore())
	}
}

func testFilters(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	cases := []struct {
		name  string
		apply func(*certshipv1.ListCertificatesRequest)
		want  []string
	}{
		{"account involves OSS / DNS owner", func(r *certshipv1.ListCertificatesRequest) { r.AccountName = new(accountA) }, []string{ossBare, ossSoon, cdnCross}},
		{"account deploy target", func(r *certshipv1.ListCertificatesRequest) { r.AccountName = new(accountB) }, []string{extDNS, cdnCross}},
		{"query matches bucket", func(r *certshipv1.ListCertificatesRequest) { r.Query = new("BUCKET-A") }, []string{ossBare, ossSoon, cdnCross}},
		{"status pending", func(r *certshipv1.ListCertificatesRequest) { r.Status = new("pending") }, []string{ossBare}},
		{"status active", func(r *certshipv1.ListCertificatesRequest) { r.Status = new("active") }, []string{ossSoon, extDNS, cdnCross}},
		{"issues only", func(r *certshipv1.ListCertificatesRequest) { r.IssuesOnly = new(true) }, []string{extDNS, cdnCross}},
		{"specific ownership issue", func(r *certshipv1.ListCertificatesRequest) {
			r.OwnershipIssues = []string{" cross_account_cdn_oss ", ""}
		}, []string{cdnCross}},
		{"expiring within days", func(r *certshipv1.ListCertificatesRequest) { r.ExpiringWithinDays = new(int32(30)) }, []string{ossSoon}},
		{"managed false", func(r *certshipv1.ListCertificatesRequest) { r.Managed = new(false) }, []string{ossBare}},
		{"managed true", func(r *certshipv1.ListCertificatesRequest) { r.Managed = new(true) }, []string{ossSoon, extDNS, cdnCross}},
		{"blocked only", func(r *certshipv1.ListCertificatesRequest) { r.BlockedOnly = new(true) }, []string{extDNS}},
		{"unissued only", func(r *certshipv1.ListCertificatesRequest) { r.UnissuedOnly = new(true) }, []string{ossBare}},
		{"combined", func(r *certshipv1.ListCertificatesRequest) {
			r.AccountName = new(accountB)
			r.IssuesOnly = new(true)
			r.Query = new("other")
		}, []string{extDNS}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := listRequest()
			tc.apply(req)
			resp, err := client.ListCertificates(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if got := domainsOf(resp); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if resp.GetTotalCount() != uint64(len(tc.want)) {
				t.Fatalf("total = %d, want %d", resp.GetTotalCount(), len(tc.want))
			}
		})
	}
}

// testItemMapping 验证跨账号 CDN 域名条目的各字段映射。
func testItemMapping(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	resp, err := client.GetCertificate(t.Context(), &certshipv1.GetCertificateRequest{Domain: cdnCross, ForceRefresh: nil})
	if err != nil {
		t.Fatal(err)
	}
	item := resp.GetCertificate()
	if item.GetId() == "" || !item.GetManaged() || item.GetStatus() != "active" ||
		item.GetBucket() != bucketA || item.GetRegion() != "cn-hangzhou" ||
		item.GetAccountName() != accountB || item.GetDeployTarget() != "cdn" || item.GetOrigin() != "cdn" ||
		item.GetOssAccountName() != accountA || item.GetCdnAccountName() != accountB ||
		item.GetDnsAccountName() != accountA || item.GetDnsZone() != "wolo.test" || item.GetDnsStatus() != "managed" ||
		!slices.Equal(item.GetDnsNameservers(), []string{"dns10.hichina.com", "dns9.hichina.com"}) ||
		!slices.Equal(item.GetOwnershipIssues(), []string{"cross_account_cdn_oss", "cross_account_dns"}) {
		t.Fatalf("unexpected CDN item: %+v", item)
	}
	expires, err := time.Parse(time.RFC3339, item.GetExpiresAt())
	if err != nil || time.Until(expires) < 89*24*time.Hour || item.GetIssuedAt() == "" {
		t.Fatalf("cloud certificate dates not mapped: issued=%q expires=%q", item.GetIssuedAt(), item.GetExpiresAt())
	}
	if len(resp.GetRecentTasks()) != 0 || resp.GetObservedAt() == "" {
		t.Fatalf("unexpected response metadata: %+v", resp)
	}
	testBareItemMapping(t, client)
}

// testBareItemMapping 验证未绑证书、未托管的 OSS 域名条目。
func testBareItemMapping(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	bare, err := client.GetCertificate(t.Context(), &certshipv1.GetCertificateRequest{Domain: ossBare, ForceRefresh: nil})
	if err != nil {
		t.Fatal(err)
	}
	b := bare.GetCertificate()
	if b.GetStatus() != "pending" || b.GetManaged() || b.GetExpiresAt() != "" || b.GetDeployTarget() != "oss" ||
		b.GetOrigin() != "oss" || b.GetAccountName() != accountA || b.GetOssAccountName() != accountA || b.GetCdnAccountName() != "" ||
		len(b.GetOwnershipIssues()) != 0 {
		t.Fatalf("unexpected OSS item: %+v", b)
	}
}

func findCheck(t *testing.T, resp *certshipv1.DiagnoseDomainResponse, name string) *certshipv1.DiagnosticCheck {
	t.Helper()
	for _, check := range resp.GetChecks() {
		if check.GetName() == name {
			return check
		}
	}
	t.Fatalf("check %s missing: %+v", name, resp.GetChecks())
	return nil
}

func testDNSOwnershipDiagnosis(t *testing.T, client certshipv1connect.CertificateServiceClient) {
	t.Helper()
	cases := []struct {
		domain, status, code string
		ready                bool
	}{
		{cdnCross, "warn", "cross_account_dns", true},
		{extDNS, "error", "dns_external", false},
		{ossSoon, "ok", "ok", true},
	}
	for _, tc := range cases {
		t.Run(tc.domain, func(t *testing.T) {
			t.Parallel()
			resp, err := client.DiagnoseDomain(t.Context(), &certshipv1.DiagnoseDomainRequest{Domain: tc.domain})
			if err != nil {
				t.Fatal(err)
			}
			check := findCheck(t, resp, "dns_ownership")
			if check.GetStatus() != tc.status || check.GetCode() != tc.code {
				t.Fatalf("dns_ownership = %s/%s, want %s/%s (%s)", check.GetStatus(), check.GetCode(), tc.status, tc.code, check.GetMessage())
			}
			if tc.status != "ok" && check.GetSuggestedAction() == "" {
				t.Fatal("non-ok DNS check must suggest an action")
			}
			if preflight := findCheck(t, resp, "target_preflight"); preflight.GetStatus() != "ok" {
				t.Fatalf("preflight against fake cloud failed: %+v", preflight)
			}
			if resp.GetReadyToRenew() != tc.ready {
				t.Fatalf("ready_to_renew = %v, want %v", resp.GetReadyToRenew(), tc.ready)
			}
		})
	}
}
