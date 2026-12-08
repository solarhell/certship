package cdn_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cdn"
)

// fakeCDN 按 Action 返回固定 JSON，模拟阿里云 CDN OpenAPI。
func fakeCDN(t *testing.T, responses map[string]fakeResponse) *cdn.Manager {
	t.Helper()
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("X-Acs-Action")
		resp, ok := responses[action]
		if !ok {
			t.Errorf("unexpected action %q", action)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.status)
		_, _ = io.WriteString(w, resp.body)
	}))
	client := server.Client()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return cdn.NewManager(zap.NewNop(), cdn.WithEndpoint(base, client))
}

type fakeResponse struct {
	status int
	body   string
}

func TestCheckOnline(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		resp    fakeResponse
		want    bool
		wantErr bool
	}{
		{"online", fakeResponse{http.StatusOK, `{"RequestId":"r","GetDomainDetailModel":{"DomainStatus":"online"}}`}, true, false},
		{"offline", fakeResponse{http.StatusOK, `{"RequestId":"r","GetDomainDetailModel":{"DomainStatus":"offline"}}`}, false, false},
		{"domain not found is a definite answer", fakeResponse{http.StatusNotFound, `{"RequestId":"r","Code":"InvalidDomain.NotFound","Message":"not found"}`}, false, false},
		// 凭证无效必须报错,而不是被当成"域名不存在"——那会让预检误判成域名已下线
		{"invalid credentials", fakeResponse{http.StatusForbidden, `{"RequestId":"r","Code":"InvalidAccessKeyId.NotFound","Message":"invalid"}`}, false, true},
		{"incomplete response", fakeResponse{http.StatusOK, `{"RequestId":"r"}`}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := fakeCDN(t, map[string]fakeResponse{"DescribeCdnDomainDetail": tc.resp})
			online, err := m.CheckOnline("ak", "sk", "example.com")
			if online != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("CheckOnline() = %v, %v; want %v, wantErr %v", online, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestListDomainsParsesOSSSource(t *testing.T) {
	t.Parallel()
	m := fakeCDN(t, map[string]fakeResponse{"DescribeUserDomains": {http.StatusOK, `{"RequestId":"r","PageNumber":1,"PageSize":50,"TotalCount":6,"Domains":{"PageData":[
		{"DomainName":"a.example.com","DomainStatus":"online","SslProtocol":"on","Sources":{"Source":[{"Content":"my-bucket.oss-cn-hangzhou.aliyuncs.com"}]}},
		{"DomainName":"b.example.com","DomainStatus":"online","SslProtocol":"off","Sources":{"Source":[{"Content":"my-bucket.oss-cn-hangzhou-internal.aliyuncs.com"}]}},
		{"DomainName":"c.example.com","DomainStatus":"online","Sources":{"Source":[{"Content":""},{"Content":"my-bucket.oss-cn-beijing.aliyuncs.com:80"}]}},
		{"DomainName":"d.example.com","DomainStatus":"online","Sources":{"Source":[{"Content":"origin.example.com"}]}},
		{"DomainName":"e.example.com","DomainStatus":"offline","Sources":{"Source":[{"Content":"x.oss-cn-hangzhou.aliyuncs.com"}]}},
		{"DomainName":"","DomainStatus":"online"}
	]}}`}})
	domains, err := m.ListDomains("ak", "sk")
	if err != nil {
		t.Fatal(err)
	}
	want := []cdn.DomainInfo{
		{Domain: "a.example.com", SourceBucket: "my-bucket", SourceRegion: "cn-hangzhou", SSLOn: true, Cert: nil},
		{Domain: "b.example.com", SourceBucket: "my-bucket", SourceRegion: "cn-hangzhou", SSLOn: false, Cert: nil},
		{Domain: "c.example.com", SourceBucket: "my-bucket", SourceRegion: "cn-beijing", SSLOn: false, Cert: nil},
		{Domain: "d.example.com", SourceBucket: "", SourceRegion: "", SSLOn: false, Cert: nil},
	}
	if len(domains) != len(want) {
		t.Fatalf("ListDomains() = %+v, want %+v", domains, want)
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Errorf("domain[%d] = %+v, want %+v", i, domains[i], want[i])
		}
	}
}

func TestDescribeCert(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		body    string
		wantErr error
		wantOK  bool
	}{
		{"configured", `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"on","CertStartTime":"2026-08-28T05:05:24Z","CertExpireTime":"2026-11-26T05:05:23Z"}]}}`, nil, true},
		{"no certificate", `{"RequestId":"r","CertInfos":{"CertInfo":[]}}`, cdn.ErrNoCert, false},
		{"https disabled", `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"off","CertExpireTime":"2026-11-26T05:05:23Z"}]}}`, cdn.ErrNoCert, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := fakeCDN(t, map[string]fakeResponse{"DescribeDomainCertificateInfo": {http.StatusOK, tc.body}})
			cert, err := m.DescribeCert("ak", "sk", "example.com")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DescribeCert() error = %v, want %v", err, tc.wantErr)
			}
			if (cert != nil) != tc.wantOK {
				t.Fatalf("DescribeCert() cert = %+v", cert)
			}
			if tc.wantOK && (cert.ValidStartDate.IsZero() || cert.ValidEndDate.IsZero()) {
				t.Fatalf("validity not parsed: %+v", cert)
			}
		})
	}
}

func TestDescribeCertUnparsableExpiryIsError(t *testing.T) {
	t.Parallel()
	m := fakeCDN(t, map[string]fakeResponse{"DescribeDomainCertificateInfo": {http.StatusOK, `{"RequestId":"r","CertInfos":{"CertInfo":[{"ServerCertificateStatus":"on","CertExpireTime":"bad"}]}}`}})
	if _, err := m.DescribeCert("ak", "sk", "example.com"); err == nil || errors.Is(err, cdn.ErrNoCert) {
		t.Fatalf("unparsable expiry must be a query error, got %v", err)
	}
}
