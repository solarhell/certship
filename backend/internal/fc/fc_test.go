package fc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	json "encoding/json/v2"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/fc"
	"github.com/solarhell/certship/pkg/ent"
)

func selfSignedPEM(t *testing.T, domain string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := new(x509.Certificate)
	tmpl.SerialNumber = big.NewInt(1)
	tmpl.Subject.CommonName = domain
	tmpl.DNSNames = []string{domain}
	tmpl.NotBefore = notBefore
	tmpl.NotAfter = notAfter
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: nil, Bytes: keyDER}))
	return certPEM, keyPEM
}

func newTestManager(t *testing.T, handler http.HandlerFunc) *fc.Manager {
	t.Helper()
	srv := httptest.NewTestServer(t, handler)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return fc.NewManager(zap.NewNop(), fc.WithEndpoint(base, srv.Client()))
}

func TestEndpointForRegion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		region string
		want   string
	}{
		{"cn-hangzhou", "fcv3.cn-hangzhou.aliyuncs.com"},
		// 官方 SDK v4.8.4 内置 map 里 ap-southeast-5 末尾有 \t，必须被修正。
		{"ap-southeast-5", "fcv3.ap-southeast-5.aliyuncs.com"},
		{"me-central-1", "me-central-1.fc.aliyuncs.com"},
	}
	for _, tc := range cases {
		t.Run(tc.region, func(t *testing.T) {
			t.Parallel()
			got, err := fc.EndpointForRegion(tc.region)
			if err != nil {
				t.Fatalf("EndpointForRegion(%q) error = %v", tc.region, err)
			}
			if got != tc.want {
				t.Fatalf("EndpointForRegion(%q) = %q, want %q", tc.region, got, tc.want)
			}
		})
	}
}

func TestNormalizeRegions(t *testing.T) {
	t.Parallel()
	got, err := fc.NormalizeRegions([]string{" CN-Hangzhou ", "cn-shanghai", "cn-hangzhou", ""})
	if err != nil {
		t.Fatalf("NormalizeRegions() unexpected error: %v", err)
	}
	want := []string{"cn-hangzhou", "cn-shanghai"}
	if !slices.Equal(got, want) {
		t.Fatalf("NormalizeRegions() = %v, want %v", got, want)
	}
	if _, invalidErr := fc.NormalizeRegions([]string{"cn_hangzhou!"}); invalidErr == nil {
		t.Fatal("expected error for invalid region id")
	}
}

func TestGetDomain(t *testing.T) {
	t.Parallel()
	notBefore := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2027, 3, 21, 0, 0, 0, 0, time.UTC)
	certPEM, _ := selfSignedPEM(t, "api.example.com", notBefore, notAfter)

	cases := []struct {
		name      string
		status    int
		body      string
		wantFound bool
		wantCert  bool
		wantErr   bool
	}{
		{
			name:      "found with cert",
			status:    http.StatusOK,
			body:      mustMarshal(t, map[string]any{"domainName": "api.example.com", "protocol": "HTTP,HTTPS", "certConfig": map[string]any{"certName": "c1", "certificate": certPEM}}),
			wantFound: true,
			wantCert:  true,
			wantErr:   false,
		},
		{
			name:      "found without cert",
			status:    http.StatusOK,
			body:      `{"domainName":"api.example.com","protocol":"HTTP"}`,
			wantFound: true,
			wantCert:  false,
			wantErr:   false,
		},
		{
			name:      "domain not found",
			status:    http.StatusNotFound,
			body:      `{"RequestId":"r","Code":"DomainNameNotFound","Message":"not found"}`,
			wantFound: false,
			wantCert:  false,
			wantErr:   false,
		},
		{
			name:      "forbidden is error not absent",
			status:    http.StatusForbidden,
			body:      `{"RequestId":"r","Code":"AccessDenied","Message":"denied"}`,
			wantFound: false,
			wantCert:  false,
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mgr := newTestManager(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			info, found, err := mgr.GetDomain("ak", "sk", "cn-hangzhou", "api.example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("GetDomain() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if found != tc.wantFound {
				t.Fatalf("GetDomain() found = %v, want %v", found, tc.wantFound)
			}
			if found && (info.Cert != nil) != tc.wantCert {
				t.Fatalf("GetDomain() cert = %+v, wantCert = %v", info.Cert, tc.wantCert)
			}
			if found && tc.wantCert && (!info.Cert.ValidEndDate.Equal(notAfter) || !info.CertKnown) {
				t.Fatalf("unexpected cert dates: %+v", info)
			}
		})
	}
}

func TestScanAccountPaginationBackfillAndWildcardSkip(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	end1 := time.Date(2027, 3, 21, 0, 0, 0, 0, time.UTC)
	end2 := time.Date(2027, 3, 25, 0, 0, 0, 0, time.UTC)
	pem1, _ := selfSignedPEM(t, "inline.example.com", start, end1)
	pem2, _ := selfSignedPEM(t, "backfill.example.com", start, end2)

	var backfillCalled bool
	var mu sync.Mutex
	mgr := newTestManager(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("X-Acs-Action") {
		case "ListCustomDomains":
			if r.URL.Query().Get("nextToken") == "" {
				_, _ = io.WriteString(w, mustMarshal(t, map[string]any{
					"nextToken": "page-2",
					"customDomains": []map[string]any{
						{"domainName": "inline.example.com", "protocol": "HTTPS", "certConfig": map[string]any{"certName": "c1", "certificate": pem1}},
						{"domainName": "*.wild.example.com", "protocol": "HTTP"},
					},
				}))
				return
			}
			_, _ = io.WriteString(w, mustMarshal(t, map[string]any{
				"customDomains": []map[string]any{
					{"domainName": "backfill.example.com", "protocol": "HTTP,HTTPS", "certConfig": map[string]any{"certName": "c2"}},
					{"domainName": "nocert.example.com", "protocol": "HTTP"},
				},
			}))
		case "GetCustomDomain":
			if strings.HasSuffix(r.URL.Path, "/backfill.example.com") {
				mu.Lock()
				backfillCalled = true
				mu.Unlock()
				_, _ = io.WriteString(w, mustMarshal(t, map[string]any{
					"domainName": "backfill.example.com",
					"protocol":   "HTTP,HTTPS",
					"certConfig": map[string]any{"certName": "c2", "certificate": pem2},
				}))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"Code":"DomainNameNotFound","Message":"not found"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	acc := new(ent.CloudAccount)
	acc.Name = "acc"
	acc.AccessKeyID = "ak"
	acc.AccessKeySecret = "sk"
	acc.FcRegions = []string{"cn-hangzhou"}

	res, err := mgr.ScanAccount(t.Context(), acc)
	if err != nil {
		t.Fatalf("ScanAccount() error = %v", err)
	}
	if len(res.CoveredRegions) != 1 || res.CoveredRegions[0] != "cn-hangzhou" {
		t.Fatalf("CoveredRegions = %v, want [cn-hangzhou]", res.CoveredRegions)
	}
	if len(res.Domains) != 3 {
		t.Fatalf("len(Domains) = %d, want 3 (wildcard skipped): %+v", len(res.Domains), res.Domains)
	}
	if !backfillCalled {
		t.Fatal("expected GetCustomDomain backfill when ListCustomDomains omits certificate PEM")
	}
	byName := make(map[string]fc.DomainInfo, len(res.Domains))
	for _, d := range res.Domains {
		byName[d.Domain] = d
	}
	if d := byName["inline.example.com"]; !d.CertKnown || d.Cert == nil || !d.Cert.ValidEndDate.Equal(end1) {
		t.Fatalf("inline domain mismatch: %+v", d)
	}
	if d := byName["backfill.example.com"]; !d.CertKnown || d.Cert == nil || !d.Cert.ValidEndDate.Equal(end2) {
		t.Fatalf("backfill domain mismatch: %+v", d)
	}
	if d := byName["nocert.example.com"]; !d.CertKnown || d.Cert != nil {
		t.Fatalf("nocert domain mismatch: %+v", d)
	}
}

func TestScanAccountEmptyRegionsSkipsAPI(t *testing.T) {
	t.Parallel()
	mgr := newTestManager(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("FC API must not be called when FcRegions is empty")
		w.WriteHeader(http.StatusInternalServerError)
	})
	acc := new(ent.CloudAccount)
	acc.Name = "acc"
	acc.AccessKeyID = "ak"
	acc.AccessKeySecret = "sk"

	res, err := mgr.ScanAccount(t.Context(), acc)
	if err != nil {
		t.Fatalf("ScanAccount() error = %v", err)
	}
	if len(res.Regions) != 0 || len(res.CoveredRegions) != 0 || len(res.Domains) != 0 {
		t.Fatalf("unexpected non-empty scan result: %+v", res)
	}
}

func TestDeployCertPreservesConfigAndProtocol(t *testing.T) {
	t.Parallel()
	certPEM, keyPEM := selfSignedPEM(t, "api.grelast.com", time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))

	cases := []struct {
		name         string
		initialProto string
		wantProto    string
	}{
		{"HTTP upgrades to HTTP,HTTPS", "HTTP", "HTTP,HTTPS"},
		{"HTTPS stays HTTPS", "HTTPS", "HTTPS"},
		{"HTTP,HTTPS stays HTTP,HTTPS", "HTTP,HTTPS", "HTTP,HTTPS"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			captured := runDeployCase(t, tc.initialProto, certPEM, keyPEM)
			assertDeployPayload(t, captured, tc.wantProto, certPEM, keyPEM)
		})
	}
}

func runDeployCase(t *testing.T, initialProto, certPEM, keyPEM string) map[string]any {
	t.Helper()
	var captured map[string]any
	mgr := newTestManager(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("X-Acs-Action") {
		case "GetCustomDomain":
			_, _ = io.WriteString(w, mustMarshal(t, map[string]any{
				"domainName": "api.grelast.com",
				"protocol":   initialProto,
				"routeConfig": map[string]any{
					"routes": []map[string]any{
						{"path": "/*", "functionName": "grelast-inquiry-relay", "qualifier": "LATEST"},
					},
				},
				"tlsConfig":  map[string]any{"minVersion": "TLSv1.2", "cipherSuites": []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
				"wafConfig":  map[string]any{"enableWAF": true},
				"authConfig": map[string]any{"authType": "anonymous"},
				"corsConfig": map[string]any{"allowOrigins": []string{"https://grelast.com"}, "allowMethods": []string{"POST"}},
			}))
		case "UpdateCustomDomain":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &captured)
			_, _ = io.WriteString(w, `{"domainName":"api.grelast.com"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if err := mgr.DeployCert("ak", "sk", "cn-hangzhou", "api.grelast.com", certPEM, keyPEM); err != nil {
		t.Fatalf("DeployCert() error = %v", err)
	}
	return captured
}

func assertDeployPayload(t *testing.T, captured map[string]any, wantProto, certPEM, keyPEM string) {
	t.Helper()
	if got := captured["protocol"]; got != wantProto {
		t.Fatalf("protocol = %v, want %q", got, wantProto)
	}
	for _, field := range []string{"routeConfig", "tlsConfig", "wafConfig", "authConfig", "corsConfig"} {
		if captured[field] == nil {
			t.Fatalf("UpdateCustomDomain dropped existing %s: %+v", field, captured)
		}
	}
	certCfg, ok := captured["certConfig"].(map[string]any)
	if !ok {
		t.Fatalf("missing certConfig in PUT body: %+v", captured)
	}
	if certCfg["certificate"] != strings.TrimSpace(certPEM) || certCfg["privateKey"] != strings.TrimSpace(keyPEM) {
		t.Fatalf("certConfig PEM mismatch: %+v", certCfg)
	}
	certName, _ := certCfg["certName"].(string)
	if !strings.HasPrefix(certName, "certship-api.grelast.com-") {
		t.Fatalf("unexpected certName: %q", certName)
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
