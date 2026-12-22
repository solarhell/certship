package oss_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/pkg/ent"
)

const bucketListXML = `<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket</Name><Location>oss-cn-hangzhou</Location></Bucket></Buckets><IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`

func scannerFor(t *testing.T, handler http.HandlerFunc) *oss.Scanner {
	t.Helper()
	server := httptest.NewTestServer(t, handler)
	client := server.Client()
	return oss.NewScanner(zap.NewNop(), oss.WithEndpoint(server.URL, client))
}

func testAccount() *ent.CloudAccount {
	return &ent.CloudAccount{
		ID:              "acc",
		Name:            "acc",
		AccessKeyID:     "test",
		AccessKeySecret: "test",
		Enabled:         true,
		FcRegions:       nil,
		CreatedAt:       time.Time{},
		UpdatedAt:       time.Time{},
	}
}

func isBucketList(r *http.Request) bool {
	return strings.Trim(r.URL.Path, "/") == ""
}

func TestScanAccountCompleteness(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"NoSuchCname", "AccessDenied", "NoSuchBucket"} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			scanner := scannerFor(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				if isBucketList(r) {
					_, _ = fmt.Fprint(w, bucketListXML)
					return
				}
				status := http.StatusForbidden
				if code != "AccessDenied" {
					status = http.StatusNotFound
				}
				w.WriteHeader(status)
				_, _ = fmt.Fprintf(w, `<Error><Code>%s</Code><Message>fixture</Message><RequestId>test</RequestId></Error>`, code)
			})
			result, err := scanner.ScanAccount(t.Context(), testAccount())
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Buckets) != 1 || len(result.Domains) != 0 {
				t.Fatalf("unexpected result: %+v", result)
			}
			if got := len(result.CoveredBuckets) == 1; got != (code == "NoSuchCname") {
				t.Fatalf("%s completeness=%v", code, got)
			}
		})
	}
}

func TestLastBucketPageFailureDiscardsPartialInventory(t *testing.T) {
	t.Parallel()
	scanner := scannerFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if !isBucketList(r) {
			_, _ = fmt.Fprint(w, `<ListCnameResult><Cname><Domain>live.example.com</Domain><Status>Enabled</Status></Cname></ListCnameResult>`)
			return
		}
		if r.URL.Query().Get("marker") == "next" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code><Message>fixture</Message><RequestId>test</RequestId></Error>`)
			return
		}
		_, _ = fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>first</Name><Location>oss-cn-hangzhou</Location></Bucket></Buckets><IsTruncated>true</IsTruncated><NextMarker>next</NextMarker></ListAllMyBucketsResult>`)
	})
	result, err := scanner.ScanAccount(t.Context(), testAccount())
	if err == nil || len(result.Buckets) != 0 || len(result.Domains) != 0 {
		t.Fatalf("partial page accepted: %+v %v", result, err)
	}
}

func TestCertificateObservationDistinguishesUnknownAndDisabled(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"Disabled", "Enabled"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			scanner := scannerFor(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				if isBucketList(r) {
					_, _ = fmt.Fprint(w, bucketListXML)
					return
				}
				_, _ = fmt.Fprintf(w, `<ListCnameResult><Cname><Domain>test.example.com</Domain><Status>Enabled</Status><Certificate><Status>%s</Status><ValidEndDate>bad-date</ValidEndDate></Certificate></Cname></ListCnameResult>`, status)
			})
			result, err := scanner.ScanAccount(t.Context(), testAccount())
			if err != nil || len(result.Domains) != 1 {
				t.Fatalf("read cname: %+v %v", result, err)
			}
			got := result.Domains[0]
			if got.CertKnown != (status == "Disabled") || got.OSSCert != nil {
				t.Fatalf("misclassified certificate: %+v", got)
			}
		})
	}
}

func TestFindCname(t *testing.T) {
	t.Parallel()
	const validCert = `<Certificate><Status>Enabled</Status><ValidStartDate>Aug 28 05:05:24 2026 GMT</ValidStartDate><ValidEndDate>Nov 26 05:05:23 2026 GMT</ValidEndDate></Certificate>`
	cases := []struct {
		name     string
		status   int
		body     string
		domain   string
		wantErr  error
		wantCert bool
	}{
		{"bound with cert", http.StatusOK, `<ListCnameResult><Cname><Domain>test.example.com</Domain><Status>Enabled</Status>` + validCert + `</Cname></ListCnameResult>`, "test.example.com", nil, true},
		{"other domain only", http.StatusOK, `<ListCnameResult><Cname><Domain>other.example.com</Domain><Status>Enabled</Status></Cname></ListCnameResult>`, "test.example.com", oss.ErrCnameNotFound, false},
		{"no cname at all", http.StatusNotFound, `<Error><Code>NoSuchCname</Code><Message>fixture</Message><RequestId>test</RequestId></Error>`, "test.example.com", oss.ErrCnameNotFound, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			scanner := scannerFor(t, func(w http.ResponseWriter, r *http.Request) {
				if !r.URL.Query().Has("cname") {
					t.Errorf("expected ListCname request, got %s", r.URL)
				}
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			})
			info, err := scanner.FindCname(t.Context(), testAccount(), "bucket", "cn-hangzhou", tc.domain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("FindCname() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if info.Domain != tc.domain || info.Status != "Enabled" || (info.Cert != nil) != tc.wantCert {
				t.Fatalf("unexpected cname info: %+v", info)
			}
			if info.Cert.ValidStartDate.IsZero() || info.Cert.ValidEndDate.IsZero() {
				t.Fatalf("certificate validity not parsed: %+v", info.Cert)
			}
		})
	}
}

func TestFindCnameRequiresBucket(t *testing.T) {
	t.Parallel()
	scanner := oss.NewScanner(zap.NewNop())
	if _, err := scanner.FindCname(t.Context(), testAccount(), "", "cn-hangzhou", "test.example.com"); err == nil || errors.Is(err, oss.ErrCnameNotFound) {
		t.Fatalf("missing bucket must be a query error, got %v", err)
	}
}

func TestScanAccountConcurrentBucketsPreserveOrder(t *testing.T) {
	t.Parallel()
	var inFlight, maxInFlight atomic.Int32
	gate := make(chan struct{})
	var openGate sync.Once
	scanner := scannerFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if isBucketList(r) {
			_, _ = fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets>`+
				`<Bucket><Name>bucket-1</Name><Location>oss-cn-hangzhou</Location></Bucket>`+
				`<Bucket><Name>bucket-2</Name><Location>oss-cn-hangzhou</Location></Bucket>`+
				`<Bucket><Name>bucket-3</Name><Location>oss-cn-hongkong</Location></Bucket>`+
				`</Buckets><IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`)
			return
		}
		cur := inFlight.Add(1)
		recordMax(&maxInFlight, cur)
		if cur >= 2 {
			openGate.Do(func() { close(gate) })
		}
		select {
		case <-gate:
		case <-time.After(2 * time.Second):
		}
		inFlight.Add(-1)

		bucket := strings.Trim(r.URL.Path, "/")
		_, _ = fmt.Fprintf(w, `<ListCnameResult><Cname><Domain>%s.example.com</Domain><Status>Enabled</Status></Cname></ListCnameResult>`, bucket)
	})
	result, err := scanner.ScanAccount(t.Context(), testAccount())
	if err != nil {
		t.Fatal(err)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent bucket ListCname calls, maxInFlight=%d", maxInFlight.Load())
	}
	want := []string{"bucket-1.example.com", "bucket-2.example.com", "bucket-3.example.com"}
	if len(result.Domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(result.Domains), len(want))
	}
	for i, w := range want {
		if result.Domains[i].Domain != w {
			t.Fatalf("domain[%d] = %s, want %s", i, result.Domains[i].Domain, w)
		}
	}
}

func recordMax(target *atomic.Int32, val int32) {
	for {
		prev := target.Load()
		if val <= prev || target.CompareAndSwap(prev, val) {
			return
		}
	}
}
