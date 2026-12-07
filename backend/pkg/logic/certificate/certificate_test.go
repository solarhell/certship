package certificate

import (
	"slices"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/discovery"
	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/ent"
)

func TestCurrentCertificatesUsesCloudFactsOnly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(365 * 24 * time.Hour)
	states := map[string]*ent.Domain{
		"live.example.com":    {ID: "live", Domain: "live.example.com", ExpiresAt: &future, Managed: false, RetryCount: 2},
		"deleted.example.com": {ID: "deleted", Domain: "deleted.example.com", Managed: true},
	}
	cdnAccount := &ent.CloudAccount{Name: "current-account"}
	ossAccount := &ent.CloudAccount{Name: "oss-account"}
	dnsAccount := &ent.CloudAccount{Name: "dns-account"}
	snapshot := discovery.Result{ObservedAt: now, Domains: []discovery.DomainInfo{{
		Domain:          "live.example.com",
		Bucket:          "new-origin",
		Region:          "cn-hangzhou",
		Account:         cdnAccount,
		CDNAccount:      cdnAccount,
		OSSAccount:      ossAccount,
		DNSAccount:      dnsAccount,
		DNSZone:         "example.com",
		DNSStatus:       discovery.DNSStatusManaged,
		DNSNameservers:  []string{"dns10.hichina.com", "dns9.hichina.com"},
		OwnershipIssues: []discovery.OwnershipIssue{discovery.IssueCrossAccountCDNOSS, discovery.IssueCrossAccountDNS},
		Origin:          discovery.OriginCDN,
		CertKnown:       true,
		CDNCert:         &discovery.CertInfo{ValidStartDate: now.Add(-24 * time.Hour), ValidEndDate: now.Add(12 * time.Hour)},
	}}}
	items := currentCertificates(snapshot, states)
	if len(items) != 1 {
		t.Fatal("historical DB resources leaked into cloud list")
	}
	item := items[0]
	if item.Bucket != "new-origin" || item.AccountName != "current-account" || item.DeployTarget != "cdn" || item.ExpiresAt != now.Add(12*time.Hour).Format(time.RFC3339) {
		t.Fatalf("DB cloud snapshot overrode current facts: %+v", item)
	}
	if item.Managed || item.RetryCount != 2 || item.Id != "live" {
		t.Fatal("local intent/state was lost")
	}
	if item.OssAccountName != "oss-account" || item.CdnAccountName != "current-account" || item.DnsAccountName != "dns-account" ||
		item.DnsZone != "example.com" || item.DnsStatus != "managed" ||
		!slices.Equal(item.DnsNameservers, []string{"dns10.hichina.com", "dns9.hichina.com"}) ||
		!slices.Equal(item.OwnershipIssues, []string{"cross_account_cdn_oss", "cross_account_dns"}) {
		t.Fatalf("ownership fields not mapped correctly: %+v", item)
	}
	if len(currentCertificates(discovery.Result{}, states)) != 0 {
		t.Fatal("empty cloud list fell back to DB")
	}
}
func TestCurrentCertificatePaginationOrder(t *testing.T) {
	now := time.Now()
	account := &ent.CloudAccount{Name: "account"}
	states := map[string]*ent.Domain{"a": {ID: "a"}, "b": {ID: "b"}, "c": {ID: "c"}}
	snapshot := discovery.Result{Domains: []discovery.DomainInfo{{Domain: "c", Account: account}, {Domain: "b", Account: account, OSSCert: &discovery.CertInfo{ValidEndDate: now}}, {Domain: "a", Account: account, OSSCert: &discovery.CertInfo{ValidEndDate: now}}}}
	items := currentCertificates(snapshot, states)
	if items[0].Id != "c" || items[1].Id != "a" || items[2].Id != "b" {
		t.Fatalf("unstable order: %v", items)
	}
	if snapshot.Domains[0].Domain != "c" || snapshot.Domains[1].Domain != "b" {
		t.Fatal("listing mutated shared cloud snapshot")
	}
}

func TestFilterCertificates(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	items := []*certshipv1.CertificateItem{
		{
			Id:              "1",
			Domain:          "enjoysee.com",
			Status:          "active",
			AccountName:     "阿里云 葛泽华",
			CdnAccountName:  "阿里云 葛泽华",
			DnsAccountName:  "阿里云 卧龙科技",
			DnsZone:         "enjoysee.com",
			Managed:         true,
			ExpiresAt:       now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
			OwnershipIssues: []string{"cross_account_dns"},
		},
		{
			Id:             "2",
			Domain:         "wolo.work",
			Status:         "active",
			AccountName:    "阿里云 卧龙科技",
			OssAccountName: "阿里云 卧龙科技",
			DnsAccountName: "阿里云 卧龙科技",
			DnsZone:        "wolo.work",
			Managed:        false,
			ExpiresAt:      now.Add(60 * 24 * time.Hour).Format(time.RFC3339),
		},
		{
			Id:              "3",
			Domain:          "sightup.cn",
			Status:          "pending",
			AccountName:     "阿里云 葛泽华",
			OssAccountName:  "阿里云 葛泽华",
			Managed:         true,
			BlockedReason:   "zone sightup.cn 不在已添加云账号下",
			OwnershipIssues: []string{"dns_account_missing"},
		},
	}

	issuesOnly := true
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{IssuesOnly: &issuesOnly}, now); len(got) != 2 {
		t.Fatalf("IssuesOnly failed: %+v", got)
	}

	acct := "阿里云 卧龙科技"
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{AccountName: &acct}, now); len(got) != 2 {
		t.Fatalf("AccountName filter should match involved dns/oss accounts: %+v", got)
	}

	days := int32(14)
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{ExpiringWithinDays: &days}, now); len(got) != 1 || got[0].Domain != "enjoysee.com" {
		t.Fatalf("ExpiringWithinDays should exclude unissued domains, got %+v", got)
	}

	managedFalse := false
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{Managed: &managedFalse}, now); len(got) != 1 || got[0].Domain != "wolo.work" {
		t.Fatalf("Managed filter failed: %+v", got)
	}

	statusPending := "pending"
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{Status: &statusPending}, now); len(got) != 1 || got[0].Domain != "sightup.cn" {
		t.Fatalf("Status filter failed: %+v", got)
	}

	blockedOnly := true
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{BlockedOnly: &blockedOnly}, now); len(got) != 1 || got[0].Domain != "sightup.cn" {
		t.Fatalf("BlockedOnly filter failed: %+v", got)
	}

	unissuedOnly := true
	if got := filterCertificates(items, &certshipv1.ListCertificatesRequest{UnissuedOnly: &unissuedOnly}, now); len(got) != 1 || got[0].Domain != "sightup.cn" {
		t.Fatalf("UnissuedOnly filter failed: %+v", got)
	}
}

func TestDiagnoseDNSOwnership(t *testing.T) {
	cross := diagnoseDNSOwnership(discovery.DomainInfo{
		Domain:          "enjoysee.com",
		Account:         &ent.CloudAccount{Name: "阿里云 葛泽华"},
		DNSAccount:      &ent.CloudAccount{Name: "阿里云 卧龙科技"},
		DNSZone:         "enjoysee.com",
		DNSStatus:       discovery.DNSStatusManaged,
		OwnershipIssues: []discovery.OwnershipIssue{discovery.IssueCrossAccountDNS},
	})
	if cross.Status != "warn" || cross.Code != "cross_account_dns" {
		t.Fatalf("cross_account_dns should be warn, got %+v", cross)
	}

	ext := diagnoseDNSOwnership(discovery.DomainInfo{
		Domain:         "wolodata.com",
		DNSZone:        "wolodata.com",
		DNSStatus:      discovery.DNSStatusExternalDNS,
		DNSNameservers: []string{"bethany.ns.cloudflare.com"},
	})
	if ext.Status != "error" || ext.Code != "dns_external" {
		t.Fatalf("external DNS should be error, got %+v", ext)
	}
}
