package discovery_test

import (
	"slices"
	"testing"

	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/pkg/ent"
)

func ownershipAccounts() []*ent.CloudAccount {
	return []*ent.CloudAccount{
		account("acc-wolo", "阿里云 卧龙科技", "ak-wolo"),
		account("acc-geze", "阿里云 葛泽华", "ak-geze"),
	}
}

// ownership 是一个域名在 OSS / CDN / DNS 三个平面的期望归属与错配诊断。
type ownership struct {
	oss, cdn, dns string
	issues        []discovery.OwnershipIssue
	ossBucket     string
}

// checkOwnership 断言域名在 OSS / CDN / DNS 三个平面的账号归属、OSSBucket 与错配诊断。
func checkOwnership(t *testing.T, res discovery.Result, domain string, want ownership) {
	t.Helper()
	info, ok := res.Lookup(domain)
	if !ok {
		t.Fatalf("missing %s", domain)
	}
	if got := accountID(info.OSSAccount); got != want.oss {
		t.Fatalf("%s OSS account=%s, want %s", domain, got, want.oss)
	}
	if got := accountID(info.CDNAccount); got != want.cdn {
		t.Fatalf("%s CDN account=%s, want %s", domain, got, want.cdn)
	}
	if got := accountID(info.DNSAccount); got != want.dns {
		t.Fatalf("%s DNS account=%s, want %s", domain, got, want.dns)
	}
	if info.OSSBucket != want.ossBucket {
		t.Fatalf("%s OSSBucket=%q, want %q", domain, info.OSSBucket, want.ossBucket)
	}
	if !slices.Equal(info.OwnershipIssues, want.issues) {
		t.Fatalf("%s issues=%v, want %v", domain, info.OwnershipIssues, want.issues)
	}
}

func accountID(acc *ent.CloudAccount) string {
	if acc == nil {
		return ""
	}
	return acc.ID
}

func TestAlignedOwnershipHasNoIssues(t *testing.T) {
	t.Parallel()
	cloud := fakeCloud{
		accounts: map[string]fakeAccount{
			"ak-wolo": cloudAccount(
				withBuckets(bucket("b-oss", "a.wolo.work"), bucket("b-cdn", "b.wolo.work")),
				withCDN(cdnDomain("b.wolo.work", ossSource("b-cdn"), false)),
				withZones("wolo.work"),
			),
			"ak-geze": cloudAccount(),
		},
		dnsZones: map[string][]string{"wolo.work": {"dns10.hichina.com", "dns9.hichina.com"}},
	}
	res := cloud.run(t, ownershipAccounts())
	if !res.Complete() {
		t.Fatal("expected complete result")
	}
	for _, dom := range []string{"a.wolo.work", "b.wolo.work"} {
		info, ok := res.Lookup(dom)
		if !ok {
			t.Fatalf("missing domain %s", dom)
		}
		if info.DNSStatus != discovery.DNSStatusManaged || accountID(info.DNSAccount) != "acc-wolo" {
			t.Fatalf("%s unexpected DNS ownership: %+v", dom, info)
		}
		if !slices.Equal(info.DNSNameservers, []string{"dns10.hichina.com", "dns9.hichina.com"}) {
			t.Fatalf("%s nameservers=%v", dom, info.DNSNameservers)
		}
		if len(info.OwnershipIssues) != 0 {
			t.Fatalf("%s expected no issues, got %v", dom, info.OwnershipIssues)
		}
	}
}

func TestCrossAccountDNSAndCDNOSSMismatches(t *testing.T) {
	t.Parallel()
	cloud := fakeCloud{
		accounts: map[string]fakeAccount{
			"ak-geze": cloudAccount(
				withBuckets(bucket("jingshiai", "enjoysee.com"), bucket("yunheyangzhou", "yangzhou.enjoysee.com")),
				withCDN(
					cdnDomain("enjoysee.com", ossSource("jingshiai"), false),
					cdnDomain("both-split.wolo.work", ossSource("wolo-origin"), false),
					cdnDomain("cdn-only-split.wolo.work", ossSource("wolo-origin"), false),
				),
			),
			"ak-wolo": cloudAccount(
				withBuckets(bucket("wolo-origin", "both-split.wolo.work")),
				withZones("enjoysee.com", "wolo.work"),
			),
		},
		dnsZones: map[string][]string{
			"enjoysee.com": {"dns10.hichina.com"},
			"wolo.work":    {"dns10.hichina.com"},
		},
	}
	res := cloud.run(t, ownershipAccounts())

	crossDNS := []discovery.OwnershipIssue{discovery.IssueCrossAccountDNS}
	bothIssues := []discovery.OwnershipIssue{discovery.IssueCrossAccountCDNOSS, discovery.IssueCrossAccountDNS}
	checkOwnership(t, res, "enjoysee.com", ownership{oss: "acc-geze", cdn: "acc-geze", dns: "acc-wolo", issues: crossDNS, ossBucket: "jingshiai"})
	checkOwnership(t, res, "yangzhou.enjoysee.com", ownership{oss: "acc-geze", cdn: "", dns: "acc-wolo", issues: crossDNS, ossBucket: "yunheyangzhou"})
	checkOwnership(t, res, "both-split.wolo.work", ownership{oss: "acc-wolo", cdn: "acc-geze", dns: "acc-wolo", issues: bothIssues, ossBucket: "wolo-origin"})
	// 纯 CDN 域名从 bucket 归属反查回源 OSS 账号，但 OSSBucket 保持为空。
	checkOwnership(t, res, "cdn-only-split.wolo.work", ownership{oss: "acc-wolo", cdn: "acc-geze", dns: "acc-wolo", issues: bothIssues, ossBucket: ""})
}

func TestExternalUnmanagedAmbiguousAndMissingOSS(t *testing.T) {
	t.Parallel()
	cloud := fakeCloud{
		accounts: map[string]fakeAccount{
			"ak-geze": cloudAccount(
				withBuckets(bucket("wolodatacom", "wolodata.com"), bucket("sightupcn", "sightup.cn"), bucket("dup-bucket", "dup.example.org")),
				withCDN(cdnDomain("ext-cdn.sightup.cn", ossSource("missing-bucket"), false)),
				// wolodata.com 在 AliDNS 里是残留 zone；dup.example.org 同时存在于两个账号
				withZones("wolodata.com", "dup.example.org"),
			),
			"ak-wolo": cloudAccount(withZones("dup.example.org")),
		},
		dnsZones: map[string][]string{
			"wolodata.com":    {"ns1.cloudflare.com", "ns2.cloudflare.com"},
			"sightup.cn":      {"dns1.hichina.com"},
			"dup.example.org": {"dns1.hichina.com"},
		},
	}
	res := cloud.run(t, ownershipAccounts())

	woloData, _ := res.Lookup("wolodata.com")
	if woloData.DNSStatus != discovery.DNSStatusExternalDNS || woloData.DNSAccount != nil ||
		!slices.Equal(woloData.OwnershipIssues, []discovery.OwnershipIssue{discovery.IssueDNSExternal}) {
		t.Fatalf("wolodata.com unexpected external DNS state: %+v", woloData)
	}
	sightup, _ := res.Lookup("sightup.cn")
	if sightup.DNSStatus != discovery.DNSStatusUnmanagedAccount ||
		!slices.Equal(sightup.OwnershipIssues, []discovery.OwnershipIssue{discovery.IssueDNSAccountMissing}) {
		t.Fatalf("sightup.cn unexpected unmanaged state: %+v", sightup)
	}
	dup, _ := res.Lookup("dup.example.org")
	if dup.DNSStatus != discovery.DNSStatusAmbiguous ||
		!slices.Equal(dup.OwnershipIssues, []discovery.OwnershipIssue{discovery.IssueDNSAmbiguous}) {
		t.Fatalf("dup.example.org unexpected ambiguous state: %+v", dup)
	}
	extCDN, _ := res.Lookup("ext-cdn.sightup.cn")
	if !slices.Equal(extCDN.OwnershipIssues, []discovery.OwnershipIssue{discovery.IssueOSSAccountMissing, discovery.IssueDNSAccountMissing}) {
		t.Fatalf("ext-cdn.sightup.cn unexpected issues: %v", extCDN.OwnershipIssues)
	}
}

func TestPartialDNSListingFailureYieldsUnknown(t *testing.T) {
	t.Parallel()
	cloud := fakeCloud{
		accounts: map[string]fakeAccount{
			"ak-wolo": cloudAccount(withBuckets(bucket("bucket-a", "a.example.com"))),
			"ak-geze": cloudAccount(failZones),
		},
		dnsZones: map[string][]string{"example.com": {"dns1.hichina.com"}},
	}
	res := cloud.run(t, ownershipAccounts())
	if !res.Complete() {
		t.Fatalf("partial DNS failure must not mark OSS/CDN inventory incomplete: %+v", res)
	}
	info, _ := res.Lookup("a.example.com")
	if info.DNSStatus != discovery.DNSStatusUnknown ||
		!slices.Equal(info.OwnershipIssues, []discovery.OwnershipIssue{discovery.IssueDNSUnknown}) {
		t.Fatalf("expected unknown DNS status on partial list failure, got %+v", info)
	}
}
