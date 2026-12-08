package discovery_test

import (
	"testing"

	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/pkg/ent"
)

// singleAccount 返回只有账号 a 的假云。
func singleAccount(opts ...func(*fakeAccount)) fakeCloud {
	return fakeCloud{accounts: map[string]fakeAccount{"a": cloudAccount(opts...)}, dnsZones: nil}
}

func accountsA() []*ent.CloudAccount { return []*ent.CloudAccount{account("a", "a", "a")} }

func TestEmptyInventoryContainsNoDeletedResources(t *testing.T) {
	t.Parallel()
	result := singleAccount().run(t, accountsA())
	if !result.Complete() || result.Coverage.IsEmpty() || len(result.Domains) != 0 {
		t.Fatalf("empty successful inventory: %+v", result)
	}
	if _, ok := result.Lookup("deleted.example.com"); ok {
		t.Fatal("deleted resource survived fresh inventory")
	}
}

func TestEmptyEnabledAccountList(t *testing.T) {
	t.Parallel()
	if r := singleAccount().run(t, nil); !r.Complete() || len(r.Domains) != 0 {
		t.Fatal("disabled accounts must produce an empty resource list")
	}
}

func TestListingFailureIsUnknownNotEmpty(t *testing.T) {
	t.Parallel()
	if result := singleAccount(failBucketList).run(t, accountsA()); result.Complete() {
		t.Fatal("failed listing reported as complete empty inventory")
	}
}

func TestFailedBucketQueryIsIncomplete(t *testing.T) {
	t.Parallel()
	private := fakeBucket{name: "private", cnameFails: true, domains: nil}
	if result := singleAccount(withBuckets(private)).run(t, accountsA()); result.Complete() {
		t.Fatal("CNAME failure was silently omitted")
	}
}

func TestUnavailableCDNDoesNotDowngradeToOSS(t *testing.T) {
	t.Parallel()
	result := singleAccount(withBuckets(bucket("live", "test.example.com")), failCDN).run(t, accountsA())
	info, ok := result.Lookup("test.example.com")
	if !ok || result.Deployable(info) || result.Complete() {
		t.Fatal("partial scan incorrectly authorized OSS deployment")
	}
}

func TestCertificateLookupFailureIsNotAbsentCertificate(t *testing.T) {
	t.Parallel()
	cloud := singleAccount(withCDN(cdnDomain("test.example.com", "origin.example.com", true)), withCert(certQueryFails))
	result := cloud.run(t, accountsA())
	info, ok := result.Lookup("test.example.com")
	if !ok || info.CertKnown || result.Complete() {
		t.Fatal("certificate read failure was interpreted as missing certificate")
	}
}

func TestConfirmedMissingCertificateIsKnown(t *testing.T) {
	t.Parallel()
	cloud := singleAccount(withCDN(cdnDomain("test.example.com", "origin.example.com", true)), withCert(certNone))
	result := cloud.run(t, accountsA())
	info, ok := result.Lookup("test.example.com")
	if !ok || !info.CertKnown || info.CloudCert() != nil || !result.Complete() {
		t.Fatalf("confirmed missing certificate must be known and absent: %+v", info)
	}
}

func TestCrossAccountCDNWinsRegardlessOfScanOrder(t *testing.T) {
	t.Parallel()
	cloud := fakeCloud{accounts: map[string]fakeAccount{
		"a": cloudAccount(withBuckets(bucket("origin", "test.example.com"))),
		"b": cloudAccount(withCDN(cdnDomain("test.example.com", ossSource("origin"), true)), withCert(certValid)),
	}, dnsZones: nil}
	for _, order := range []string{"ab", "ba"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			byKey := map[byte]*ent.CloudAccount{'a': account("a", "a", "a"), 'b': account("b", "b", "b")}
			result := cloud.run(t, []*ent.CloudAccount{byKey[order[0]], byKey[order[1]]})
			info, ok := result.Lookup("test.example.com")
			if !ok || !result.Complete() || info.Account.ID != "b" || info.OSSAccount.ID != "a" || info.OSSBucket != "origin" ||
				info.Origin != discovery.OriginBoth || info.DeployTarget() != discovery.DeployTargetCDN || info.CloudCert() == nil {
				t.Fatalf("wrong deployment ownership: %+v", info)
			}
		})
	}
}
