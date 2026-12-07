package discovery

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/alidns"
	cdn "github.com/solarhell/certship/internal/cdn"
	"github.com/solarhell/certship/internal/oss"
	"github.com/solarhell/certship/pkg/ent"
	"go.uber.org/zap"
)

func TestOwnershipDiscoveryAndMismatches(t *testing.T) {
	wolo := &ent.CloudAccount{ID: "acc-wolo", Name: "阿里云 卧龙科技", AccessKeyID: "ak-wolo"}
	geze := &ent.CloudAccount{ID: "acc-geze", Name: "阿里云 葛泽华", AccessKeyID: "ak-geze"}
	accounts := []*ent.CloudAccount{wolo, geze}

	t.Run("aligned OSS and CDN+OSS domains have no issues", func(t *testing.T) {
		src := sources{
			scanOSS: func(_ context.Context, acc *ent.CloudAccount) (oss.ScanResult, error) {
				if acc.ID != wolo.ID {
					return oss.ScanResult{}, nil
				}
				return oss.ScanResult{
					Buckets:        []string{"b-oss", "b-cdn"},
					CoveredBuckets: []string{"b-oss", "b-cdn"},
					Domains: []oss.DomainInfo{
						{Domain: "a.wolo.work", Bucket: "b-oss", Account: acc, CertKnown: true},
						{Domain: "b.wolo.work", Bucket: "b-cdn", Account: acc, CertKnown: true},
					},
				}, nil
			},
			listCDN: func(ak, _ string) ([]cdn.DomainInfo, error) {
				if ak != wolo.AccessKeyID {
					return nil, nil
				}
				return []cdn.DomainInfo{{Domain: "b.wolo.work", SourceBucket: "b-cdn"}}, nil
			},
			describeCert: func(string, string, string) (*cdn.CertInfo, error) { return nil, nil },
			listDNSZones: func(_ context.Context, acc *ent.CloudAccount) ([]string, error) {
				if acc.ID == wolo.ID {
					return []string{"wolo.work"}, nil
				}
				return nil, nil
			},
			inspectZone: func(context.Context, string) (alidns.ZoneInfo, error) {
				return alidns.ZoneInfo{Zone: "wolo.work", AliyunNS: true, Nameservers: []string{"dns10.hichina.com", "dns9.hichina.com"}}, nil
			},
		}

		res := run(context.Background(), zap.NewNop(), accounts, src)
		if !res.Complete() {
			t.Fatal("expected complete result")
		}
		for _, dom := range []string{"a.wolo.work", "b.wolo.work"} {
			info, ok := res.Lookup(dom)
			if !ok {
				t.Fatalf("missing domain %s", dom)
			}
			if info.DNSStatus != DNSStatusManaged || info.DNSAccount == nil || info.DNSAccount.ID != wolo.ID {
				t.Fatalf("%s unexpected DNS ownership: %+v", dom, info)
			}
			if len(info.OwnershipIssues) != 0 {
				t.Fatalf("%s expected no issues, got %v", dom, info.OwnershipIssues)
			}
		}
	})

	t.Run("cross account DNS and CDN-OSS mismatches", func(t *testing.T) {
		src := sources{
			scanOSS: func(_ context.Context, acc *ent.CloudAccount) (oss.ScanResult, error) {
				switch acc.ID {
				case geze.ID:
					return oss.ScanResult{
						Buckets:        []string{"jingshiai", "yunheyangzhou"},
						CoveredBuckets: []string{"jingshiai", "yunheyangzhou"},
						Domains: []oss.DomainInfo{
							{Domain: "enjoysee.com", Bucket: "jingshiai", Account: acc, CertKnown: true},
							{Domain: "yangzhou.enjoysee.com", Bucket: "yunheyangzhou", Account: acc, CertKnown: true},
						},
					}, nil
				case wolo.ID:
					return oss.ScanResult{
						Buckets:        []string{"wolo-origin"},
						CoveredBuckets: []string{"wolo-origin"},
						Domains: []oss.DomainInfo{
							{Domain: "both-split.wolo.work", Bucket: "wolo-origin", Account: acc, CertKnown: true},
						},
					}, nil
				default:
					return oss.ScanResult{}, nil
				}
			},
			listCDN: func(ak, _ string) ([]cdn.DomainInfo, error) {
				if ak != geze.AccessKeyID {
					return nil, nil
				}
				return []cdn.DomainInfo{
					{Domain: "enjoysee.com", SourceBucket: "jingshiai"},
					{Domain: "both-split.wolo.work", SourceBucket: "wolo-origin"},
					{Domain: "cdn-only-split.wolo.work", SourceBucket: "wolo-origin"},
				}, nil
			},
			describeCert: func(string, string, string) (*cdn.CertInfo, error) {
				return &cdn.CertInfo{ValidEndDate: time.Now().Add(30 * 24 * time.Hour)}, nil
			},
			listDNSZones: func(_ context.Context, acc *ent.CloudAccount) ([]string, error) {
				if acc.ID == wolo.ID {
					return []string{"enjoysee.com", "wolo.work"}, nil
				}
				return nil, nil
			},
			inspectZone: func(_ context.Context, domain string) (alidns.ZoneInfo, error) {
				if domain == "enjoysee.com" || domain == "yangzhou.enjoysee.com" {
					return alidns.ZoneInfo{Zone: "enjoysee.com", AliyunNS: true, Nameservers: []string{"dns10.hichina.com"}}, nil
				}
				return alidns.ZoneInfo{Zone: "wolo.work", AliyunNS: true, Nameservers: []string{"dns10.hichina.com"}}, nil
			},
		}

		res := run(context.Background(), zap.NewNop(), accounts, src)

		check := func(domain string, wantOSS, wantCDN, wantDNS string, wantIssues []OwnershipIssue, wantOSSBucket string) {
			t.Helper()
			info, ok := res.Lookup(domain)
			if !ok {
				t.Fatalf("missing %s", domain)
			}
			gotOSS, gotCDN, gotDNS := "", "", ""
			if info.OSSAccount != nil {
				gotOSS = info.OSSAccount.ID
			}
			if info.CDNAccount != nil {
				gotCDN = info.CDNAccount.ID
			}
			if info.DNSAccount != nil {
				gotDNS = info.DNSAccount.ID
			}
			if gotOSS != wantOSS || gotCDN != wantCDN || gotDNS != wantDNS {
				t.Fatalf("%s accounts=(oss:%s cdn:%s dns:%s), want (%s %s %s)", domain, gotOSS, gotCDN, gotDNS, wantOSS, wantCDN, wantDNS)
			}
			if info.OSSBucket != wantOSSBucket {
				t.Fatalf("%s OSSBucket=%q, want %q", domain, info.OSSBucket, wantOSSBucket)
			}
			if !slices.Equal(info.OwnershipIssues, wantIssues) {
				t.Fatalf("%s issues=%v, want %v", domain, info.OwnershipIssues, wantIssues)
			}
		}

		check("enjoysee.com", geze.ID, geze.ID, wolo.ID, []OwnershipIssue{IssueCrossAccountDNS}, "jingshiai")
		check("yangzhou.enjoysee.com", geze.ID, "", wolo.ID, []OwnershipIssue{IssueCrossAccountDNS}, "yunheyangzhou")
		check("both-split.wolo.work", wolo.ID, geze.ID, wolo.ID, []OwnershipIssue{IssueCrossAccountCDNOSS, IssueCrossAccountDNS}, "wolo-origin")
		// Pure CDN domain resolves origin OSSAccount from bucketOwners while keeping OSSBucket empty.
		check("cdn-only-split.wolo.work", wolo.ID, geze.ID, wolo.ID, []OwnershipIssue{IssueCrossAccountCDNOSS, IssueCrossAccountDNS}, "")
	})

	t.Run("external DNS ignores stale AliDNS zone and detects unmanaged/ambiguous/missing-oss", func(t *testing.T) {
		src := sources{
			scanOSS: func(_ context.Context, acc *ent.CloudAccount) (oss.ScanResult, error) {
				if acc.ID != geze.ID {
					return oss.ScanResult{}, nil
				}
				return oss.ScanResult{
					Buckets:        []string{"wolodatacom", "sightupcn", "dup"},
					CoveredBuckets: []string{"wolodatacom", "sightupcn", "dup"},
					Domains: []oss.DomainInfo{
						{Domain: "wolodata.com", Bucket: "wolodatacom", Account: acc, CertKnown: true},
						{Domain: "sightup.cn", Bucket: "sightupcn", Account: acc, CertKnown: true},
						{Domain: "dup.example.org", Bucket: "dup", Account: acc, CertKnown: true},
					},
				}, nil
			},
			listCDN: func(ak, _ string) ([]cdn.DomainInfo, error) {
				if ak != geze.AccessKeyID {
					return nil, nil
				}
				return []cdn.DomainInfo{{Domain: "ext-cdn.sightup.cn", SourceBucket: "missing-bucket"}}, nil
			},
			describeCert: func(string, string, string) (*cdn.CertInfo, error) { return nil, nil },
			listDNSZones: func(_ context.Context, acc *ent.CloudAccount) ([]string, error) {
				if acc.ID == geze.ID {
					// wolodata.com exists as a stale zone in AliDNS, dup.example.org exists in both accounts
					return []string{"wolodata.com", "dup.example.org"}, nil
				}
				return []string{"dup.example.org"}, nil
			},
			inspectZone: func(_ context.Context, domain string) (alidns.ZoneInfo, error) {
				switch domain {
				case "wolodata.com":
					return alidns.ZoneInfo{Zone: "wolodata.com", AliyunNS: false, Nameservers: []string{"ns1.cloudflare.com", "ns2.cloudflare.com"}}, nil
				case "sightup.cn", "ext-cdn.sightup.cn":
					return alidns.ZoneInfo{Zone: "sightup.cn", AliyunNS: true, Nameservers: []string{"dns1.hichina.com"}}, nil
				default:
					return alidns.ZoneInfo{Zone: "dup.example.org", AliyunNS: true, Nameservers: []string{"dns1.hichina.com"}}, nil
				}
			},
		}

		res := run(context.Background(), zap.NewNop(), accounts, src)

		woloData, _ := res.Lookup("wolodata.com")
		if woloData.DNSStatus != DNSStatusExternalDNS || woloData.DNSAccount != nil || !slices.Equal(woloData.OwnershipIssues, []OwnershipIssue{IssueDNSExternal}) {
			t.Fatalf("wolodata.com unexpected external DNS state: %+v", woloData)
		}

		sightup, _ := res.Lookup("sightup.cn")
		if sightup.DNSStatus != DNSStatusUnmanagedAccount || !slices.Equal(sightup.OwnershipIssues, []OwnershipIssue{IssueDNSAccountMissing}) {
			t.Fatalf("sightup.cn unexpected unmanaged state: %+v", sightup)
		}

		dup, _ := res.Lookup("dup.example.org")
		if dup.DNSStatus != DNSStatusAmbiguous || !slices.Equal(dup.OwnershipIssues, []OwnershipIssue{IssueDNSAmbiguous}) {
			t.Fatalf("dup.example.org unexpected ambiguous state: %+v", dup)
		}

		extCDN, _ := res.Lookup("ext-cdn.sightup.cn")
		if !slices.Equal(extCDN.OwnershipIssues, []OwnershipIssue{IssueOSSAccountMissing, IssueDNSAccountMissing}) {
			t.Fatalf("ext-cdn.sightup.cn unexpected issues: %v", extCDN.OwnershipIssues)
		}
	})

	t.Run("partial AliDNS listing failure yields unknown rather than unmanaged and keeps Result.Complete true", func(t *testing.T) {
		src := sources{
			scanOSS: func(_ context.Context, acc *ent.CloudAccount) (oss.ScanResult, error) {
				if acc.ID != wolo.ID {
					return oss.ScanResult{}, nil
				}
				return oss.ScanResult{
					Buckets:        []string{"b"},
					CoveredBuckets: []string{"b"},
					Domains:        []oss.DomainInfo{{Domain: "a.example.com", Bucket: "b", Account: acc, CertKnown: true}},
				}, nil
			},
			listCDN:      func(string, string) ([]cdn.DomainInfo, error) { return nil, nil },
			describeCert: func(string, string, string) (*cdn.CertInfo, error) { return nil, nil },
			listDNSZones: func(_ context.Context, acc *ent.CloudAccount) ([]string, error) {
				if acc.ID == geze.ID {
					return nil, errors.New("alidns throttled")
				}
				return []string{}, nil
			},
			inspectZone: func(context.Context, string) (alidns.ZoneInfo, error) {
				return alidns.ZoneInfo{Zone: "example.com", AliyunNS: true, Nameservers: []string{"dns1.hichina.com"}}, nil
			},
		}

		res := run(context.Background(), zap.NewNop(), accounts, src)
		if !res.Complete() {
			t.Fatal("partial DNS failure must not mark OSS/CDN inventory incomplete")
		}
		info, _ := res.Lookup("a.example.com")
		if info.DNSStatus != DNSStatusUnknown || !slices.Equal(info.OwnershipIssues, []OwnershipIssue{IssueDNSUnknown}) {
			t.Fatalf("expected unknown DNS status on partial list failure, got %+v", info)
		}
	})
}
