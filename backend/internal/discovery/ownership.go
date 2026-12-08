package discovery

import (
	"github.com/solarhell/certship/pkg/ent"
)

// DNSStatus 描述域名权威 DNS 在已接入阿里云账号体系中的托管状态。
type DNSStatus string

const (
	DNSStatusManaged          DNSStatus = "managed"
	DNSStatusExternalDNS      DNSStatus = "external_dns"
	DNSStatusUnmanagedAccount DNSStatus = "unmanaged_account"
	DNSStatusAmbiguous        DNSStatus = "ambiguous"
	DNSStatusUnknown          DNSStatus = "unknown"
)

// OwnershipIssue 描述域名在 OSS / CDN / DNS 三个平面之间的账号错配或归属异常。
type OwnershipIssue string

const (
	IssueCrossAccountDNS    OwnershipIssue = "cross_account_dns"
	IssueCrossAccountCDNOSS OwnershipIssue = "cross_account_cdn_oss"
	IssueDNSExternal        OwnershipIssue = "dns_external"
	IssueDNSAccountMissing  OwnershipIssue = "dns_account_missing"
	IssueDNSAmbiguous       OwnershipIssue = "dns_ambiguous"
	IssueDNSUnknown         OwnershipIssue = "dns_unknown"
	IssueOSSAccountMissing  OwnershipIssue = "oss_account_missing"
)

// computeOwnershipIssues 基于三平面实测归属计算结构化错配列表（顺序固定、无重复）。
func computeOwnershipIssues(info DomainInfo, ossComplete bool) []OwnershipIssue {
	var issues []OwnershipIssue

	if info.CDNAccount != nil && info.OSSAccount != nil && !sameAccount(info.CDNAccount, info.OSSAccount) {
		issues = append(issues, IssueCrossAccountCDNOSS)
	}
	if info.DeployTarget() == DeployTargetCDN && info.Bucket != "" && info.OSSAccount == nil && ossComplete {
		issues = append(issues, IssueOSSAccountMissing)
	}

	switch info.DNSStatus {
	case DNSStatusManaged:
		if info.DNSAccount != nil && info.Account != nil && !sameAccount(info.DNSAccount, info.Account) {
			issues = append(issues, IssueCrossAccountDNS)
		}
	case DNSStatusExternalDNS:
		issues = append(issues, IssueDNSExternal)
	case DNSStatusUnmanagedAccount:
		issues = append(issues, IssueDNSAccountMissing)
	case DNSStatusAmbiguous:
		issues = append(issues, IssueDNSAmbiguous)
	case DNSStatusUnknown:
		issues = append(issues, IssueDNSUnknown)
	default:
		// 未探测 DNS(状态为空)时不产生 DNS 相关诊断
	}

	return issues
}

func sameAccount(a, b *ent.CloudAccount) bool {
	if a == nil || b == nil {
		return false
	}
	if a.ID != "" && b.ID != "" {
		return a.ID == b.ID
	}
	return a.Name == b.Name
}
