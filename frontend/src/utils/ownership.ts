import type { CertificateItem } from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";

export type OwnershipFilter = "aligned" | "mismatch" | "cross_account" | "dns_unmanaged";

export interface IssueMeta {
  label: string;
  description: string;
  color: "warning" | "error";
  kind: "cross_account" | "dns_problem" | "oss_missing";
}

export const OWNERSHIP_ISSUE_META: Record<string, IssueMeta> = {
  cross_account_dns: {
    label: "跨账号 DNS",
    description: "部署账号（OSS/CDN/FC）与权威 DNS 所在云账号不一致",
    color: "warning",
    kind: "cross_account",
  },
  cross_account_cdn_oss: {
    label: "跨账号 CDN/OSS",
    description: "CDN 加速域名所在账号与回源 OSS Bucket 所在账号不一致",
    color: "warning",
    kind: "cross_account",
  },
  dns_external: {
    label: "DNS 非阿里云",
    description: "公网权威 NS 未指向阿里云 DNS（例如 Cloudflare），无法通过 AliDNS 自动签发",
    color: "error",
    kind: "dns_problem",
  },
  dns_account_missing: {
    label: "DNS 账号未接入",
    description: "权威 NS 指向阿里云 DNS，但对应 zone 不在已接入的任何云账号下",
    color: "error",
    kind: "dns_problem",
  },
  dns_ambiguous: {
    label: "DNS 多账号冲突",
    description: "同一个 DNS zone 在多个已接入阿里云账号下同时存在",
    color: "error",
    kind: "dns_problem",
  },
  dns_unknown: {
    label: "DNS 探测失败",
    description: "本轮未能完整确认域名权威 NS 或 AliDNS 归属",
    color: "warning",
    kind: "dns_problem",
  },
  oss_account_missing: {
    label: "OSS 账号未接入",
    description: "CDN 回源 Bucket 不在已接入的任何云账号下",
    color: "error",
    kind: "oss_missing",
  },
};

export const DNS_STATUS_LABELS: Record<string, string> = {
  managed: "已接入阿里云",
  external_dns: "外部 DNS",
  unmanaged_account: "未接入账号",
  ambiguous: "多账号冲突",
  unknown: "探测失败",
};

export function getIssueMeta(code: string): IssueMeta {
  return (
    OWNERSHIP_ISSUE_META[code] ?? {
      label: code,
      description: code,
      color: "warning",
      kind: "cross_account",
    }
  );
}

export function hasOwnershipMismatch(cert: CertificateItem): boolean {
  return cert.ownershipIssues.length > 0;
}

export function isCrossAccountMismatch(cert: CertificateItem): boolean {
  return cert.ownershipIssues.some(
    (code) => code === "cross_account_dns" || code === "cross_account_cdn_oss",
  );
}

export function isDNSProblem(cert: CertificateItem): boolean {
  return cert.ownershipIssues.some((code) => getIssueMeta(code).kind === "dns_problem");
}

export function getInvolvedAccounts(cert: CertificateItem): string[] {
  const names = [
    cert.accountName,
    cert.ossAccountName,
    cert.cdnAccountName,
    cert.fcAccountName,
    cert.dnsAccountName,
  ].filter(Boolean);
  return Array.from(new Set(names));
}

export function matchesOwnershipFilter(
  cert: CertificateItem,
  filter: OwnershipFilter | null,
): boolean {
  if (!filter) return true;
  switch (filter) {
    case "aligned":
      return !hasOwnershipMismatch(cert);
    case "mismatch":
      return hasOwnershipMismatch(cert);
    case "cross_account":
      return isCrossAccountMismatch(cert);
    case "dns_unmanaged":
      return isDNSProblem(cert);
  }
}

export function formatDNSLabel(cert: CertificateItem): string {
  if (cert.dnsAccountName) return cert.dnsAccountName;
  return DNS_STATUS_LABELS[cert.dnsStatus] ?? (cert.dnsStatus || "未知");
}
