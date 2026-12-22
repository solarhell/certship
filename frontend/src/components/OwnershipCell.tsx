import { Space, Tag, Tooltip, Typography } from "antd";
import { WarningOutlined } from "@ant-design/icons";
import type { CertificateItem } from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";
import { formatDNSLabel, getIssueMeta } from "@/utils/ownership";

interface OwnershipCellProps {
  record: CertificateItem;
  compact?: boolean;
}

export default function OwnershipCell({ record, compact = false }: OwnershipCellProps) {
  const issues = record.ownershipIssues;
  const cdnName =
    record.cdnAccountName || (record.deployTarget === "cdn" ? record.accountName : "");
  const ossName = record.ossAccountName;
  const fcName = record.fcAccountName || (record.deployTarget === "fc" ? record.accountName : "");
  const dnsText = formatDNSLabel(record);

  const detailTooltip = (
    <div style={{ fontSize: 12, lineHeight: 1.7 }}>
      {record.deployTarget === "cdn" && (
        <div>
          <strong>CDN：</strong>
          {cdnName || "-"}
        </div>
      )}
      {fcName && (
        <div>
          <strong>FC：</strong>
          {fcName}
          {record.deployTarget === "fc" && record.region ? ` (${record.region})` : ""}
        </div>
      )}
      {(record.bucket || ossName) && (
        <div>
          <strong>OSS：</strong>
          {ossName || (record.bucket ? "未接入账号" : "-")}
          {record.bucket ? ` (${record.bucket})` : ""}
        </div>
      )}
      <div>
        <strong>DNS：</strong>
        {dnsText}
        {record.dnsZone ? ` (${record.dnsZone})` : ""}
      </div>
      {record.dnsNameservers.length > 0 && (
        <div>
          <strong>NS：</strong>
          {record.dnsNameservers.join(", ")}
        </div>
      )}
      {issues.length > 0 && (
        <div style={{ marginTop: 4, borderTop: "1px solid rgba(255,255,255,0.2)", paddingTop: 4 }}>
          {issues.map((code) => {
            const meta = getIssueMeta(code);
            return (
              <div key={code}>
                • {meta.label}：{meta.description}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  if (issues.length === 0) {
    const label = record.accountName || ossName || cdnName || fcName || dnsText || "-";
    return (
      <Tooltip title={detailTooltip}>
        <Tag style={{ margin: 0 }}>{label}</Tag>
      </Tooltip>
    );
  }

  return (
    <Tooltip title={detailTooltip}>
      <Space direction="vertical" size={2} style={{ width: "100%" }}>
        <Space size={4} wrap>
          {issues.map((code) => {
            const meta = getIssueMeta(code);
            return (
              <Tag
                key={code}
                color={meta.color}
                icon={meta.color === "warning" ? <WarningOutlined /> : undefined}
                style={{ margin: 0 }}
              >
                {meta.label}
              </Tag>
            );
          })}
        </Space>
        {!compact && (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {[
              cdnName ? `CDN:${cdnName}` : "",
              fcName ? `FC:${fcName}` : "",
              ossName || record.bucket ? `OSS:${ossName || "未接入"}` : "",
              `DNS:${dnsText}`,
            ]
              .filter(Boolean)
              .join(" / ")}
          </Typography.Text>
        )}
      </Space>
    </Tooltip>
  );
}
