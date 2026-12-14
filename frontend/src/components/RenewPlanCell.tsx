import { Space, Tag, Tooltip, Typography } from "antd";
import dayjs from "dayjs";
import type { CertificateItem } from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";
import { renewBasisMeta, renewDueWithin } from "@/utils/renewal";

/** 证书的计划续期时间与依据；悬停显示 ARI 窗口、CA 说明与最近一次 ARI 查询错误。 */
export default function RenewPlanCell({ record }: { record: CertificateItem }) {
  if (!record.managed) {
    return <Typography.Text type="secondary">暂停托管</Typography.Text>;
  }
  if (!record.renewAt) return "-";
  const meta = renewBasisMeta[record.renewBasis];
  const due = renewDueWithin(record.renewAt, 0);
  const details = [
    meta?.hint,
    record.ariWindowStart &&
      `ARI 窗口：${dayjs(record.ariWindowStart).format("MM-DD HH:mm")} ~ ${dayjs(record.ariWindowEnd).format("MM-DD HH:mm")}`,
    record.ariCheckedAt && `ARI 更新于 ${dayjs(record.ariCheckedAt).format("MM-DD HH:mm")}`,
    record.ariError && `ARI 查询失败：${record.ariError}`,
  ].filter(Boolean);
  return (
    <Tooltip
      title={
        <div>
          {details.map((line) => (
            <div key={line as string}>{line}</div>
          ))}
          {record.ariExplanationUrl && (
            <a href={record.ariExplanationUrl} target="_blank" rel="noreferrer">
              CA 说明
            </a>
          )}
        </div>
      }
    >
      <Space size={4}>
        <span>{due ? "待续期" : dayjs(record.renewAt).format("YYYY-MM-DD")}</span>
        <Tag color={record.ariExplanationUrl ? "warning" : (meta?.color ?? "default")}>
          {meta?.text ?? record.renewBasis}
        </Tag>
      </Space>
    </Tooltip>
  );
}
