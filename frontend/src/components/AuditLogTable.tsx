import { useEffect, useState } from "react";
import {
  App,
  Button,
  Descriptions,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from "antd";
import { EyeOutlined, ReloadOutlined, SearchOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  AuditLogService,
  ListAuditLogsRequestSchema,
  type AuditLogItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/audit_log_pb";
import type { ApiKeyItem } from "@buf/certship_api.bufbuild_es/certship/v1/api_key_pb";
import { transport } from "@/api/transport";
import { formatError } from "@/utils/error";

const { Text } = Typography;

interface AuditLogTableProps {
  apiKeyId?: string;
  apiKeys?: ApiKeyItem[];
}

function formatSummaryJson(raw: string): string {
  if (!raw) return "{}";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function AuditLogTable({ apiKeyId, apiKeys }: AuditLogTableProps) {
  const { message } = App.useApp();
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [hasMore, setHasMore] = useState(false);
  const [totalCount, setTotalCount] = useState<bigint>(BigInt(0));

  const [actorType, setActorType] = useState<string | undefined>(undefined);
  const [selectedKeyId, setSelectedKeyId] = useState<string | undefined>(apiKeyId);
  const [writesOnly, setWritesOnly] = useState(false);
  const [failuresOnly, setFailuresOnly] = useState(false);
  const [resourceQuery, setResourceQuery] = useState("");
  const [detailItem, setDetailItem] = useState<AuditLogItem | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const effectiveKeyId = apiKeyId ?? selectedKeyId;

  useEffect(() => {
    let active = true;
    const client = createClient(AuditLogService, transport);
    client
      .listAuditLogs(
        create(ListAuditLogsRequestSchema, {
          limit: BigInt(50),
          ...(actorType && !effectiveKeyId ? { actorType } : {}),
          ...(effectiveKeyId ? { apiKeyId: effectiveKeyId } : {}),
          ...(writesOnly ? { writesOnly: true } : {}),
          ...(failuresOnly ? { failuresOnly: true } : {}),
          ...(resourceQuery.trim() ? { resource: resourceQuery.trim() } : {}),
        }),
      )
      .then((res) => {
        if (!active) return;
        setLogs([...res.logs]);
        setNextCursor(res.nextCursor);
        setHasMore(res.hasMore);
        setTotalCount(res.totalCount);
      })
      .catch((err) => {
        if (active) message.error(`加载活动日志失败: ${formatError(err)}`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [actorType, effectiveKeyId, writesOnly, failuresOnly, resourceQuery, refreshTick, message]);

  const handleRefresh = () => {
    setLoading(true);
    setRefreshTick((n) => n + 1);
  };

  const handleLoadMore = () => {
    if (!nextCursor) return;
    setLoading(true);
    const client = createClient(AuditLogService, transport);
    client
      .listAuditLogs(
        create(ListAuditLogsRequestSchema, {
          limit: BigInt(50),
          cursor: nextCursor,
          ...(actorType && !effectiveKeyId ? { actorType } : {}),
          ...(effectiveKeyId ? { apiKeyId: effectiveKeyId } : {}),
          ...(writesOnly ? { writesOnly: true } : {}),
          ...(failuresOnly ? { failuresOnly: true } : {}),
          ...(resourceQuery.trim() ? { resource: resourceQuery.trim() } : {}),
        }),
      )
      .then((res) => {
        setLogs((prev) => [...prev, ...res.logs]);
        setNextCursor(res.nextCursor);
        setHasMore(res.hasMore);
        setTotalCount(res.totalCount);
      })
      .catch((err) => message.error(`加载更多日志失败: ${formatError(err)}`))
      .finally(() => setLoading(false));
  };

  const columns: ColumnsType<AuditLogItem> = [
    {
      title: "时间",
      dataIndex: "createdAt",
      width: 155,
      render: (v: string) => dayjs(v).format("YYYY-MM-DD HH:mm:ss"),
    },
    {
      title: "调用方",
      width: 180,
      render: (_: unknown, r: AuditLogItem) => (
        <Space size={4} wrap>
          <Tag color={r.actorType === "api_key" ? "purple" : "blue"}>
            {r.actorType === "api_key" ? "API Key" : "管理员"}
          </Tag>
          <span>{r.actorName}</span>
          {r.keyPrefix && (
            <Text type="secondary" style={{ fontSize: 12 }}>
              ({r.keyPrefix}...)
            </Text>
          )}
        </Space>
      ),
    },
    {
      title: "动作",
      width: 210,
      render: (_: unknown, r: AuditLogItem) => (
        <Space size={6}>
          <Tag color={r.isWrite ? "orange" : "default"}>{r.isWrite ? "写" : "读"}</Tag>
          <Tooltip title={r.method}>
            <Text code style={{ fontSize: 12 }}>
              {r.action}
            </Text>
          </Tooltip>
        </Space>
      ),
    },
    {
      title: "目标资源",
      dataIndex: "resource",
      width: 190,
      ellipsis: true,
      render: (v: string) => v || <Text type="secondary">-</Text>,
    },
    {
      title: "原因 / 备注",
      dataIndex: "reason",
      width: 180,
      ellipsis: true,
      render: (v: string) => v || <Text type="secondary">-</Text>,
    },
    {
      title: "结果",
      width: 120,
      render: (_: unknown, r: AuditLogItem) =>
        r.statusCode === "ok" ? (
          <Tag color="success">ok</Tag>
        ) : (
          <Tooltip title={r.errorMessage}>
            <Tag color="error">{r.statusCode}</Tag>
          </Tooltip>
        ),
    },
    {
      title: "耗时",
      dataIndex: "durationMs",
      width: 80,
      align: "right",
      render: (v: bigint) => `${v.toString()} ms`,
    },
    {
      title: "来源 IP",
      dataIndex: "clientIp",
      width: 130,
      ellipsis: true,
      render: (v: string) => v || "-",
    },
    {
      title: "详情",
      width: 70,
      align: "center",
      render: (_: unknown, r: AuditLogItem) => (
        <a onClick={() => setDetailItem(r)}>
          <EyeOutlined />
        </a>
      ),
    },
  ];

  return (
    <>
      <Space style={{ marginBottom: 16 }} wrap>
        {!apiKeyId && (
          <>
            <Select
              placeholder="调用方类型"
              allowClear
              value={actorType}
              onChange={(v) => {
                setLoading(true);
                setActorType(v);
              }}
              style={{ width: 130 }}
              options={[
                { value: "api_key", label: "API Key" },
                { value: "user", label: "网页管理员" },
              ]}
            />
            {apiKeys && (
              <Select
                placeholder="筛选 API Key"
                allowClear
                value={selectedKeyId}
                onChange={(v) => {
                  setLoading(true);
                  setSelectedKeyId(v);
                }}
                style={{ width: 200 }}
                options={apiKeys.map((k) => ({
                  value: k.id,
                  label: `${k.name} (${k.keyPrefix}...)`,
                }))}
              />
            )}
          </>
        )}
        <Input
          prefix={<SearchOutlined />}
          placeholder="目标域名 / ID"
          allowClear
          value={resourceQuery}
          onChange={(e) => {
            setLoading(true);
            setResourceQuery(e.target.value);
          }}
          style={{ width: 180 }}
        />
        <Space size={6}>
          <span>仅写操作</span>
          <Switch
            size="small"
            checked={writesOnly}
            onChange={(v) => {
              setLoading(true);
              setWritesOnly(v);
            }}
          />
        </Space>
        <Space size={6}>
          <span>仅失败</span>
          <Switch
            size="small"
            checked={failuresOnly}
            onChange={(v) => {
              setLoading(true);
              setFailuresOnly(v);
            }}
          />
        </Space>
        <Button icon={<ReloadOutlined />} onClick={handleRefresh}>
          刷新
        </Button>
      </Space>

      <Table<AuditLogItem>
        rowKey="id"
        columns={columns}
        dataSource={logs}
        loading={loading}
        pagination={false}
        size="middle"
        scroll={{ x: 1180 }}
      />

      <div
        style={{
          marginTop: 12,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <Text type="secondary">
          已加载 {logs.length} 条（筛选总数 {totalCount.toString()} 条）
        </Text>
        {hasMore && (
          <Button onClick={handleLoadMore} loading={loading}>
            加载更多
          </Button>
        )}
      </div>

      <Modal
        title={`活动详情 - ${detailItem?.action ?? ""}`}
        open={!!detailItem}
        onCancel={() => setDetailItem(null)}
        footer={null}
        width={680}
      >
        {detailItem && (
          <Descriptions column={1} bordered size="small" style={{ marginTop: 12 }}>
            <Descriptions.Item label="时间">
              {dayjs(detailItem.createdAt).format("YYYY-MM-DD HH:mm:ss")}
            </Descriptions.Item>
            <Descriptions.Item label="调用方">
              {detailItem.actorType} / {detailItem.actorName} ({detailItem.actorId})
            </Descriptions.Item>
            <Descriptions.Item label="接口路径">
              <Text code>{detailItem.method}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="目标资源">{detailItem.resource || "-"}</Descriptions.Item>
            <Descriptions.Item label="原因 (X-Audit-Reason)">
              {detailItem.reason || "-"}
            </Descriptions.Item>
            <Descriptions.Item label="状态与耗时">
              <Tag color={detailItem.statusCode === "ok" ? "success" : "error"}>
                {detailItem.statusCode}
              </Tag>{" "}
              {detailItem.durationMs.toString()} ms
            </Descriptions.Item>
            {detailItem.errorMessage && (
              <Descriptions.Item label="错误信息">{detailItem.errorMessage}</Descriptions.Item>
            )}
            <Descriptions.Item label="来源 IP / UA">
              {detailItem.clientIp || "-"} | {detailItem.userAgent || "-"}
            </Descriptions.Item>
            <Descriptions.Item label="脱敏请求摘要">
              <pre
                style={{
                  margin: 0,
                  maxHeight: 240,
                  overflow: "auto",
                  fontSize: 12,
                }}
              >
                {formatSummaryJson(detailItem.requestSummary)}
              </pre>
            </Descriptions.Item>
          </Descriptions>
        )}
      </Modal>
    </>
  );
}
