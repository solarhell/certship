import { useEffect, useState, useCallback } from "react";
import {
  App,
  Table,
  Tag,
  Card,
  Select,
  Space,
  Tooltip,
  Button,
  Modal,
  Timeline,
  Input,
} from "antd";
import { ReloadOutlined, FileTextOutlined, SearchOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  RenewTaskService,
  GetRenewTaskRequestSchema,
  ListRenewTasksRequestSchema,
  type RenewTaskItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/renew_task_pb";
import { transport } from "@/api/transport";
import { useAutoRefresh, REFRESH_OPTIONS } from "@/hooks/useAutoRefresh";
import { formatError } from "@/utils/error";
import { renewBasisMeta } from "@/utils/renewal";

const statusMap = {
  pending: { color: "default" as const, text: "待执行" },
  running: { color: "processing" as const, text: "执行中" },
  success: { color: "success" as const, text: "成功" },
  failed: { color: "error" as const, text: "失败" },
};
const triggerMap = {
  auto: { color: "blue" as const, text: "自动" },
  manual: { color: "orange" as const, text: "手动" },
};

export default function RenewTasks() {
  const { message } = App.useApp();
  const [data, setData] = useState<RenewTaskItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string | null>(null);
  const [domainFilter, setDomainFilter] = useState("");
  const [logTask, setLogTask] = useState<RenewTaskItem | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const triggerRefresh = useCallback(() => {
    setLoading(true);
    setRefreshTick((n) => n + 1);
  }, []);

  const { interval: refreshInterval, setInterval: setRefreshInterval } =
    useAutoRefresh(triggerRefresh);
  useEffect(() => {
    let active = true;
    const client = createClient(RenewTaskService, transport);
    client
      .listRenewTasks(
        create(ListRenewTasksRequestSchema, {
          limit: BigInt(100),
          includeLogs: false,
          ...(statusFilter ? { status: statusFilter } : {}),
          ...(domainFilter.trim() ? { domain: domainFilter.trim() } : {}),
        }),
      )
      .then((res) => {
        if (active) setData([...res.tasks]);
      })
      .catch((err) => {
        if (active) message.error(`加载续期任务失败:${formatError(err)}`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshTick, statusFilter, domainFilter, message]);

  const openLogs = async (record: RenewTaskItem) => {
    setLogTask(record);
    if (record.log.length > 0) return;
    setLogLoading(true);
    try {
      const client = createClient(RenewTaskService, transport);
      const res = await client.getRenewTask(create(GetRenewTaskRequestSchema, { id: record.id }));
      if (res.task) {
        setLogTask(res.task);
      }
    } catch (err) {
      message.error(`加载任务日志失败:${formatError(err)}`);
    } finally {
      setLogLoading(false);
    }
  };

  const columns: ColumnsType<RenewTaskItem> = [
    { title: "域名", dataIndex: "domain", width: 260, ellipsis: true },
    {
      title: "状态",
      width: 75,
      align: "center",
      dataIndex: "status",
      render: (s: string) => {
        const m = statusMap[s as keyof typeof statusMap];
        return m ? <Tag color={m.color}>{m.text}</Tag> : s;
      },
    },
    {
      title: "触发",
      width: 65,
      align: "center",
      dataIndex: "trigger",
      render: (t: string) => {
        const m = triggerMap[t as keyof typeof triggerMap];
        return m ? <Tag color={m.color}>{m.text}</Tag> : t;
      },
    },
    {
      title: "续期依据",
      width: 110,
      align: "center",
      dataIndex: "renewBasis",
      render: (b: string, r: RenewTaskItem) => {
        if (!b) return "-";
        const meta = renewBasisMeta[b];
        const details = [
          meta?.hint,
          r.profile && `证书 profile：${r.profile}`,
          r.replacesCertId && `替换旧证书：${r.replacesCertId}`,
        ].filter(Boolean);
        return (
          <Tooltip
            title={details.map((line) => (
              <div key={line as string}>{line}</div>
            ))}
          >
            <Tag color={meta?.color ?? "default"}>{meta?.text ?? b}</Tag>
          </Tooltip>
        );
      },
    },
    {
      title: "完成时间",
      width: 175,
      render: (_: unknown, r: RenewTaskItem) => {
        if (!r.finishedAt) return "-";
        const text = dayjs(r.finishedAt).format("YYYY-MM-DD HH:mm");
        if (!r.startedAt) return text;
        const sec = dayjs(r.finishedAt).diff(dayjs(r.startedAt), "second");
        const dur = sec < 60 ? `${sec}s` : `${Math.floor(sec / 60)}m${sec % 60}s`;
        return (
          <>
            {text} <Tag style={{ marginLeft: 4 }}>{dur}</Tag>
          </>
        );
      },
    },
    {
      title: "错误码 / 原因",
      dataIndex: "errorMessage",
      ellipsis: true,
      render: (v: string, r: RenewTaskItem) =>
        v ? (
          <Tooltip title={`${r.failedAccount ? `账号: ${r.failedAccount}\n` : ""}${v}`}>
            <Space size={4}>
              {r.errorCode ? <Tag color="error">{r.errorCode}</Tag> : <Tag color="error">失败</Tag>}
            </Space>
          </Tooltip>
        ) : (
          "-"
        ),
    },
    {
      title: "创建时间",
      dataIndex: "createdAt",
      width: 155,
      render: (v: string) => dayjs(v).format("YYYY-MM-DD HH:mm"),
    },
    {
      title: "日志",
      width: 75,
      align: "center",
      render: (_: unknown, record: RenewTaskItem) =>
        record.logCount > 0 || record.log.length > 0 ? (
          <a onClick={() => void openLogs(record)}>
            <FileTextOutlined /> ({record.logCount || record.log.length})
          </a>
        ) : (
          <span style={{ color: "#ccc" }}>
            <FileTextOutlined />
          </span>
        ),
    },
  ];

  return (
    <>
      <Card
        title="续期任务"
        extra={
          <Space wrap>
            <Input
              prefix={<SearchOutlined />}
              placeholder="按域名筛选"
              allowClear
              value={domainFilter}
              onChange={(e) => {
                setLoading(true);
                setDomainFilter(e.target.value);
              }}
              style={{ width: 180 }}
            />
            <Select
              placeholder="状态"
              allowClear
              value={statusFilter}
              onChange={(v) => {
                setLoading(true);
                setStatusFilter(v);
              }}
              style={{ width: 100 }}
              options={[
                { value: "pending", label: "待执行" },
                { value: "running", label: "执行中" },
                { value: "success", label: "成功" },
                { value: "failed", label: "失败" },
              ]}
            />
            <Select
              value={refreshInterval}
              onChange={setRefreshInterval}
              style={{ width: 140 }}
              options={REFRESH_OPTIONS}
            />
            <Button icon={<ReloadOutlined />} onClick={triggerRefresh}>
              刷新
            </Button>
          </Space>
        }
      >
        <Table<RenewTaskItem>
          rowKey="id"
          columns={columns}
          dataSource={data}
          loading={loading}
          pagination={{ pageSize: 20, showTotal: (t) => `共 ${t} 条` }}
          size="middle"
          scroll={{ x: 920 }}
        />
      </Card>

      <Modal
        title={`任务日志 - ${logTask?.domain ?? ""}`}
        open={!!logTask}
        onCancel={() => setLogTask(null)}
        footer={null}
        width={680}
      >
        {logLoading ? (
          <div style={{ padding: "24px 0", textAlign: "center", color: "#999" }}>加载日志中...</div>
        ) : (
          logTask && (
            <Timeline
              style={{ marginTop: 16 }}
              items={logTask.log.map((entry) => ({
                color: entry.content.startsWith("✅")
                  ? "green"
                  : entry.content.startsWith("❌")
                    ? "red"
                    : entry.content.startsWith("⚠")
                      ? "orange"
                      : "blue",
                children: (
                  <div>
                    <span style={{ color: "#999", marginRight: 8, fontSize: 12 }}>
                      {dayjs(entry.time).format("HH:mm:ss")}
                    </span>
                    {entry.content}
                  </div>
                ),
              }))}
            />
          )
        )}
      </Modal>
    </>
  );
}
