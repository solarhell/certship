import { useEffect, useState, useCallback, useMemo } from "react";
import { useSearchParams } from "react-router";
import {
  Table,
  Tag,
  Button,
  App,
  Popconfirm,
  Card,
  Input,
  Select,
  Space,
  Tooltip,
  Alert,
  Modal,
  Descriptions,
  List,
  Typography,
} from "antd";
import {
  SyncOutlined,
  ReloadOutlined,
  SearchOutlined,
  StopOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  MedicineBoxOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  CloseCircleOutlined,
} from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  CertificateService,
  DiagnoseDomainRequestSchema,
  SetCertificateManagedRequestSchema,
  type CertificateItem,
  type DiagnoseDomainResponse,
} from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";
import {
  RenewTaskService,
  CreateRenewTaskRequestSchema,
} from "@buf/certship_api.bufbuild_es/certship/v1/renew_task_pb";
import { transport } from "@/api/transport";
import { useAutoRefresh, REFRESH_OPTIONS } from "@/hooks/useAutoRefresh";
import OwnershipCell from "@/components/OwnershipCell";
import RenewPlanCell from "@/components/RenewPlanCell";
import { fetchCertificatesSnapshot } from "@/utils/certificates";
import { formatError } from "@/utils/error";
import {
  getInvolvedAccounts,
  hasOwnershipMismatch,
  isCrossAccountMismatch,
  isDNSProblem,
  matchesOwnershipFilter,
  type OwnershipFilter,
} from "@/utils/ownership";

const statusMap = {
  active: { color: "success" as const, text: "正常" },
  pending: { color: "processing" as const, text: "待处理" },
  error: { color: "error" as const, text: "异常" },
};

const errorKindMap: Record<string, string> = {
  transient: "可重试错误",
  permanent: "需人工介入",
  rate_limited: "被限速",
};

export default function Certificates() {
  const { message } = App.useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const [data, setData] = useState<CertificateItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<string | null>(null);
  const [accountFilter, setAccountFilter] = useState<string | null>(null);
  const [loadError, setLoadError] = useState("");
  const [observedAt, setObservedAt] = useState("");
  const [fromCache, setFromCache] = useState(false);

  const [diagDomain, setDiagDomain] = useState<string | null>(null);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagResult, setDiagResult] = useState<DiagnoseDomainResponse | null>(null);
  const [refreshReq, setRefreshReq] = useState({ tick: 0, force: false });

  const rawOwnership = searchParams.get("ownership");
  const ownershipFilter: OwnershipFilter | null =
    rawOwnership === "aligned" ||
    rawOwnership === "mismatch" ||
    rawOwnership === "cross_account" ||
    rawOwnership === "dns_unmanaged"
      ? rawOwnership
      : null;

  const setOwnershipFilter = (value: OwnershipFilter | null) => {
    const next = new URLSearchParams(searchParams);
    if (value) {
      next.set("ownership", value);
    } else {
      next.delete("ownership");
    }
    setSearchParams(next, { replace: true });
  };

  const triggerRefresh = useCallback((force = false) => {
    setLoading(true);
    setLoadError("");
    setRefreshReq((prev) => ({ tick: prev.tick + 1, force }));
  }, []);

  const triggerAutoRefresh = useCallback(() => {
    triggerRefresh(false);
  }, [triggerRefresh]);

  const { interval: refreshInterval, setInterval: setRefreshInterval } =
    useAutoRefresh(triggerAutoRefresh);
  useEffect(() => {
    let active = true;
    const client = createClient(CertificateService, transport);
    fetchCertificatesSnapshot(client, refreshReq.force)
      .then((snap) => {
        if (!active) return;
        setLoadError("");
        setData(snap.items);
        setObservedAt(snap.observedAt);
        setFromCache(snap.fromCache);
      })
      .catch((err) => {
        if (!active) return;
        setData([]);
        setLoadError(formatError(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshReq]);

  const handleDiagnose = async (domain: string) => {
    setDiagDomain(domain);
    setDiagResult(null);
    setDiagLoading(true);
    try {
      const client = createClient(CertificateService, transport);
      const res = await client.diagnoseDomain(create(DiagnoseDomainRequestSchema, { domain }));
      setDiagResult(res);
    } catch (err) {
      message.error(`诊断失败:${formatError(err)}`);
      setDiagDomain(null);
    } finally {
      setDiagLoading(false);
    }
  };

  const handleRenew = async (domains: string[]) => {
    const client = createClient(RenewTaskService, transport);
    const results = await Promise.allSettled(
      domains.map((domain) =>
        client.createRenewTask(create(CreateRenewTaskRequestSchema, { domain })),
      ),
    );
    const ok = results.filter((r) => r.status === "fulfilled").length;
    const failed = results.length - ok;
    if (failed === 0) {
      message.success(`已创建 ${ok} 个续期任务`);
    } else if (ok === 0) {
      message.error(
        `创建失败:${(results[0] as PromiseRejectedResult).reason?.message ?? "未知错误"}`,
      );
    } else {
      message.warning(`创建 ${ok} 个,失败 ${failed} 个`);
    }
    setSelectedRowKeys([]);
    triggerRefresh(false);
  };

  const handleSetManaged = async (ids: string[], managed: boolean) => {
    const client = createClient(CertificateService, transport);
    const results = await Promise.allSettled(
      ids.map((id) =>
        client.setCertificateManaged(create(SetCertificateManagedRequestSchema, { id, managed })),
      ),
    );
    const ok = results.filter((r) => r.status === "fulfilled").length;
    const action = managed ? "恢复托管" : "暂停托管";
    if (ok === results.length) {
      message.success(`已${action} ${ok} 个域名`);
    } else if (ok === 0) {
      message.error(`${action}失败:${formatError((results[0] as PromiseRejectedResult).reason)}`);
    } else {
      message.warning(`${action} ${ok} 个,失败 ${results.length - ok} 个`);
    }
    setSelectedRowKeys([]);
    triggerRefresh(false);
  };

  const accountOptions = useMemo(() => {
    const names = new Set<string>();
    for (const c of data) {
      for (const name of getInvolvedAccounts(c)) {
        names.add(name);
      }
    }
    return Array.from(names)
      .sort()
      .map((name) => ({ value: name, label: name }));
  }, [data]);

  const mismatchCount = useMemo(() => data.filter(hasOwnershipMismatch).length, [data]);
  const crossAccountCount = useMemo(() => data.filter(isCrossAccountMismatch).length, [data]);
  const dnsProblemCount = useMemo(() => data.filter(isDNSProblem).length, [data]);

  const filtered = data.filter((c) => {
    if (statusFilter && c.status !== statusFilter) return false;
    if (accountFilter && !getInvolvedAccounts(c).includes(accountFilter)) return false;
    if (!matchesOwnershipFilter(c, ownershipFilter)) return false;
    if (search) {
      const q = search.toLowerCase();
      const haystack = [
        c.domain,
        c.bucket,
        c.region,
        c.dnsZone,
        c.accountName,
        c.ossAccountName,
        c.cdnAccountName,
        c.fcAccountName,
        c.dnsAccountName,
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });

  const columns: ColumnsType<CertificateItem> = [
    {
      title: "域名",
      dataIndex: "domain",
      width: 280,
      render: (v: string, record: CertificateItem) => (
        <Space size={4}>
          <span>{v}</span>
          {!record.managed && (
            <Tooltip title="已暂停托管,certship 不会为它签发或续期">
              <Tag color="default" icon={<PauseCircleOutlined />} style={{ margin: 0 }}>
                暂停
              </Tag>
            </Tooltip>
          )}
          {record.blockedReason && (
            <Tooltip title={record.blockedReason}>
              <Tag color="volcano" icon={<StopOutlined />} style={{ margin: 0 }}>
                阻塞
              </Tag>
            </Tooltip>
          )}
        </Space>
      ),
    },
    {
      title: "Bucket / 地域",
      dataIndex: "bucket",
      width: 170,
      ellipsis: true,
      render: (v: string, record: CertificateItem) =>
        v ||
        (record.deployTarget === "fc" && record.region ? (
          <span>{record.region}</span>
        ) : (
          <span style={{ color: "#999" }}>-</span>
        )),
    },
    {
      title: "账号归属",
      key: "ownership",
      width: 240,
      render: (_: unknown, record: CertificateItem) => <OwnershipCell record={record} />,
    },
    {
      title: "部署",
      dataIndex: "deployTarget",
      width: 70,
      align: "center",
      render: (v: string, record: CertificateItem) => {
        const originText =
          record.origin === "both"
            ? "OSS + CDN"
            : record.origin === "cdn_fc"
              ? "CDN + FC"
              : record.origin?.toUpperCase();
        const color = v === "cdn" ? "orange" : v === "fc" ? "purple" : "blue";
        const label = v === "cdn" ? "CDN" : v === "fc" ? "FC" : "OSS";
        return (
          <Tooltip title={`发现来源:${originText}`}>
            <Tag color={color}>{label}</Tag>
          </Tooltip>
        );
      },
    },
    {
      title: "状态",
      dataIndex: "status",
      width: 70,
      align: "center",
      render: (s: string, record: CertificateItem) => {
        const m = statusMap[s as keyof typeof statusMap];
        const tag = m ? <Tag color={m.color}>{m.text}</Tag> : <>{s}</>;
        if (s !== "error") return tag;
        const kind = errorKindMap[record.errorKind] ?? record.errorKind;
        const retry = record.nextRetryAt
          ? `,${dayjs(record.nextRetryAt).format("MM-DD HH:mm")} 后重试`
          : "";
        return (
          <Tooltip
            title={`${kind}(已失败 ${record.retryCount} 次${retry})\n${record.errorMessage}`}
          >
            {tag}
          </Tooltip>
        );
      },
    },
    {
      title: "过期时间",
      dataIndex: "expiresAt",
      width: 155,
      render: (v: string) => (v ? dayjs(v).format("YYYY-MM-DD HH:mm") : "-"),
    },
    {
      title: "剩余",
      width: 80,
      align: "center",
      render: (_: unknown, record: CertificateItem) => {
        if (!record.expiresAt) return "-";
        const days = dayjs(record.expiresAt).diff(dayjs(), "day");
        const color = days <= 0 ? "red" : days <= 7 ? "red" : days <= 30 ? "orange" : "green";
        return <Tag color={color}>{days <= 0 ? "已过期" : `${days}天`}</Tag>;
      },
    },
    {
      title: "计划续期",
      width: 170,
      render: (_: unknown, record: CertificateItem) => <RenewPlanCell record={record} />,
    },
    {
      title: "操作",
      width: 210,
      align: "center",
      render: (_, record) => (
        <Space size={8}>
          <a onClick={() => void handleDiagnose(record.domain)}>
            <MedicineBoxOutlined /> 诊断
          </a>
          <Popconfirm title="确认续期？" onConfirm={() => handleRenew([record.domain])}>
            <a>
              <SyncOutlined /> 续期
            </a>
          </Popconfirm>
          {record.managed ? (
            <Popconfirm
              title="暂停托管后不再自动签发续期,记录会保留"
              onConfirm={() => handleSetManaged([record.id], false)}
            >
              <a>
                <PauseCircleOutlined /> 暂停
              </a>
            </Popconfirm>
          ) : (
            <a onClick={() => void handleSetManaged([record.id], true)}>
              <PlayCircleOutlined /> 恢复
            </a>
          )}
        </Space>
      ),
    },
  ];

  const selectedRows = data.filter((c) => selectedRowKeys.includes(c.id));
  const selectedDomains = selectedRows.map((c) => c.domain);
  const selectedIds = selectedRows.map((c) => c.id);

  return (
    <>
      <Card
        title={
          <Space size={10}>
            <span>证书列表</span>
            {observedAt && (
              <Tooltip title={`云端观测时间：${dayjs(observedAt).format("YYYY-MM-DD HH:mm:ss")}`}>
                <Tag color={fromCache ? "default" : "green"} style={{ fontWeight: 400 }}>
                  {fromCache ? "缓存" : "实时"} {dayjs(observedAt).format("HH:mm:ss")}
                </Tag>
              </Tooltip>
            )}
          </Space>
        }
        extra={
          <Space>
            <Input
              prefix={<SearchOutlined />}
              placeholder="搜索"
              allowClear
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ width: 160 }}
            />
            <Select
              placeholder="状态"
              allowClear
              value={statusFilter}
              onChange={setStatusFilter}
              style={{ width: 96 }}
              options={[
                { value: "active", label: "正常" },
                { value: "pending", label: "待处理" },
                { value: "error", label: "异常" },
              ]}
            />
            <Select
              placeholder="云账号"
              allowClear
              value={accountFilter}
              onChange={setAccountFilter}
              style={{ width: 140 }}
              options={accountOptions}
            />
            <Select
              placeholder="归属"
              allowClear
              value={ownershipFilter}
              onChange={(v) => setOwnershipFilter((v as OwnershipFilter | undefined) ?? null)}
              style={{ width: 130 }}
              options={[
                { value: "aligned", label: "归属一致" },
                { value: "mismatch", label: "存在错配" },
                { value: "cross_account", label: "跨账号混配" },
                { value: "dns_unmanaged", label: "DNS 异常/未接入" },
              ]}
            />
            <Select
              value={refreshInterval}
              onChange={setRefreshInterval}
              style={{ width: 140 }}
              options={REFRESH_OPTIONS}
            />
            <Button icon={<ReloadOutlined />} onClick={() => triggerRefresh(true)}>
              刷新
            </Button>
            {selectedRowKeys.length > 0 && (
              <>
                <Button
                  type="primary"
                  icon={<SyncOutlined />}
                  onClick={() => void handleRenew(selectedDomains)}
                >
                  批量续期
                </Button>
                <Popconfirm
                  title={`暂停托管选中的 ${selectedIds.length} 个域名？`}
                  onConfirm={() => handleSetManaged(selectedIds, false)}
                >
                  <Button icon={<PauseCircleOutlined />}>批量暂停</Button>
                </Popconfirm>
              </>
            )}
          </Space>
        }
      >
        {loadError && (
          <Alert
            type="error"
            showIcon
            title="无法获取阿里云资源"
            description={loadError}
            style={{ marginBottom: 16 }}
          />
        )}
        {!loadError && mismatchCount > 0 && (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 16 }}
            title={`检测到 ${mismatchCount} 个域名存在账号归属错配（跨账号混配 ${crossAccountCount} 个，DNS 异常/未接入 ${dnsProblemCount} 个）`}
            action={
              ownershipFilter !== "mismatch" ? (
                <Button size="small" onClick={() => setOwnershipFilter("mismatch")}>
                  只看错配
                </Button>
              ) : (
                <Button size="small" onClick={() => setOwnershipFilter(null)}>
                  显示全部
                </Button>
              )
            }
          />
        )}
        <Table<CertificateItem>
          rowKey="id"
          columns={columns}
          dataSource={filtered}
          loading={loading}
          pagination={{ pageSize: 20, showTotal: (t) => `共 ${t} 条` }}
          size="middle"
          rowSelection={{ selectedRowKeys, onChange: setSelectedRowKeys }}
          scroll={{ x: 1320 }}
        />
      </Card>

      <Modal
        title={`只读预检诊断 - ${diagDomain ?? ""}`}
        open={!!diagDomain}
        onCancel={() => {
          setDiagDomain(null);
          setDiagResult(null);
        }}
        footer={[
          <Button
            key="close"
            onClick={() => {
              setDiagDomain(null);
              setDiagResult(null);
            }}
          >
            关闭
          </Button>,
          ...(diagDomain && diagResult?.readyToRenew
            ? [
                <Button
                  key="renew"
                  type="primary"
                  icon={<SyncOutlined />}
                  onClick={() => {
                    const target = diagDomain;
                    setDiagDomain(null);
                    setDiagResult(null);
                    void handleRenew([target]);
                  }}
                >
                  立即续期
                </Button>,
              ]
            : []),
        ]}
        width={760}
      >
        {diagLoading ? (
          <div style={{ padding: "24px 0", textAlign: "center", color: "#999" }}>
            正在实时检查云端绑定、DNS 与公网 443 TLS 证书...
          </div>
        ) : (
          diagResult && (
            <Space orientation="vertical" style={{ width: "100%", marginTop: 8 }} size={14}>
              <Alert
                type={diagResult.readyToRenew ? "success" : "error"}
                showIcon
                title={
                  diagResult.readyToRenew
                    ? "预检通过：具备自动续期与部署条件"
                    : "存在阻断项：当前无法完成自动续期，请先按建议修复"
                }
              />

              <List
                bordered
                size="small"
                dataSource={diagResult.checks}
                renderItem={(c) => (
                  <List.Item>
                    <Space orientation="vertical" size={2} style={{ width: "100%" }}>
                      <Space>
                        {c.status === "ok" ? (
                          <CheckCircleOutlined style={{ color: "#52c41a" }} />
                        ) : c.status === "warn" ? (
                          <ExclamationCircleOutlined style={{ color: "#faad14" }} />
                        ) : (
                          <CloseCircleOutlined style={{ color: "#ff4d4f" }} />
                        )}
                        <Typography.Text strong>{c.name}</Typography.Text>
                        <Tag
                          color={
                            c.status === "ok"
                              ? "success"
                              : c.status === "warn"
                                ? "warning"
                                : "error"
                          }
                        >
                          {c.code}
                        </Tag>
                      </Space>
                      <div>{c.message}</div>
                      {c.suggestedAction && (
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          建议：{c.suggestedAction}
                        </Typography.Text>
                      )}
                    </Space>
                  </List.Item>
                )}
              />

              {diagResult.liveTls && (
                <Descriptions title="公网 443 端口实测 TLS" bordered size="small" column={2}>
                  <Descriptions.Item label="连通性">
                    {diagResult.liveTls.reachable ? (
                      <Tag color="success">可达</Tag>
                    ) : (
                      <Tag color="warning">不可达: {diagResult.liveTls.error}</Tag>
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label="与云端一致性">
                    {diagResult.liveTls.reachable ? (
                      diagResult.liveTls.matchesCloudCert ? (
                        <Tag color="success">一致</Tag>
                      ) : (
                        <Tag color="warning">不一致</Tag>
                      )
                    ) : (
                      "-"
                    )}
                  </Descriptions.Item>
                  {diagResult.liveTls.reachable && (
                    <>
                      <Descriptions.Item label="Subject / Issuer">
                        {diagResult.liveTls.subject} / {diagResult.liveTls.issuer}
                      </Descriptions.Item>
                      <Descriptions.Item label="有效期至">
                        {dayjs(diagResult.liveTls.notAfter).format("YYYY-MM-DD HH:mm")}
                      </Descriptions.Item>
                      <Descriptions.Item label="TLS 版本">
                        {diagResult.liveTls.tlsVersion || "-"}
                      </Descriptions.Item>
                      <Descriptions.Item label="密钥交换">
                        <Space size={4}>
                          {diagResult.liveTls.keyExchange || "-"}
                          {diagResult.liveTls.postQuantum ? (
                            <Tag color="success">后量子混合</Tag>
                          ) : (
                            <Tooltip title="由 CDN / OSS 的 TLS 终端决定，certship 只做观测">
                              <Tag>非后量子</Tag>
                            </Tooltip>
                          )}
                        </Space>
                      </Descriptions.Item>
                      <Descriptions.Item label="SHA-256 指纹" span={2}>
                        <Typography.Text code style={{ fontSize: 11 }}>
                          {diagResult.liveTls.sha256Fingerprint}
                        </Typography.Text>
                      </Descriptions.Item>
                    </>
                  )}
                </Descriptions>
              )}
            </Space>
          )
        )}
      </Modal>
    </>
  );
}
