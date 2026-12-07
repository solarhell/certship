import { useEffect, useState, useCallback } from "react";
import {
  Alert,
  App,
  Button,
  Card,
  Checkbox,
  DatePicker,
  Drawer,
  Form,
  Input,
  Modal,
  Popconfirm,
  Radio,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from "antd";
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  FileTextOutlined,
  HistoryOutlined,
  KeyOutlined,
  PlusOutlined,
  ReloadOutlined,
  StopOutlined,
  SyncOutlined,
} from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  ApiKeyService,
  CreateApiKeyRequestSchema,
  DeleteApiKeyRequestSchema,
  ListApiKeysRequestSchema,
  RevokeApiKeyRequestSchema,
  RotateApiKeyRequestSchema,
  UpdateApiKeyRequestSchema,
  type ApiKeyItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/api_key_pb";
import { transport } from "@/api/transport";
import AuditLogTable from "@/components/AuditLogTable";
import { formatError } from "@/utils/error";

const { Text } = Typography;

const SCOPE_OPTIONS = [
  { label: "只读查询与诊断 (read)", value: "read" },
  { label: "续期、托管与扫描 (renew)", value: "renew" },
  { label: "云账号/设置管理 (admin)", value: "admin" },
];

const STATUS_META: Record<string, { color: "success" | "warning" | "default"; label: string }> = {
  active: { color: "success", label: "有效" },
  expired: { color: "warning", label: "已过期" },
  revoked: { color: "default", label: "已撤销" },
};

function apiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE;
  if (configured && configured.trim() !== "") {
    return configured.replace(/\/+$/, "");
  }
  return window.location.origin;
}

export default function ApiKeys() {
  const { message } = App.useApp();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<ApiKeyItem | null>(null);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm();
  const neverExpiresWatch = Form.useWatch("neverExpires", form);

  const [secretModal, setSecretModal] = useState<{ item: ApiKeyItem; plainKey: string } | null>(
    null,
  );
  const [drawerKey, setDrawerKey] = useState<ApiKeyItem | null>(null);

  const [docsOpen, setDocsOpen] = useState(false);
  const [docsLoading, setDocsLoading] = useState(false);
  const [docsMarkdown, setDocsMarkdown] = useState("");
  const [docsOpenAPI, setDocsOpenAPI] = useState("");

  const loadKeys = useCallback(async () => {
    const client = createClient(ApiKeyService, transport);
    const res = await client.listApiKeys(create(ListApiKeysRequestSchema, {}));
    setKeys([...res.apiKeys]);
  }, []);

  useEffect(() => {
    let active = true;
    void loadKeys()
      .catch((err) => {
        if (active) message.error(`加载 API Key 列表失败: ${formatError(err)}`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [loadKeys, message]);

  const refresh = () => {
    setLoading(true);
    void loadKeys()
      .catch((err) => message.error(`刷新失败: ${formatError(err)}`))
      .finally(() => setLoading(false));
  };

  const openCreateModal = () => {
    setEditing(null);
    form.setFieldsValue({
      name: "",
      description: "",
      scopes: ["read"],
      neverExpires: false,
      expiresAt: dayjs().add(90, "day"),
    });
    setFormOpen(true);
  };

  const openEditModal = (item: ApiKeyItem) => {
    setEditing(item);
    form.setFieldsValue({
      name: item.name,
      description: item.description,
      scopes: [...item.scopes],
      neverExpires: item.neverExpires,
      expiresAt: item.expiresAt ? dayjs(item.expiresAt) : dayjs().add(90, "day"),
    });
    setFormOpen(true);
  };

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      const neverExpires = Boolean(values.neverExpires);
      const expiresAtIso =
        !neverExpires && values.expiresAt ? dayjs(values.expiresAt).toISOString() : undefined;
      setSaving(true);
      const client = createClient(ApiKeyService, transport);
      if (editing) {
        await client.updateApiKey(
          create(UpdateApiKeyRequestSchema, {
            id: editing.id,
            name: (values.name as string).trim(),
            description: ((values.description as string | undefined) ?? "").trim(),
            scopes: values.scopes as string[],
            neverExpires,
            ...(expiresAtIso ? { expiresAt: expiresAtIso } : {}),
          }),
        );
        message.success("API Key 已更新");
        setFormOpen(false);
      } else {
        const res = await client.createApiKey(
          create(CreateApiKeyRequestSchema, {
            name: (values.name as string).trim(),
            description: ((values.description as string | undefined) ?? "").trim(),
            scopes: values.scopes as string[],
            neverExpires,
            ...(expiresAtIso ? { expiresAt: expiresAtIso } : {}),
          }),
        );
        setFormOpen(false);
        if (res.apiKey) {
          setSecretModal({ item: res.apiKey, plainKey: res.plainKey });
        }
      }
      refresh();
    } catch {
      // validation error or global handler
    } finally {
      setSaving(false);
    }
  };

  const handleRotate = async (item: ApiKeyItem) => {
    const client = createClient(ApiKeyService, transport);
    const res = await client.rotateApiKey(create(RotateApiKeyRequestSchema, { id: item.id }));
    if (res.apiKey) {
      setSecretModal({ item: res.apiKey, plainKey: res.plainKey });
    }
    message.success("已重置密钥，旧密钥立即失效");
    refresh();
  };

  const handleRevoke = async (id: string) => {
    const client = createClient(ApiKeyService, transport);
    await client.revokeApiKey(create(RevokeApiKeyRequestSchema, { id }));
    message.success("API Key 已撤销");
    refresh();
  };

  const handleDelete = async (id: string) => {
    const client = createClient(ApiKeyService, transport);
    await client.deleteApiKey(create(DeleteApiKeyRequestSchema, { id }));
    message.success("API Key 已删除（历史活动日志仍保留）");
    refresh();
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      message.success(`已复制${label}`);
    } catch {
      message.error("剪贴板复制失败，请手动选中复制");
    }
  };

  const buildOnboardingSnippet = (item: ApiKeyItem, plainKey: string) => {
    const base = apiBaseUrl();
    const expiry = item.neverExpires
      ? "永不过期"
      : item.expiresAt
        ? dayjs(item.expiresAt).format("YYYY-MM-DD HH:mm:ss")
        : "-";
    return [
      `CertShip API 访问凭据（${item.name}）：`,
      `- Base URL: ${base}`,
      `- Authorization: Bearer ${plainKey}`,
      `- 允许权限 (Scopes): ${item.scopes.join(", ")}`,
      `- 过期时间: ${expiry}`,
      ``,
      `请先拉取在线 API 文档阅读接口定义与调用示例，然后执行任务：`,
      `curl -fsS -H "Authorization: Bearer ${plainKey}" ${base}/llms.txt`,
      `# OpenAPI 3.1: ${base}/openapi.json`,
      `# 建议在请求头附上 X-Audit-Reason: <原因> 方便在后台审计`,
    ].join("\n");
  };

  const openDocsModal = async () => {
    setDocsOpen(true);
    setDocsLoading(true);
    try {
      const token = localStorage.getItem("token") ?? "";
      const base = apiBaseUrl();
      const headers = { Authorization: `Bearer ${token}` };
      const [mdResp, oaResp] = await Promise.all([
        fetch(`${base}/llms.txt`, { headers }),
        fetch(`${base}/openapi.json`, { headers }),
      ]);
      if (!mdResp.ok || !oaResp.ok) {
        throw new Error(`HTTP ${mdResp.status}/${oaResp.status}`);
      }
      const [md, oa] = await Promise.all([mdResp.text(), oaResp.text()]);
      setDocsMarkdown(md);
      setDocsOpenAPI(oa);
    } catch (err) {
      message.error(`拉取 API 文档失败: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDocsLoading(false);
    }
  };

  const columns: ColumnsType<ApiKeyItem> = [
    {
      title: "名称",
      width: 210,
      render: (_: unknown, r: ApiKeyItem) => (
        <div>
          <div style={{ fontWeight: 500 }}>{r.name}</div>
          {r.description && (
            <Text type="secondary" style={{ fontSize: 12 }}>
              {r.description}
            </Text>
          )}
        </div>
      ),
    },
    {
      title: "密钥前缀",
      dataIndex: "keyPrefix",
      width: 145,
      render: (v: string) => <Text code>{v}...</Text>,
    },
    {
      title: "权限",
      dataIndex: "scopes",
      width: 180,
      render: (scopes: string[]) => (
        <Space size={4} wrap>
          {scopes.map((s) => (
            <Tag color={s === "admin" ? "red" : s === "renew" ? "orange" : "blue"} key={s}>
              {s}
            </Tag>
          ))}
        </Space>
      ),
    },
    {
      title: "状态",
      dataIndex: "status",
      width: 90,
      align: "center",
      render: (s: string) => {
        const meta = STATUS_META[s] ?? { color: "default" as const, label: s };
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: "有效期",
      width: 170,
      render: (_: unknown, r: ApiKeyItem) =>
        r.neverExpires ? (
          <Tag color="cyan">永不过期</Tag>
        ) : r.expiresAt ? (
          dayjs(r.expiresAt).format("YYYY-MM-DD HH:mm:ss")
        ) : (
          "-"
        ),
    },
    {
      title: "最近使用 / 次数",
      width: 210,
      render: (_: unknown, r: ApiKeyItem) => (
        <div>
          <div>{r.lastUsedAt ? dayjs(r.lastUsedAt).format("YYYY-MM-DD HH:mm") : "未使用"}</div>
          <Text type="secondary" style={{ fontSize: 12 }}>
            累计 {r.useCount.toString()} 次{r.lastUsedIp ? ` · ${r.lastUsedIp}` : ""}
          </Text>
        </div>
      ),
    },
    {
      title: "操作",
      width: 260,
      render: (_: unknown, r: ApiKeyItem) => {
        const isRevoked = r.status === "revoked";
        return (
          <Space size={10} wrap>
            <a onClick={() => setDrawerKey(r)}>
              <HistoryOutlined /> 活动
            </a>
            {!isRevoked && (
              <a onClick={() => openEditModal(r)}>
                <EditOutlined /> 编辑
              </a>
            )}
            {!isRevoked && (
              <Popconfirm
                title="重置密钥后，旧密钥将立即失效，确认继续？"
                onConfirm={() => void handleRotate(r)}
              >
                <a>
                  <SyncOutlined /> 重置
                </a>
              </Popconfirm>
            )}
            {!isRevoked && (
              <Popconfirm
                title="撤销后该密钥永久失效且无法恢复，确认撤销？"
                onConfirm={() => void handleRevoke(r.id)}
              >
                <a style={{ color: "#fa8c16" }}>
                  <StopOutlined /> 撤销
                </a>
              </Popconfirm>
            )}
            <Popconfirm
              title="删除此 API Key？（历史审计日志仍保留）"
              onConfirm={() => void handleDelete(r.id)}
            >
              <a style={{ color: "#ff4d4f" }}>
                <DeleteOutlined /> 删除
              </a>
            </Popconfirm>
          </Space>
        );
      },
    },
  ];

  return (
    <>
      <Card
        title={
          <Space>
            <KeyOutlined />
            <span>API 密钥（Agent 访问控制）</span>
          </Space>
        }
        extra={
          <Space>
            <Button icon={<FileTextOutlined />} onClick={() => void openDocsModal()}>
              查看 API 文档 (/llms.txt)
            </Button>
            <Button icon={<ReloadOutlined />} onClick={refresh}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateModal}>
              创建 API Key
            </Button>
          </Space>
        }
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          title="外部 Agent 无需登录网页控制台"
          description={`将创建好的 API Key 与文档地址 (${apiBaseUrl()}/llms.txt) 发给 Agent，即可按授予的 Scope 自助阅读接口定义、诊断并执行续期；所有 API 调用均记录在「API 活动」审计日志中。`}
        />
        <Table<ApiKeyItem>
          rowKey="id"
          columns={columns}
          dataSource={keys}
          loading={loading}
          pagination={{ pageSize: 20, showTotal: (t) => `共 ${t} 条` }}
          size="middle"
          scroll={{ x: 1180 }}
        />
      </Card>

      <Modal
        title={editing ? "编辑 API Key" : "创建 API Key"}
        open={formOpen}
        onOk={() => void handleSave()}
        onCancel={() => setFormOpen(false)}
        confirmLoading={saving}
        width={540}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item
            name="name"
            label="名称"
            rules={[{ required: true, message: "请输入 API Key 名称" }]}
          >
            <Input placeholder="例如：夜间巡检 Agent" />
          </Form.Item>
          <Form.Item name="description" label="用途备注">
            <Input placeholder="可选，说明绑定给哪个 Agent 或脚本" />
          </Form.Item>
          <Form.Item
            name="scopes"
            label="授权范围 (Scopes)"
            rules={[{ required: true, message: "至少选择一项权限" }]}
          >
            <Checkbox.Group options={SCOPE_OPTIONS} style={{ display: "grid", gap: 6 }} />
          </Form.Item>
          <Form.Item name="neverExpires" label="有效期设置">
            <Radio.Group>
              <Radio value={false}>指定过期时间</Radio>
              <Radio value={true}>永不过期</Radio>
            </Radio.Group>
          </Form.Item>
          {!neverExpiresWatch && (
            <Form.Item
              name="expiresAt"
              label="过期时间（精确到秒）"
              rules={[{ required: true, message: "请选择过期时间" }]}
            >
              <DatePicker
                showTime
                style={{ width: "100%" }}
                format="YYYY-MM-DD HH:mm:ss"
                disabledDate={(d) => d.isBefore(dayjs().startOf("day"))}
              />
            </Form.Item>
          )}
        </Form>
      </Modal>

      <Modal
        title="请立即保存 API Key（仅显示这一次）"
        open={!!secretModal}
        onCancel={() => setSecretModal(null)}
        footer={[
          <Button
            key="copy-key"
            icon={<CopyOutlined />}
            onClick={() => secretModal && void copyText(secretModal.plainKey, "明文密钥")}
          >
            复制 Key
          </Button>,
          <Button
            key="copy-snippet"
            type="primary"
            icon={<CopyOutlined />}
            onClick={() =>
              secretModal &&
              void copyText(
                buildOnboardingSnippet(secretModal.item, secretModal.plainKey),
                "Agent 接入片段",
              )
            }
          >
            复制完整 Agent 接入片段
          </Button>,
        ]}
        width={680}
      >
        {secretModal && (
          <Space orientation="vertical" style={{ width: "100%", marginTop: 8 }} size={12}>
            <Alert
              type="warning"
              showIcon
              title="服务器只保存密钥哈希，关闭此弹窗后无法再次查看完整明文；如遗失请点击「重置」。"
            />
            <div>
              <Text strong>明文 API Key：</Text>
              <div style={{ marginTop: 4 }}>
                <Text code copyable={{ text: secretModal.plainKey }}>
                  {secretModal.plainKey}
                </Text>
              </div>
            </div>
            <div>
              <Text strong>可直接发给 Agent 的接入片段：</Text>
              <pre
                style={{
                  marginTop: 6,
                  padding: 12,
                  background: "#f5f5f5",
                  borderRadius: 6,
                  fontSize: 12,
                  overflow: "auto",
                }}
              >
                {buildOnboardingSnippet(secretModal.item, secretModal.plainKey)}
              </pre>
            </div>
          </Space>
        )}
      </Modal>

      <Drawer
        title={
          drawerKey
            ? `API Key 活动日志 - ${drawerKey.name} (${drawerKey.keyPrefix}...)`
            : "API Key 活动日志"
        }
        open={!!drawerKey}
        onClose={() => setDrawerKey(null)}
        size="large"
      >
        {drawerKey && <AuditLogTable apiKeyId={drawerKey.id} />}
      </Drawer>

      <Modal
        title="CertShip Agent 自描述 API 文档预览"
        open={docsOpen}
        onCancel={() => setDocsOpen(false)}
        footer={null}
        width={820}
      >
        <Tabs
          items={[
            {
              key: "llms",
              label: "/llms.txt (Markdown)",
              children: (
                <div>
                  <Space style={{ marginBottom: 8 }}>
                    <Tooltip title="复制到剪贴板">
                      <Button
                        size="small"
                        icon={<CopyOutlined />}
                        onClick={() => void copyText(docsMarkdown, "/llms.txt")}
                      >
                        复制全文
                      </Button>
                    </Tooltip>
                    <Text type="secondary">按当前凭据权限动态生成</Text>
                  </Space>
                  <pre
                    style={{
                      maxHeight: 460,
                      overflow: "auto",
                      background: "#f5f5f5",
                      padding: 12,
                      borderRadius: 6,
                      fontSize: 12,
                    }}
                  >
                    {docsLoading ? "加载中..." : docsMarkdown}
                  </pre>
                </div>
              ),
            },
            {
              key: "openapi",
              label: "/openapi.json (OpenAPI 3.1)",
              children: (
                <div>
                  <Space style={{ marginBottom: 8 }}>
                    <Button
                      size="small"
                      icon={<CopyOutlined />}
                      onClick={() => void copyText(docsOpenAPI, "OpenAPI JSON")}
                    >
                      复制 JSON
                    </Button>
                  </Space>
                  <pre
                    style={{
                      maxHeight: 460,
                      overflow: "auto",
                      background: "#f5f5f5",
                      padding: 12,
                      borderRadius: 6,
                      fontSize: 12,
                    }}
                  >
                    {docsLoading ? "加载中..." : docsOpenAPI}
                  </pre>
                </div>
              ),
            },
          ]}
        />
      </Modal>
    </>
  );
}
