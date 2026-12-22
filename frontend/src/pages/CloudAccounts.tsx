import { useEffect, useState } from "react";
import {
  Table,
  Button,
  Popconfirm,
  Switch,
  App,
  Card,
  Modal,
  Form,
  Input,
  Select,
  Space,
  Tag,
} from "antd";
import { PlusOutlined, ReloadOutlined, SyncOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  CloudAccountService,
  ListCloudAccountsRequestSchema,
  CreateCloudAccountRequestSchema,
  UpdateCloudAccountRequestSchema,
  FcRegionsConfigSchema,
  DeleteCloudAccountRequestSchema,
  RescanCloudAccountRequestSchema,
  type CloudAccountItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/cloud_account_pb";
import { transport } from "@/api/transport";
import { formatError } from "@/utils/error";

const COMMON_FC_REGIONS = [
  { label: "华东1（杭州）cn-hangzhou", value: "cn-hangzhou" },
  { label: "华东2（上海）cn-shanghai", value: "cn-shanghai" },
  { label: "华北2（北京）cn-beijing", value: "cn-beijing" },
  { label: "华南1（深圳）cn-shenzhen", value: "cn-shenzhen" },
  { label: "中国香港 cn-hongkong", value: "cn-hongkong" },
  { label: "新加坡 ap-southeast-1", value: "ap-southeast-1" },
  { label: "美国（硅谷）us-west-1", value: "us-west-1" },
];

export default function CloudAccounts() {
  const { message } = App.useApp();
  const [data, setData] = useState<CloudAccountItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<CloudAccountItem | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [rescanningIds, setRescanningIds] = useState<Set<string>>(new Set());
  const [refreshTick, setRefreshTick] = useState(0);
  const [form] = Form.useForm();

  const triggerRefresh = () => {
    setLoading(true);
    setRefreshTick((n) => n + 1);
  };

  const rescan = async (id: string, name: string) => {
    setRescanningIds((prev) => new Set(prev).add(id));
    try {
      const client = createClient(CloudAccountService, transport);
      const res = await client.rescanCloudAccount(create(RescanCloudAccountRequestSchema, { id }));
      message.success(`${name}:已从阿里云获取 ${res.total} 个当前域名`);
    } catch (err) {
      message.error(`扫描失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setRescanningIds((prev) => {
        const n = new Set(prev);
        n.delete(id);
        return n;
      });
    }
  };

  useEffect(() => {
    let active = true;
    const client = createClient(CloudAccountService, transport);
    client
      .listCloudAccounts(create(ListCloudAccountsRequestSchema, {}))
      .then((res) => {
        if (active) setData([...res.accounts]);
      })
      .catch((err) => {
        if (active) message.error(`加载云账号失败:${formatError(err)}`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshTick, message]);

  const openModal = (record?: CloudAccountItem) => {
    setEditing(record ?? null);
    form.setFieldsValue(
      record
        ? {
            name: record.name,
            accessKeyId: record.accessKeyId,
            accessKeySecret: "",
            enabled: record.enabled,
            fcRegions: [...record.fcRegions],
          }
        : { enabled: true, fcRegions: [] },
    );
    setModalOpen(true);
  };

  const handleSubmit = async () => {
    let values: {
      name: string;
      accessKeyId: string;
      accessKeySecret?: string;
      enabled: boolean;
      fcRegions?: string[];
    };
    try {
      values = await form.validateFields();
    } catch {
      return;
    }

    const fcRegions: string[] = Array.isArray(values.fcRegions) ? values.fcRegions : [];
    setConfirmLoading(true);
    try {
      const client = createClient(CloudAccountService, transport);
      if (editing) {
        await client.updateCloudAccount(
          create(UpdateCloudAccountRequestSchema, {
            id: editing.id,
            name: values.name,
            accessKeyId: values.accessKeyId,
            accessKeySecret: values.accessKeySecret ?? "",
            enabled: values.enabled,
            fcRegions: create(FcRegionsConfigSchema, { regions: fcRegions }),
          }),
        );
        message.success("更新成功");
        setModalOpen(false);
        setEditing(null);
        form.resetFields();
        triggerRefresh();
      } else {
        const res = await client.createCloudAccount(
          create(CreateCloudAccountRequestSchema, {
            name: values.name,
            accessKeyId: values.accessKeyId,
            accessKeySecret: values.accessKeySecret ?? "",
            enabled: values.enabled,
            fcRegions,
          }),
        );
        message.success("创建成功");
        setModalOpen(false);
        setEditing(null);
        form.resetFields();
        triggerRefresh();
        if (values.enabled) {
          // rescan 内部已处理错误并提示,这里不阻塞创建流程
          void rescan(res.id, values.name);
        }
      }
    } catch (err) {
      message.error(`${editing ? "更新" : "创建"}失败：${formatError(err)}`);
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleDelete = async (id: string) => {
    const client = createClient(CloudAccountService, transport);
    await client.deleteCloudAccount(create(DeleteCloudAccountRequestSchema, { id }));
    message.success("删除成功");
    triggerRefresh();
  };

  const columns: ColumnsType<CloudAccountItem> = [
    { title: "名称", dataIndex: "name", ellipsis: true },
    { title: "Access Key ID", dataIndex: "accessKeyId", ellipsis: true },
    {
      title: "FC 3.0 地域",
      dataIndex: "fcRegions",
      width: 200,
      render: (regions: string[]) =>
        regions?.length ? (
          <Space size={[4, 4]} wrap>
            {regions.map((r) => (
              <Tag key={r} color="purple" style={{ margin: 0 }}>
                {r}
              </Tag>
            ))}
          </Space>
        ) : (
          <span style={{ color: "#999" }}>-</span>
        ),
    },
    {
      title: "启用",
      dataIndex: "enabled",
      width: 80,
      render: (v: boolean) => <Switch checked={v} disabled size="small" />,
    },
    {
      title: "创建时间",
      dataIndex: "createdAt",
      width: 170,
      render: (v: string) => (v ? dayjs(v).format("YYYY-MM-DD HH:mm") : "-"),
    },
    {
      title: "操作",
      width: 200,
      fixed: "right",
      render: (_, record) => (
        <>
          <Button
            type="link"
            size="small"
            icon={<SyncOutlined spin={rescanningIds.has(record.id)} />}
            disabled={!record.enabled || rescanningIds.has(record.id)}
            onClick={() => void rescan(record.id, record.name)}
          >
            扫描
          </Button>
          <a onClick={() => openModal(record)}>编辑</a>
          <Popconfirm title="确认删除？" onConfirm={() => handleDelete(record.id)}>
            <a style={{ color: "#ff4d4f", marginLeft: 12 }}>删除</a>
          </Popconfirm>
        </>
      ),
    },
  ];

  return (
    <Card
      title="云账号管理"
      extra={
        <>
          <Button icon={<ReloadOutlined />} onClick={triggerRefresh} style={{ marginRight: 8 }}>
            刷新
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => openModal()}>
            新增账号
          </Button>
        </>
      }
    >
      <Table<CloudAccountItem>
        rowKey="id"
        columns={columns}
        dataSource={data}
        loading={loading}
        pagination={{ pageSize: 20 }}
        size="middle"
      />
      <Modal
        title={editing ? "编辑云账号" : "新增云账号"}
        open={modalOpen}
        onOk={handleSubmit}
        onCancel={() => {
          setModalOpen(false);
          setEditing(null);
          form.resetFields();
        }}
        confirmLoading={confirmLoading}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="accessKeyId" label="Access Key ID" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item
            name="accessKeySecret"
            label="Access Key Secret"
            rules={editing ? [] : [{ required: true }]}
          >
            <Input.Password placeholder={editing ? "留空则不修改" : undefined} />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item
            name="fcRegions"
            label="FC 3.0 扫描地域"
            extra="留空表示不扫描函数计算 FC；可选择常用地域或直接输入地域 ID"
          >
            <Select
              mode="tags"
              allowClear
              placeholder="例如 cn-hangzhou"
              options={COMMON_FC_REGIONS}
            />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
