import { useEffect, useState } from "react";
import { Table, Button, Popconfirm, Switch, App, Card, Modal, Form, Input } from "antd";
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
  DeleteCloudAccountRequestSchema,
  RescanCloudAccountRequestSchema,
  type CloudAccountItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/cloud_account_pb";
import { transport } from "@/api/transport";
import { formatError } from "@/utils/error";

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
          }
        : { enabled: true },
    );
    setModalOpen(true);
  };

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields();
      setConfirmLoading(true);
      const client = createClient(CloudAccountService, transport);
      if (editing) {
        await client.updateCloudAccount(
          create(UpdateCloudAccountRequestSchema, { id: editing.id, ...values }),
        );
        message.success("更新成功");
        setModalOpen(false);
        setEditing(null);
        form.resetFields();
        triggerRefresh();
      } else {
        const res = await client.createCloudAccount(
          create(CreateCloudAccountRequestSchema, values),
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
    } catch {
      /* validation */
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
        </Form>
      </Modal>
    </Card>
  );
}
