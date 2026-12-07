import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { App, Card, Col, Row, Statistic, Table, Tag, Typography, Alert } from "antd";
import {
  SafetyCertificateOutlined,
  CheckCircleOutlined,
  ClockCircleOutlined,
  ExclamationCircleOutlined,
  CloudOutlined,
  DatabaseOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import dayjs from "dayjs";
import { createClient } from "@connectrpc/connect";
import {
  CertificateService,
  type CertificateItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";
import { transport } from "@/api/transport";
import OwnershipCell from "@/components/OwnershipCell";
import { fetchAllCertificates } from "@/utils/certificates";
import { formatError } from "@/utils/error";
import { hasOwnershipMismatch } from "@/utils/ownership";

const statusMap = {
  active: { color: "success" as const, text: "正常" },
  pending: { color: "processing" as const, text: "待处理" },
  error: { color: "error" as const, text: "异常" },
};

export default function Dashboard() {
  const { message } = App.useApp();
  const navigate = useNavigate();
  const [certs, setCerts] = useState<CertificateItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    const client = createClient(CertificateService, transport);
    fetchAllCertificates(client)
      .then((items) => setCerts(items))
      .catch((err) => {
        setCerts([]);
        setLoadError(formatError(err));
      })
      .finally(() => setLoading(false));
  }, [message]);

  const live = certs;

  const total = certs.length;
  const active = live.filter((c) => c.status === "active").length;
  const pending = live.filter((c) => c.status === "pending").length;
  const error = live.filter((c) => c.status === "error").length;
  const cdnCount = live.filter((c) => c.deployTarget === "cdn").length;
  const ossCount = live.filter((c) => c.deployTarget !== "cdn").length;
  const mismatched = live.filter(hasOwnershipMismatch);
  const mismatchCount = mismatched.length;

  const expiringSoon = live
    .filter((c) => c.managed && c.status === "active" && c.expiresAt)
    .filter((c) => dayjs(c.expiresAt).diff(dayjs(), "day") <= 30)
    .sort((a, b) => dayjs(a.expiresAt).unix() - dayjs(b.expiresAt).unix());

  const columns: ColumnsType<CertificateItem> = [
    { title: "域名", dataIndex: "domain" },
    {
      title: "部署",
      dataIndex: "deployTarget",
      width: 80,
      render: (v: string) => (
        <Tag color={v === "cdn" ? "orange" : "blue"}>{v === "cdn" ? "CDN" : "OSS"}</Tag>
      ),
    },
    { title: "Bucket", dataIndex: "bucket" },
    {
      title: "账号归属",
      key: "ownership",
      render: (_: unknown, record: CertificateItem) => <OwnershipCell record={record} compact />,
    },
    {
      title: "过期时间",
      dataIndex: "expiresAt",
      render: (v: string) => {
        const days = dayjs(v).diff(dayjs(), "day");
        return (
          <Tag color={days <= 7 ? "error" : "warning"}>
            {dayjs(v).format("YYYY-MM-DD")}（{days}天后）
          </Tag>
        );
      },
    },
    {
      title: "状态",
      dataIndex: "status",
      render: (s: string) => {
        const m = statusMap[s as keyof typeof statusMap];
        return m ? <Tag color={m.color}>{m.text}</Tag> : s;
      },
    },
  ];

  return (
    <div>
      {loadError && (
        <Alert
          type="error"
          showIcon
          title="无法获取阿里云资源"
          description={loadError}
          style={{ marginBottom: 16 }}
        />
      )}
      <Row gutter={[16, 16]}>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic title="总域名数" value={total} prefix={<SafetyCertificateOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic
              title="活跃证书"
              value={active}
              prefix={<CheckCircleOutlined />}
              valueStyle={{ color: "#52c41a" }}
            />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic
              title="待处理"
              value={pending}
              prefix={<ClockCircleOutlined />}
              valueStyle={{ color: "#1677ff" }}
            />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic
              title="异常"
              value={error}
              prefix={<ExclamationCircleOutlined />}
              valueStyle={{ color: "#ff4d4f" }}
            />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic
              title="CDN 域名"
              value={cdnCount}
              prefix={<CloudOutlined />}
              valueStyle={{ color: "#fa8c16" }}
            />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card>
            <Statistic
              title="OSS 直连"
              value={ossCount}
              prefix={<DatabaseOutlined />}
              valueStyle={{ color: "#1677ff" }}
            />
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card
            hoverable
            onClick={() => navigate("/certificates?ownership=mismatch")}
            style={{ cursor: "pointer" }}
          >
            <Statistic
              title="归属错配"
              value={mismatchCount}
              prefix={<WarningOutlined />}
              valueStyle={{ color: mismatchCount > 0 ? "#fa8c16" : "#52c41a" }}
            />
          </Card>
        </Col>
      </Row>
      {mismatchCount > 0 && (
        <Card
          style={{ marginTop: 16 }}
          title={<Typography.Text strong>账号归属错配（{mismatchCount}）</Typography.Text>}
          extra={<a onClick={() => navigate("/certificates?ownership=mismatch")}>在证书列表查看</a>}
          loading={loading}
        >
          <Table<CertificateItem>
            rowKey="id"
            dataSource={mismatched}
            columns={[
              { title: "域名", dataIndex: "domain", width: 240, ellipsis: true },
              {
                title: "部署",
                dataIndex: "deployTarget",
                width: 80,
                render: (v: string) => (
                  <Tag color={v === "cdn" ? "orange" : "blue"}>{v === "cdn" ? "CDN" : "OSS"}</Tag>
                ),
              },
              {
                title: "Bucket",
                dataIndex: "bucket",
                width: 170,
                ellipsis: true,
                render: (v: string) => v || "-",
              },
              {
                title: "账号归属",
                key: "ownership",
                render: (_: unknown, record: CertificateItem) => <OwnershipCell record={record} />,
              },
              {
                title: "状态",
                dataIndex: "status",
                width: 80,
                render: (s: string) => {
                  const m = statusMap[s as keyof typeof statusMap];
                  return m ? <Tag color={m.color}>{m.text}</Tag> : s;
                },
              },
            ]}
            pagination={{ pageSize: 10, hideOnSinglePage: true }}
            size="small"
          />
        </Card>
      )}
      <Card
        style={{ marginTop: 16 }}
        title={<Typography.Text strong>即将过期证书（30 天内）</Typography.Text>}
        loading={loading}
      >
        {expiringSoon.length === 0 ? (
          <Typography.Text type="secondary">暂无即将过期的证书</Typography.Text>
        ) : (
          <Table
            rowKey="id"
            dataSource={expiringSoon}
            columns={columns}
            pagination={false}
            size="small"
          />
        )}
      </Card>
    </div>
  );
}
