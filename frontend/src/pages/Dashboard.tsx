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
  ThunderboltOutlined,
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
import { renewDueWithin } from "@/utils/renewal";
import RenewPlanCell from "@/components/RenewPlanCell";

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
  const ossCount = live.filter((c) => c.deployTarget === "oss").length;
  const fcCount = live.filter((c) => c.deployTarget === "fc").length;
  const mismatched = live.filter(hasOwnershipMismatch);
  const mismatchCount = mismatched.length;

  // 与后端 GetSystemStatus.renewDueSoonCount 口径一致：托管中、7 天内到续期时间
  const expiringSoon = live
    .filter((c) => c.managed && renewDueWithin(c.renewAt, 7))
    .sort((a, b) => dayjs(a.renewAt).unix() - dayjs(b.renewAt).unix());

  const columns: ColumnsType<CertificateItem> = [
    { title: "域名", dataIndex: "domain" },
    {
      title: "部署",
      dataIndex: "deployTarget",
      width: 80,
      render: (v: string) => (
        <Tag color={v === "cdn" ? "orange" : v === "fc" ? "purple" : "blue"}>
          {v === "cdn" ? "CDN" : v === "fc" ? "FC" : "OSS"}
        </Tag>
      ),
    },
    {
      title: "Bucket / 地域",
      dataIndex: "bucket",
      render: (v: string, record: CertificateItem) =>
        v || (record.deployTarget === "fc" ? record.region : "-") || "-",
    },
    {
      title: "账号归属",
      key: "ownership",
      render: (_: unknown, record: CertificateItem) => <OwnershipCell record={record} compact />,
    },
    {
      title: "过期时间",
      dataIndex: "expiresAt",
      render: (v: string) => {
        if (!v) return <Tag color="error">无证书</Tag>;
        const days = dayjs(v).diff(dayjs(), "day");
        return (
          <Tag color={days <= 7 ? "error" : "warning"}>
            {dayjs(v).format("YYYY-MM-DD")}（{days}天后）
          </Tag>
        );
      },
    },
    {
      title: "计划续期",
      key: "renewAt",
      render: (_: unknown, record: CertificateItem) => <RenewPlanCell record={record} />,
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
        {fcCount > 0 && (
          <Col xs={12} sm={6}>
            <Card>
              <Statistic
                title="FC 3.0"
                value={fcCount}
                prefix={<ThunderboltOutlined />}
                valueStyle={{ color: "#722ed1" }}
              />
            </Card>
          </Col>
        )}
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
                  <Tag color={v === "cdn" ? "orange" : v === "fc" ? "purple" : "blue"}>
                    {v === "cdn" ? "CDN" : v === "fc" ? "FC" : "OSS"}
                  </Tag>
                ),
              },
              {
                title: "Bucket / 地域",
                dataIndex: "bucket",
                width: 170,
                ellipsis: true,
                render: (v: string, record: CertificateItem) =>
                  v || (record.deployTarget === "fc" ? record.region : "-") || "-",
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
        title={<Typography.Text strong>即将续期证书（7 天内到续期时间）</Typography.Text>}
        loading={loading}
      >
        {expiringSoon.length === 0 ? (
          <Typography.Text type="secondary">7 天内没有需要续期的证书</Typography.Text>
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
