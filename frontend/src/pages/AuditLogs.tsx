import { useEffect, useState } from "react";
import { Card, Space } from "antd";
import { HistoryOutlined } from "@ant-design/icons";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  ApiKeyService,
  ListApiKeysRequestSchema,
  type ApiKeyItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/api_key_pb";
import { transport } from "@/api/transport";
import AuditLogTable from "@/components/AuditLogTable";

export default function AuditLogs() {
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);

  useEffect(() => {
    let active = true;
    const client = createClient(ApiKeyService, transport);
    void client
      .listApiKeys(create(ListApiKeysRequestSchema, {}))
      .then((res) => {
        if (active) setApiKeys([...res.apiKeys]);
      })
      .catch(() => {
        // non-blocking filter population
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <Card
      title={
        <Space>
          <HistoryOutlined />
          <span>API 与管理活动审计日志</span>
        </Space>
      }
    >
      <AuditLogTable apiKeys={apiKeys} />
    </Card>
  );
}
