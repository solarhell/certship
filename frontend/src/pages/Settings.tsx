import { useEffect, useState } from "react";
import { Card, Form, Input, Button, Spin, App, Radio, Space, Typography } from "antd";
import { createClient } from "@connectrpc/connect";
import { create } from "@bufbuild/protobuf";
import {
  type AcmeProfile,
  AppSettingsService,
  GetAppSettingsRequestSchema,
  UpdateAppSettingsRequestSchema,
} from "@buf/certship_api.bufbuild_es/certship/v1/app_settings_pb";
import { transport } from "@/api/transport";
import { formatError } from "@/utils/error";

export default function Settings() {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [profiles, setProfiles] = useState<AcmeProfile[]>([]);

  const client = createClient(AppSettingsService, transport);

  useEffect(() => {
    client
      .getAppSettings(create(GetAppSettingsRequestSchema, {}))
      .then((data) => {
        setProfiles(data.acmeProfiles);
        form.setFieldsValue({
          scanInterval: data.scanInterval,
          dnsResolvers: data.dnsResolvers,
          acmeProfile: data.acmeProfile,
        });
      })
      .catch((err) => message.error(`加载设置失败:${formatError(err)}`))
      .finally(() => setLoading(false));
  }, [form, client, message]);

  interface SettingsForm {
    scanInterval: string;
    dnsResolvers: string;
    acmeProfile: string;
  }

  const onFinish = async (values: SettingsForm) => {
    setSaving(true);
    try {
      await client.updateAppSettings(create(UpdateAppSettingsRequestSchema, values));
      message.success("保存成功");
    } catch (err) {
      message.error(`保存失败:${formatError(err)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card title="系统设置">
      <Spin spinning={loading}>
        <Form form={form} layout="vertical" onFinish={onFinish} style={{ maxWidth: 600 }}>
          <Form.Item
            name="scanInterval"
            label="扫描间隔"
            rules={[{ required: true, message: "请输入扫描间隔" }]}
            tooltip="Go duration 格式，例如 10m、15m、1h"
          >
            <Input placeholder="10m" />
          </Form.Item>
          <Form.Item
            name="acmeProfile"
            label="证书 profile"
            rules={[{ required: true, message: "请选择证书 profile" }]}
            tooltip="续期时间不需要配置：优先按 CA 的 ARI 建议窗口，否则在到期前 min(寿命/3, 30 天) 续期"
            extra="只影响之后新签发的证书"
          >
            <Radio.Group>
              <Space orientation="vertical">
                {profiles.map((p) => (
                  <Radio key={p.name} value={p.name}>
                    <Typography.Text code>{p.name}</Typography.Text> {p.description}{" "}
                    <Typography.Link href={p.url} target="_blank" rel="noreferrer">
                      说明
                    </Typography.Link>
                  </Radio>
                ))}
              </Space>
            </Radio.Group>
          </Form.Item>
          <Form.Item
            name="dnsResolvers"
            label="DNS 解析器"
            rules={[{ required: true, message: "请输入至少一个解析器" }]}
            tooltip="做 zone 探测和 DNS-01 校验时使用，逗号分隔的 host 或 host:port。不走系统解析器是有意的：服务器上的 DNS 若指向内网或被劫持，会让 zone 判定张冠李戴"
          >
            <Input placeholder="223.5.5.5:53,119.29.29.29:53" />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={saving}>
              保存设置
            </Button>
          </Form.Item>
        </Form>
      </Spin>
    </Card>
  );
}
