import dayjs from "dayjs";

/** 续期依据的展示文案与颜色，取值与后端 renewal.Basis / renew_task.renew_basis 一致。 */
export const renewBasisMeta: Record<string, { text: string; color: string; hint: string }> = {
  missing: { text: "云上无证书", color: "red", hint: "下一轮扫描即签发部署" },
  expired: { text: "已过期", color: "red", hint: "下一轮扫描即续期" },
  ari: { text: "CA 建议", color: "blue", hint: "按 CA 的 ARI（RFC 9773）建议窗口续期" },
  lifetime: { text: "寿命比例", color: "default", hint: "到期前 min(寿命/3, 30 天) 续期" },
  undeployed: {
    text: "待补部署",
    color: "orange",
    hint: "本地已有更新的证书，下一轮扫描直接部署，不重新签发",
  },
  unknown: { text: "未知", color: "default", hint: "暂未读到云上证书信息，读到后再排期" },
  manual: { text: "手动", color: "purple", hint: "手动触发" },
};

export function renewBasisLabel(basis: string): string {
  return renewBasisMeta[basis]?.text ?? (basis || "-");
}

/** 判断计划续期时间是否在 days×24 小时内（含已到期），与后端 Due(now+7d) 口径一致，不受夏令时影响。 */
export function renewDueWithin(renewAt: string, days: number): boolean {
  return !!renewAt && !dayjs(renewAt).isAfter(dayjs().add(days * 24, "hour"));
}
