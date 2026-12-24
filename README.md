# certship

自动为阿里云 OSS / CDN / 函数计算 FC 3.0 自定义域名签发并续期 SSL 证书的服务，带 Web 管理界面。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

## 特性

- **自动发现**：并列扫描 OSS bucket 自定义域名、CDN 加速域名与按账号配置的 FC 3.0 地域自定义域名，合并成一份云上现状
- **自动签发**：通过 Let's Encrypt + 阿里云 DNS（AliDNS）DNS-01 校验签发证书
- **自动部署**：签发后自动上传到阿里云 OSS 自定义域名 / CDN / FC 3.0 自定义域名（域名出现在 CDN 上就部署到 CDN，bucket / FC 视为回源源站；FC 采用 Read-Modify-Write 更新证书并完整保留路由、TLS、WAF、CORS、鉴权配置）
- **自动续期**：内置调度器定时扫描，优先遵循 CA 的 ARI（RFC 9773）续期建议，否则按证书寿命比例续期，证书有效期缩短到 45 天也不用改配置
- **证书 profile**：可选 Let's Encrypt `classic` 或 `tlsserver`（45 天证书），续期订单声明替换旧证书（不计入签发配额）
- **云端资源为准**：每次刷新都从阿里云获取当前资源，已删除的 bucket / 域名自动退出列表和续期范围
- **三平面账号归属与错配诊断**：同步扫描 OSS、CDN 与 AliDNS 托管 Zone，对照公网权威 NS 自动识别跨账号混配（`cross_account_dns`、`cross_account_cdn_oss`）和未接入/外部 DNS（`dns_external`、`dns_account_missing` 等），跨账号时自动选用持有 Zone 的云账号执行 DNS-01
- **结构化错误码与只读预检**：将云侧与 ACME 错误归类为机器可读 `errorCode`（如 `oss_cas_permission_denied`），并通过 `DiagnoseDomain` 提供无副作用预检、续期计划说明与公网 443 TLS 观测（证书指纹、TLS 版本、密钥交换组及是否为后量子混合算法）
- **并发续期**：DNS-01 挑战等待 TXT 传播的时间可以重叠，批量续期不再是串行等待
- **多账号**：支持配置多个阿里云 AccessKey，管理多套独立的 OSS / CDN / AliDNS 资源
- **Agent 优先 API 与自描述文档**：内置分权 `cs_` Bearer API Key（`read` / `renew` / `admin`）、带鉴权且按权限动态裁剪的 `GET /llms.txt` 与 `GET /openapi.json`、健康检查 `GET /healthz`，外部 Agent 无需登录浏览器即可读取文档并闭环排障
- **Web UI**：仪表盘、证书管理（含诊断与归属筛选）、续期任务、云账号、通知渠道、API 密钥、API 与管理活动审计日志、系统设置
- **通知**：续期成功/失败推送到飞书（Lark），按状态变化去噪并附带错误码与任务 ID 锚点
- **审计**：自动记录全部 API Key 读写调用（含 `X-Audit-Reason` 与敏感字段脱敏）及管理员写操作，定时清理 90 天以前记录

## 数据来源与托管状态

阿里云是当前资源的唯一事实来源。数据库不维护另一套资源清单或下线、确认、归档流程。

| 数据 | 来源与用途 |
| --- | --- |
| 当前 bucket、区域、自定义域名、CDN 绑定、部署账号与目标 | 每次刷新从 OSS / CDN 获取；删除后立即退出当前列表和自动续期范围 |
| 线上已部署证书及有效期 | 从实际部署侧获取，不使用本地签发证书的日期替代 |
| 暂停托管、连续失败次数、重试时间、错误与通知状态 | 本地持久保存，表达 certship 的管理意图和任务状态 |
| certship 签发的证书、私钥、ACME 账号身份 | 本地持久保存；先保存签发材料再部署，部署失败后可复用 |
| 续期任务、执行日志、登录令牌 | 本地审计记录，保留操作证据 |

每次界面刷新和定时扫描都重新查询云端。并发任务可共享最长 30 秒的进程内观测，账号变更会使缓存失效；签发前和写入前另行核验实际绑定和账号是否启用。跨账号的 OSS 与 CDN 绑定分别保留所属账号，CDN 部署优先。

必须完整获取所有分页、bucket CNAME 和线上证书后才返回当前列表。查询失败明确报错，不会用旧 DB 记录补齐，更不会把权限不足或超时当成资源已删除。CDN 查询不完整时，不会将部署目标降级为 OSS；线上证书查询失败时，不会据此重新签发。

数据库只保存本地托管设置、签发材料和任务状态。资源位置、发现来源及线上证书直接来自云端观测；域名重新出现时可以复用已保存的托管设置和签发材料。

## 续期时间怎么定

证书列表、仪表盘、诊断与调度器用同一套规则（`backend/internal/renewal`），每个域名都能看到计划续期时间和依据：

| 依据 | 条件 | 续期时间 |
| --- | --- | --- |
| `missing` / `expired` | 云上没有证书或已过期 | 下一轮扫描 |
| `undeployed` | 本地已签发的证书比云上的晚到期 1 小时以上，且它自己没到续期时间（上次部署没成功） | 下一轮扫描，直接部署本地证书，不重新签发 |
| `ari` | 云上就是 certship 签发的那张，且 CA 的 ARI 建议在 48 小时内获取过 | 在建议窗口内随机选定并持久化的时刻 |
| `lifetime` | 其他情况（外来证书、CA 不提供 ARI 或查询失败） | 到期前 min(寿命 ÷ 3, 30 天) |
| `unknown` | 暂未读到云上证书信息 | 不排期，读到后再定 |

寿命比例让 90 / 64 / 45 天证书分别提前 30 / 约 21 / 15 天续期，Let's Encrypt 逐步缩短有效期时不需要调配置。
ARI 按 CA 的 `Retry-After` 查询（限定 1～24 小时），查询失败只记录在域名上，不影响续期。
CA 把窗口明显提前（通常是计划吊销）时，会推送飞书通知并附上 CA 的说明链接，并按更新后的窗口重新排期续期。

续期订单通过 `replaces` 声明替换上一张证书，Let's Encrypt 不把这类订单计入签发配额；
任务记录续期依据、证书 profile 与被替换证书的 ID。

## 失败是怎么处理的

签发和部署是解耦的两步：部署前先确认目标侧还认这个域名（OSS 查 cname 是否还绑着、CDN 查是否 online），
预检不过就绝不去 ACME 签证书；证书够新时重试只重跑部署，不重新签发。所以"签发成功、部署失败"的域名
反复重试也不会消耗 Let's Encrypt 配额。

错误按类型分流：域名归属校验失败、AK 失效这类**永久错误**直接写入阻塞原因并停止自动重试；
网络抖动、服务端 5xx 这类**可重试错误**按指数退避，试满次数后转人工；**被限速**时等待超过一个扫描周期，
避免每日重试持续撑满 CA 的滚动窗口。阻塞后在界面上手动点一次"续期"即可解除。

告警只在状态变化时推送（首次失败、恢复正常），持续异常每周提醒一次，不会每轮刷屏。

## Roadmap

- [ ] 支持 Cloudflare 托管域名：为 Cloudflare 免费版 Universal SSL 未覆盖的多级子域（如 `*.foo.example.com`）自动签发证书
- [ ] 更多部署目标
- [ ] docker-compose / systemd 部署模板

## 快速开始

### 前置

- 阿里云 AccessKey，需有以下权限：
  - **AliDNS**：读写 DNS 记录（用于 Let's Encrypt DNS-01 校验）
  - **OSS**：管理 Bucket 自定义域名及证书
  - **CDN**：管理加速域名及证书
  - **数字证书管理服务（CAS / `yundun-cert`）**：OSS `PutCname` 绑定证书时内部需要托管证书权限
  - **函数计算 FC 3.0**（可选，仅账号配置了 `fcRegions` 时需要）：读写自定义域名（`fc:ListCustomDomains`、`fc:GetCustomDomain`、`fc:UpdateCustomDomain`）

最小权限自定义 RAM 策略示例：

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdn:DescribeUserDomains",
        "cdn:DescribeCdnDomainDetail",
        "cdn:DescribeDomainCertificateInfo",
        "cdn:SetCdnDomainSSLCertificate"
      ],
      "Resource": ["*"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "oss:ListBuckets",
        "oss:GetBucketInfo",
        "oss:ListCname",
        "oss:PutCname"
      ],
      "Resource": ["acs:oss:*:*:*"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "alidns:DescribeDomains",
        "alidns:DescribeDomainInfo",
        "alidns:DescribeDomainRecords",
        "alidns:AddDomainRecord",
        "alidns:DeleteDomainRecord"
      ],
      "Resource": ["*"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "yundun-cert:CreateSSLCertificate",
        "yundun-cert:DescribeSSLCertificatePublicKeyDetail",
        "yundun-cert:DescribeSSLCertificatePrivateKey"
      ],
      "Resource": ["*"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "fc:ListCustomDomains",
        "fc:GetCustomDomain",
        "fc:UpdateCustomDomain"
      ],
      "Resource": ["*"]
    }
  ]
}
```

### 后端

```bash
cd backend

# 初始化数据库（首次）
createdb certship

# 复制配置
cp configs/config.example.toml configs/config.toml
# 编辑 configs/config.toml 填入数据库连接信息

# 安装 just（brew install just）并安装工具链（首次）
cd backend && just init

# 本地构建并运行
just build-local
./certship --config configs/config.toml --addr 127.0.0.1:8080
```

首次启动时，certship 会自动创建管理员账号 `admin` 并将**随机生成的初始密码打印到日志**，登录后请立即修改：

```
WARN  已创建默认管理员账号，请立即登录并修改密码。此密码仅显示一次。
      username=admin password=xxxxxxxxxxxxxxxxxxxxxxxx
```

### 前端

```bash
cd frontend

# 安装依赖
vp i

# 开发模式（默认请求同源 /api，通过 vite 代理转发到后端）
vp dev

# 生产构建
# 若前后端非同源，先创建 .env.production.local 写 VITE_API_BASE
vp build
```

### 配置

`backend/configs/config.toml` 当前只需填数据库连接信息，其它配置均在 Web UI 中管理并存入数据库：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| 扫描间隔 | `10m` | 一个完整周期：扫描云上现状 → 加载托管设置 → 补部署 → 刷新 ARI → 续期 |
| 证书 profile | `classic` | `classic` 为 Let's Encrypt 默认证书（有效期随 CA 计划缩短）；`tlsserver` 为不含 CN 的 45 天证书。续期时间见「续期时间怎么定」 |
| DNS 解析器 | `223.5.5.5:53,119.29.29.29:53` | zone 探测与 DNS-01 校验使用的递归 DNS，逗号分隔 |

首次启动会自动创建这行配置并落默认值，不需要手工往库里插数据。

DNS 解析器之所以要显式配置而不是用系统的：服务器上的 `/etc/resolv.conf` 可能指向内网 DNS 或被劫持，
拿到的 SOA/NS 与公网不一致，会让 zone 判定张冠李戴——而这个判定直接决定用哪个云账号做 DNS-01 挑战。
zone 探测、NS 归属校验、TXT 传播检查三处用的是同一组解析器，结论不会互相打架。

表结构由启动时的自动迁移维护，schema 删掉的列会一并删除。升级前用只读命令核对将执行的 DDL：

```bash
./certship migrate-preview --config configs/config.toml
```

ACME 的注册邮箱与目录地址固定在代码里（`internal/acme/manager.go`），不对外暴露：
目录地址是全局的，改成 staging 会让**所有**域名签出不被信任的证书并自动部署到线上，
而且 ACME 账号绑定 CA，切换后存量注册信息立刻失效。需要演练就另起一个实例连独立的库。

```toml
[database]
host = "127.0.0.1"
port = 5432
username = "certship"
password = "your-password"
db = "certship"
```

完整字段见 [`backend/configs/config.example.toml`](backend/configs/config.example.toml)。

## Agent API 访问与活动审计

除了 Web 管理界面，CertShip 原生支持外部 AI Agent 通过 Connect RPC JSON（`POST /certship.v1.<Service>/<Method>`）直接接入：

1. 在控制台「API 密钥」页面创建密钥（`cs_...` 前缀，库内仅存前缀与 SHA-256 哈希，支持设置过期时间或显式永不过期，支持编辑、重置、撤销与删除）。
2. 按需授予 `read`（查询、预检、状态）、`renew`（续期、托管开关、重扫）、`admin`（云账号、通知、配置管理、审计查看）；API Key 禁止管理密钥自身或修改密码。
3. 将密钥通过 `Authorization: Bearer <API_KEY>` 传入，Agent 可先拉取自描述文档再开始操作（文档按当前密钥 Scope 动态过滤）：
   - `GET /llms.txt`：面向 Agent 的 Markdown 接口手册与调用示例
   - `GET /openapi.json`：基于 Protobuf 反射实时生成的 OpenAPI 3.1.0 规范
   - `GET /healthz`：服务版本与健康状态检查
4. 支持在请求头附带 `X-Audit-Reason` 记录调用意图，所有 API Key 调用与网页管理员写操作均保存在「API 活动」审计流中并自动脱敏密钥与密码（保留 90 天）。

## 项目结构

```
backend/
  cmd/certship/        # 入口
  internal/
    apiserver/         # HTTP/Connect-RPC server
    daemon/            # 续期调度 daemon 与审计日志清理
    discovery/         # OSS / CDN / FC / AliDNS 跨账号扫描与归属错配判定
    renewerr/          # 结构化错误码与退避分流
    acme/              # Let's Encrypt 集成
    alidns/            # 阿里云 DNS 操作与权威 NS 探测
    oss/, cdn/, fc/    # 阿里云 OSS / CDN / FC 3.0 扫描与部署
    notify/            # 飞书通知
    config/            # 配置加载
  pkg/
    api/, ent/         # 自动生成（buf、ent）
    apidocs/           # 按 Scope 动态裁剪的 /llms.txt 与 /openapi.json 文档服务
    audit/             # 审计日志入库与请求摘要脱敏
    entschema/         # ent schema 定义
    logic/             # RPC handler 实现（auth/apikey/auditlog/certificate/cloudaccount/renewtask/system/...）
    module/            # 通用模块（apikey, password, jwt 等）
    server/middleware/ # 统一鉴权、RPC Scope 策略与审计拦截器
  proto/               # protobuf 定义（Buf v2 本地插件生成 Go 与前端 TS 代码，零 BSR 依赖）
frontend/
  src/                 # React 应用（Vite+ / Ant Design 6 / ConnectRPC）
```

## ACME 账号与 DNS 校验

ACME 注册信息使用 Lego v5 格式，账号记录损坏或缺少私钥时直接报错。已有账号的私钥和 CA 账号地址用于维持原有签发身份。

相同 DNS 解析器配置下，证书签发并发执行。修改解析器配置后，新签发等待原配置的在途签发结束，避免 Lego 的全局 DNS client 在签发中途变更。DNS-01 以权威 DNS 的 TXT 传播结果为准，避免递归解析器的 NXDOMAIN 负缓存阻塞挑战。

## 开发

RPC 后端使用 [Connect Go v2](https://connectrpc.com/docs/go/migrating-to-v2/)。Proto 代码生成统一采用 Buf v2 本地插件（零 BSR 推送与远程插件）：Go 插件由 `backend/go.mod` 的 `tool` 指令锁定，前端插件由 `frontend/package.json` 的 `@bufbuild/protoc-gen-es` 锁定，修改 `.proto` 后执行 `cd backend && just proto` 同步刷新 `backend/pkg/api/` 与 `frontend/src/gen/`。

```bash
# 后端 lint（go vet + golangci-lint，规则为 solarhell/golangci-config 统一配置，勿改 backend/.golangci.yml）
cd backend && just lint

# ent schema 修改后重新生成
just ent
```

## License

[MIT](./LICENSE)

### 数据一致性回归

`go test -race ./...` 覆盖资源清单为空、分页/查询不完整、CDN 降级保护、跨账号部署、云端证书日期优先和并发任务缓存等场景。

本地 PostgreSQL 上可额外验证托管意图保留、部署失败后复用签发材料、任务并发领取、扫描周期补部署，以及证书列表的筛选、排序与 DNS 归属诊断。测试自动创建并删除独立数据库或 schema，阿里云由测试内的假服务代替，不调用真实阿里云或 ACME：

```bash
CERTSHIP_TEST_POSTGRES_DSN='host=127.0.0.1 port=5432 user=postgres password=test dbname=postgres sslmode=disable' go test -race ./internal/daemon ./pkg/logic/... ./pkg/server/...
```
