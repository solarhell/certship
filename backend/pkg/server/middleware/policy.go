package middleware

import (
	"slices"

	"github.com/solarhell/certship/pkg/api/certship/v1/certshipv1connect"
	"github.com/solarhell/certship/pkg/ctxadmin"
	"github.com/solarhell/certship/pkg/module/apikey"
)

// AccessLevel defines who is permitted to invoke an RPC procedure or doc endpoint.
type AccessLevel string

const (
	AccessAnonymous     AccessLevel = "anonymous"
	AccessUserOnly      AccessLevel = "user_only"
	AccessAuthenticated AccessLevel = "authenticated"
	AccessRead          AccessLevel = "read"
	AccessRenew         AccessLevel = "renew"
	AccessAdmin         AccessLevel = "admin"
)

// ProcedurePolicy defines authorization, audit classification, and self-describing doc metadata for one RPC.
type ProcedurePolicy struct {
	Procedure          string
	Service            string
	Action             string
	Access             AccessLevel
	IsWrite            bool
	Summary            string
	Description        string
	ExampleRequestJSON string
}

// 策略表里反复出现的服务名与说明文字。
const (
	serviceAPIKey              = "ApiKeyService"
	serviceAppSettings         = "AppSettingsService"
	serviceAuditLog            = "AuditLogService"
	serviceAuth                = "AuthService"
	serviceCertificate         = "CertificateService"
	serviceCloudAccount        = "CloudAccountService"
	serviceNotificationChannel = "NotificationChannelService"
	serviceRenewTask           = "RenewTaskService"
	serviceSystem              = "SystemService"
	descAdminRequired          = "需要 admin 权限。"
	exampleIDRequest           = `{"id":"..."}`
)

// policyTable 返回全部 RPC 的授权、审计与自描述文档策略，按固定顺序排列。
func policyTable() []ProcedurePolicy {
	return slices.Concat(authPolicies(), observabilityPolicies(), resourcePolicies(), settingsPolicies())
}

// authPolicies 是登录与 API Key 管理相关 RPC 的策略。
func authPolicies() []ProcedurePolicy {
	return []ProcedurePolicy{
		{
			Procedure:          certshipv1connect.AuthServiceLoginProcedure,
			Service:            serviceAuth,
			Action:             "Login",
			Access:             AccessAnonymous,
			IsWrite:            true,
			Summary:            "管理员用户名密码登录",
			Description:        "签发网页端管理员会话 JWT；外部 Agent 应直接使用 Bearer API Key。",
			ExampleRequestJSON: `{"username":"admin","password":"..."}`,
		},
		{
			Procedure:          certshipv1connect.AuthServiceChangePasswordProcedure,
			Service:            serviceAuth,
			Action:             "ChangePassword",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "修改当前管理员密码",
			Description:        "仅限人类管理员网页会话调用，API Key 不可调用。",
			ExampleRequestJSON: `{"oldPassword":"...","newPassword":"..."}`,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceListApiKeysProcedure,
			Service:            serviceAPIKey,
			Action:             "ListApiKeys",
			Access:             AccessUserOnly,
			IsWrite:            false,
			Summary:            "列出所有 API Key（脱敏）",
			Description:        "仅限网页管理员会话调用。",
			ExampleRequestJSON: `{}`,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceCreateApiKeyProcedure,
			Service:            serviceAPIKey,
			Action:             "CreateApiKey",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "创建新 API Key",
			Description:        "仅限网页管理员会话调用，返回仅显示一次的明文密钥。",
			ExampleRequestJSON: `{"name":"ops-agent","scopes":["read","renew"],"neverExpires":false,"expiresAt":"2027-03-07T00:00:00Z"}`,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceUpdateApiKeyProcedure,
			Service:            serviceAPIKey,
			Action:             "UpdateApiKey",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "更新 API Key 名称/权限/有效期",
			Description:        "仅限网页管理员会话调用，已撤销 Key 不可恢复。",
			ExampleRequestJSON: `{"id":"...","name":"ops-agent","scopes":["read"]}`,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceRotateApiKeyProcedure,
			Service:            serviceAPIKey,
			Action:             "RotateApiKey",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "重置（轮换）API Key 密钥",
			Description:        "原地生成新密钥并使旧密钥立刻失效，仅限网页管理员会话调用。",
			ExampleRequestJSON: exampleIDRequest,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceRevokeApiKeyProcedure,
			Service:            serviceAPIKey,
			Action:             "RevokeApiKey",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "撤销 API Key（不可逆）",
			Description:        "仅限网页管理员会话调用。",
			ExampleRequestJSON: exampleIDRequest,
		},
		{
			Procedure:          certshipv1connect.ApiKeyServiceDeleteApiKeyProcedure,
			Service:            serviceAPIKey,
			Action:             "DeleteApiKey",
			Access:             AccessUserOnly,
			IsWrite:            true,
			Summary:            "删除 API Key 记录",
			Description:        "删除 Key 本体，保留历史审计日志中的身份快照。",
			ExampleRequestJSON: exampleIDRequest,
		},
	}
}

// observabilityPolicies 是审计、系统状态、证书与续期任务相关 RPC 的策略。
func observabilityPolicies() []ProcedurePolicy {
	return []ProcedurePolicy{
		{
			Procedure:          certshipv1connect.AuditLogServiceListAuditLogsProcedure,
			Service:            serviceAuditLog,
			Action:             "ListAuditLogs",
			Access:             AccessAdmin,
			IsWrite:            false,
			Summary:            "分页查询 API 与管理活动审计日志",
			Description:        "支持按 actorType、apiKeyId、writesOnly、failuresOnly、action、resource、since/until 过滤。",
			ExampleRequestJSON: `{"limit":50,"writesOnly":true}`,
		},
		{
			Procedure:          certshipv1connect.SystemServiceGetSystemStatusProcedure,
			Service:            serviceSystem,
			Action:             "GetSystemStatus",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "获取服务版本、缓存状态与各云账号扫描覆盖摘要",
			Description:        "适合 Agent 在巡检开始时确认服务健康度和各阿里云账号连通性。",
			ExampleRequestJSON: `{}`,
		},
		{
			Procedure:          certshipv1connect.CertificateServiceListCertificatesProcedure,
			Service:            serviceCertificate,
			Action:             "ListCertificates",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "按条件筛选并分页列出证书与多云账号归属状态",
			Description:        "支持按 accountName、query、status（active/pending/error）、blockedOnly、unissuedOnly、issuesOnly、ownershipIssues、expiringWithinDays（仅统计已签发证书）、managed 筛选，返回 observedAt/fromCache/coverageComplete。",
			ExampleRequestJSON: `{"limit":50,"blockedOnly":true}`,
		},
		{
			Procedure:          certshipv1connect.CertificateServiceGetCertificateProcedure,
			Service:            serviceCertificate,
			Action:             "GetCertificate",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "获取单个域名的证书详情、归属拓扑与最近 5 条续期任务",
			Description:        "推荐 Agent 针对特定域名精查时调用，避免拉取全量列表。",
			ExampleRequestJSON: `{"domain":"www.grtfz.com"}`,
		},
		{
			Procedure:          certshipv1connect.CertificateServiceDiagnoseDomainProcedure,
			Service:            serviceCertificate,
			Action:             "DiagnoseDomain",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "对域名执行无副作用只读预检与线上真实 TLS 证书对比",
			Description:        "强制实时观测云端绑定、NS/Zone 归属、目标状态及 443 端口真实 TLS 指纹，不消耗 Let's Encrypt 配额。",
			ExampleRequestJSON: `{"domain":"www.grtfz.com"}`,
		},
		{
			Procedure:          certshipv1connect.CertificateServiceSetCertificateManagedProcedure,
			Service:            serviceCertificate,
			Action:             "SetCertificateManaged",
			Access:             AccessRenew,
			IsWrite:            true,
			Summary:            "暂停或恢复域名托管续期（支持 id 或 domain）",
			Description:        "恢复托管时会自动清除退避与阻塞原因。",
			ExampleRequestJSON: `{"domain":"www.grtfz.com","managed":true}`,
		},
		{
			Procedure:          certshipv1connect.RenewTaskServiceListRenewTasksProcedure,
			Service:            serviceRenewTask,
			Action:             "ListRenewTasks",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "按条件查询续期任务列表（默认轻量不内联完整日志）",
			Description:        "支持按 domain、status、since 过滤；需要完整步骤日志请调 GetRenewTask 或传 includeLogs:true。",
			ExampleRequestJSON: `{"limit":20,"domain":"www.grtfz.com","status":"failed"}`,
		},
		{
			Procedure:          certshipv1connect.RenewTaskServiceGetRenewTaskProcedure,
			Service:            serviceRenewTask,
			Action:             "GetRenewTask",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "获取单个续期任务详情与完整步骤日志",
			Description:        "返回任务状态、errorCode、failedAccount 与逐行执行时间线。",
			ExampleRequestJSON: exampleIDRequest,
		},
		{
			Procedure:          certshipv1connect.RenewTaskServiceCreateRenewTaskProcedure,
			Service:            serviceRenewTask,
			Action:             "CreateRenewTask",
			Access:             AccessRenew,
			IsWrite:            true,
			Summary:            "手动触发或幂等复用域名续期任务",
			Description:        "若该域名已有 pending/running 任务则直接返回该任务 id 并标记 reused:true；新创建任务会自动清零退避与阻塞。",
			ExampleRequestJSON: `{"domain":"www.grtfz.com","reason":"已补齐 RAM CAS 权限，触发重签"}`,
		},
	}
}

// resourcePolicies 是云账号与通知渠道相关 RPC 的策略。
func resourcePolicies() []ProcedurePolicy {
	return []ProcedurePolicy{
		{
			Procedure:          certshipv1connect.CloudAccountServiceListCloudAccountsProcedure,
			Service:            serviceCloudAccount,
			Action:             "ListCloudAccounts",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "列出已接入阿里云账号（仅返回名称、AK ID 与启用状态，不返回 Secret）",
			Description:        "用于了解多云账号矩阵命名与启用情况。",
			ExampleRequestJSON: `{}`,
		},
		{
			Procedure:          certshipv1connect.CloudAccountServiceRescanCloudAccountProcedure,
			Service:            serviceCloudAccount,
			Action:             "RescanCloudAccount",
			Access:             AccessRenew,
			IsWrite:            true,
			Summary:            "立即重新扫描指定阿里云账号下的资源",
			Description:        "触发单账号实时刷新。",
			ExampleRequestJSON: exampleIDRequest,
		},
		{
			Procedure:          certshipv1connect.CloudAccountServiceCreateCloudAccountProcedure,
			Service:            serviceCloudAccount,
			Action:             "CreateCloudAccount",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "添加阿里云账号配置",
			Description:        "需要 admin 权限，请求中的 accessKeySecret 在审计日志中会自动脱敏；可选填 fcRegions 开启指定地域的 FC 3.0 自定义域名扫描。",
			ExampleRequestJSON: `{"name":"阿里云 示例","accessKeyId":"LTAI...","accessKeySecret":"...","enabled":true,"fcRegions":["cn-hangzhou"]}`,
		},
		{
			Procedure:          certshipv1connect.CloudAccountServiceUpdateCloudAccountProcedure,
			Service:            serviceCloudAccount,
			Action:             "UpdateCloudAccount",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "更新阿里云账号配置",
			Description:        "需要 admin 权限；如需修改 FC 3.0 扫描地域请传入 fcRegions: {\"regions\": [...]}（不传则保持原值）。",
			ExampleRequestJSON: `{"id":"...","name":"阿里云 示例","enabled":true,"fcRegions":{"regions":["cn-hangzhou"]}}`,
		},
		{
			Procedure:          certshipv1connect.CloudAccountServiceDeleteCloudAccountProcedure,
			Service:            serviceCloudAccount,
			Action:             "DeleteCloudAccount",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "删除阿里云账号配置",
			Description:        descAdminRequired,
			ExampleRequestJSON: exampleIDRequest,
		},
		{
			Procedure:          certshipv1connect.NotificationChannelServiceListNotificationChannelsProcedure,
			Service:            serviceNotificationChannel,
			Action:             "ListNotificationChannels",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "列出告警通知渠道",
			Description:        "返回已配置的飞书通知渠道列表。",
			ExampleRequestJSON: `{}`,
		},
		{
			Procedure:          certshipv1connect.NotificationChannelServiceCreateNotificationChannelProcedure,
			Service:            serviceNotificationChannel,
			Action:             "CreateNotificationChannel",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "创建通知渠道",
			Description:        descAdminRequired,
			ExampleRequestJSON: `{"name":"运维群","type":"feishu","webhookUrl":"https://open.feishu.cn/...","enabled":true}`,
		},
		{
			Procedure:          certshipv1connect.NotificationChannelServiceUpdateNotificationChannelProcedure,
			Service:            serviceNotificationChannel,
			Action:             "UpdateNotificationChannel",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "更新通知渠道",
			Description:        descAdminRequired,
			ExampleRequestJSON: `{"id":"...","name":"运维群","enabled":true}`,
		},
		{
			Procedure:          certshipv1connect.NotificationChannelServiceDeleteNotificationChannelProcedure,
			Service:            serviceNotificationChannel,
			Action:             "DeleteNotificationChannel",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "删除通知渠道",
			Description:        descAdminRequired,
			ExampleRequestJSON: exampleIDRequest,
		},
	}
}

// settingsPolicies 是全局配置相关 RPC 的策略。
func settingsPolicies() []ProcedurePolicy {
	return []ProcedurePolicy{
		{
			Procedure:          certshipv1connect.AppSettingsServiceGetAppSettingsProcedure,
			Service:            serviceAppSettings,
			Action:             "GetAppSettings",
			Access:             AccessRead,
			IsWrite:            false,
			Summary:            "读取扫描周期、递归 DNS 与证书 profile 配置",
			Description:        "只读查看当前全局策略。",
			ExampleRequestJSON: `{}`,
		},
		{
			Procedure:          certshipv1connect.AppSettingsServiceUpdateAppSettingsProcedure,
			Service:            serviceAppSettings,
			Action:             "UpdateAppSettings",
			Access:             AccessAdmin,
			IsWrite:            true,
			Summary:            "更新扫描周期、递归 DNS 或证书 profile",
			Description:        descAdminRequired,
			ExampleRequestJSON: `{"scanInterval":"24h","dnsResolvers":"223.5.5.5:53,119.29.29.29:53","acmeProfile":"tlsserver"}`,
		},
	}
}

// AllPolicies returns a copy of all registered RPC procedure policies in deterministic order.
func AllPolicies() []ProcedurePolicy {
	return policyTable()
}

// LookupPolicy looks up the policy for an RPC procedure.
func LookupPolicy(procedure string) (ProcedurePolicy, bool) {
	table := policyTable()
	i := slices.IndexFunc(table, func(p ProcedurePolicy) bool { return p.Procedure == procedure })
	if i < 0 {
		return ProcedurePolicy{}, false
	}
	return table[i], true
}

// Allowed reports whether authCtx satisfies the required access level (fail-closed).
func Allowed(authCtx ctxadmin.AuthContext, access AccessLevel) bool {
	switch access {
	case AccessAnonymous:
		return true
	case AccessUserOnly:
		return authCtx.IsUser()
	case AccessAuthenticated:
		return authCtx.IsUser() || authCtx.IsAPIKey()
	case AccessRead:
		return authCtx.IsUser() || authCtx.HasScope(apikey.ScopeRead)
	case AccessRenew:
		return authCtx.IsUser() || authCtx.HasScope(apikey.ScopeRenew)
	case AccessAdmin:
		return authCtx.IsUser() || authCtx.HasScope(apikey.ScopeAdmin)
	default:
		return false
	}
}
