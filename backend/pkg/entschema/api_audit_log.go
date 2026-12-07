package entschema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// ApiAuditLog records API Key activity and admin write actions.
type ApiAuditLog struct {
	ent.Schema
}

func (ApiAuditLog) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Table("t_api_audit_log"),
		entsql.WithComments(true),
	}
}

func (ApiAuditLog) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable().NotEmpty().DefaultFunc(uuid.NewString).Comment("主键 UUID"),
		field.Enum("actor_type").Values("api_key", "user").Comment("调用方类型：api_key / user"),
		field.String("actor_id").NotEmpty().Comment("API Key ID 或 User ID"),
		field.String("actor_name").NotEmpty().Comment("调用方名称快照"),
		field.String("key_prefix").Optional().Default("").Comment("API Key 前缀快照"),
		field.String("method").NotEmpty().Comment("RPC Procedure 或 HTTP 方法路径"),
		field.String("action").NotEmpty().Comment("业务动作名称"),
		field.Bool("is_write").Default(false).Comment("是否为写操作"),
		field.String("resource").Optional().Default("").Comment("目标资源（域名/Key/账号/任务 ID）"),
		field.Text("request_summary").Optional().Default("").Comment("脱敏后的请求摘要 JSON"),
		field.String("reason").Optional().Default("").Comment("调用原因（X-Audit-Reason 或请求 reason）"),
		field.String("status_code").NotEmpty().Comment("结果状态码（ok / permission_denied / invalid_argument 等）"),
		field.Text("error_message").Optional().Default("").Comment("错误摘要"),
		field.Int64("duration_ms").Default(0).Comment("请求耗时（毫秒）"),
		field.String("client_ip").Optional().Default("").Comment("来源 IP"),
		field.String("user_agent").Optional().Default("").Comment("User-Agent"),
		field.Time("created_at").Immutable().Default(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("创建时间"),
	}
}

func (ApiAuditLog) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("created_at"),
		index.Fields("actor_type", "actor_id", "created_at"),
		index.Fields("is_write"),
		index.Fields("status_code"),
		index.Fields("resource"),
		index.Fields("action"),
	}
}
