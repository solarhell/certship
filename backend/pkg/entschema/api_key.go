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

// ApiKey stores scoped bearer keys for external Agent / automation callers.
type ApiKey struct {
	ent.Schema
}

func (ApiKey) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Table("t_api_key"),
		entsql.WithComments(true),
	}
}

func (ApiKey) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable().NotEmpty().DefaultFunc(uuid.NewString).Comment("主键 UUID"),
		field.String("name").NotEmpty().Comment("API Key 名称"),
		field.String("description").Optional().Default("").Comment("用途说明"),
		field.String("key_prefix").NotEmpty().Comment("脱敏前缀，如 cs_xxxxxxxxx"),
		field.String("key_hash").Unique().NotEmpty().Comment("完整明文 Key 的 SHA-256 十六进制哈希"),
		field.JSON("scopes", []string{}).Comment("授权范围列表：read / renew / admin"),
		field.Bool("never_expires").Default(false).Comment("是否永不过期"),
		field.Time("expires_at").Optional().Nillable().Comment("UTC 过期时间"),
		field.Enum("status").Values("active", "revoked").Default("active").Comment("密钥状态：active / revoked"),
		field.Time("revoked_at").Optional().Nillable().Comment("撤销时间"),
		field.Time("last_used_at").Optional().Nillable().Comment("最近使用时间"),
		field.String("last_used_ip").Optional().Default("").Comment("最近使用来源 IP"),
		field.Int64("use_count").Default(0).Comment("累计调用次数"),
		field.String("created_by").NotEmpty().Comment("创建者用户名"),
		field.Time("created_at").Immutable().Default(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("创建时间"),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("更新时间"),
	}
}

func (ApiKey) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("status"),
		index.Fields("created_at"),
		index.Fields("expires_at"),
	}
}
