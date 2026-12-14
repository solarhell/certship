package entschema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Domain holds local management intent, issued material and task state.
type Domain struct {
	ent.Schema
}

func (Domain) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Table("t_domain"),
		entsql.WithComments(true),
	}
}

func (Domain) Fields() []ent.Field {
	return append(domainFields(), ariFields()...)
}

func domainFields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable().NotEmpty().DefaultFunc(newID).Comment("主键 UUID"),

		field.String("domain").NotEmpty().Comment("自定义域名"),
		field.Time("issued_at").Optional().Nillable().Comment("证书颁发时间"),
		field.Time("expires_at").Optional().Nillable().Comment("证书过期时间"),

		field.Text("cert_pem").Optional().Comment("证书 PEM 内容"),
		field.Text("key_pem").Optional().Comment("证书私钥 PEM 内容"),

		field.Enum("status").
			Values("pending", "active", "error").
			Default("pending").
			Comment("证书状态：pending=待颁发，active=有效，error=错误"),

		field.Bool("managed").
			Default(true).
			Comment("是否由 certship 托管签发/续期,false=暂停托管(证书由别处管理)"),

		// ---- 失败退避 ----

		field.Int("retry_count").
			Default(0).
			Min(0).
			Comment("连续失败次数,成功后清零"),

		field.Time("next_retry_at").
			Optional().
			Nillable().
			Comment("下次允许重试的时间,未到不建续期任务"),

		field.Enum("error_kind").
			Values("none", "transient", "permanent", "rate_limited").
			Default("none").
			Comment("最近一次错误的分类：transient=可重试，permanent=需人工介入，rate_limited=被限速"),

		// ---- 告警去噪 ----

		field.String("notified_state").
			Optional().
			Comment("上次已通知的状态(ok/failed/blocked),用于只在状态变化时告警"),

		field.Time("last_notified_at").
			Optional().
			Nillable().
			Comment("上次发出告警的时间,用于持续失败时按递增间隔提醒"),

		field.Text("error_message").
			Optional().
			Comment("最近一次错误信息"),

		field.String("error_code").
			Optional().
			Default("").
			Comment("最近一次结构化错误码"),

		field.String("failed_account").
			Optional().
			Default("").
			Comment("最近一次失败关联的云账号名称"),

		field.Text("blocked_reason").
			Optional().
			Default("").
			Comment("无法自动续期的阻塞原因(如 DNS 不在阿里云/未添加对应账号),非空表示跳过续期"),

		field.Time("created_at").Immutable().Default(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("创建时间"),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("更新时间"),
	}
}

// ariFields 是 ARI(RFC 9773)续期建议,仅针对 certship 本地签发且已部署的那张证书。
func ariFields() []ent.Field {
	return []ent.Field{
		field.String("ari_cert_id").
			Optional().
			Default("").
			Comment("ARI 状态所属证书的 ARI 证书 ID,本地证书更换后清空"),

		field.Time("ari_window_start").
			Optional().
			Nillable().
			Comment("CA 建议续期窗口起点"),

		field.Time("ari_window_end").
			Optional().
			Nillable().
			Comment("CA 建议续期窗口终点"),

		field.Time("ari_renew_at").
			Optional().
			Nillable().
			Comment("在建议窗口内选定的续期时刻,窗口不变时沿用"),

		field.String("ari_explanation_url").
			Optional().
			Default("").
			Comment("CA 对续期建议的说明链接,通常在吊销或事故时出现"),

		field.Time("ari_checked_at").
			Optional().
			Nillable().
			Comment("最近一次成功获取 ARI 建议的时间"),

		field.Time("ari_next_check_at").
			Optional().
			Nillable().
			Comment("下次允许查询 ARI 的时间,遵循 CA 的 Retry-After"),

		field.Text("ari_error").
			Optional().
			Default("").
			Comment("最近一次查询 ARI 的错误,成功后清空"),
	}
}

func (Domain) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("domain").Unique(),
		index.Fields("expires_at"),
		index.Fields("status"),
		index.Fields("next_retry_at"),
	}
}
