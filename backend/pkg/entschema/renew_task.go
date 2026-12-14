package entschema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/solarhell/certship/pkg/model"
)

// RenewTask 证书续期任务，一个任务只对应一个域名
type RenewTask struct {
	ent.Schema
}

func (RenewTask) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Table("t_renew_task"),
		entsql.WithComments(true),
	}
}

func (RenewTask) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable().NotEmpty().DefaultFunc(newID).Comment("主键 UUID"),

		field.String("domain").NotEmpty().Comment("关联的域名"),

		field.Enum("status").
			Values("pending", "running", "success", "failed").
			Default("pending").
			Comment("任务状态：pending=待执行，running=执行中，success=成功，failed=失败"),

		field.Enum("trigger").
			Values("auto", "manual").
			Default("auto").
			Comment("触发方式：auto=自动，manual=手动"),

		field.Enum("renew_basis").
			Values("missing", "expired", "ari", "lifetime", "undeployed", "manual").
			Optional().
			Comment("续期依据：missing=云上无证书，expired=已过期，ari=CA 建议窗口，lifetime=寿命比例，undeployed=本地更新证书待部署，manual=手动；引入该字段前的历史任务为空"),

		field.String("profile").
			Optional().
			Default("").
			Comment("签发时向 CA 申请的证书 profile,复用已有证书时为空"),

		field.String("replaces_cert_id").
			Optional().
			Default("").
			Comment("订单声明替换的旧证书 ARI 证书 ID,未声明或被 CA 拒绝时为空"),

		field.JSON("log", []model.TaskLogEntry{}).
			Optional().
			Comment("执行日志"),

		field.Text("error_message").
			Optional().
			Comment("失败原因"),

		field.String("error_code").
			Optional().
			Default("").
			Comment("结构化失败错误码"),

		field.String("failed_account").
			Optional().
			Default("").
			Comment("失败关联的云账号名称"),

		field.Time("started_at").Optional().Nillable().Comment("开始执行时间"),
		field.Time("finished_at").Optional().Nillable().Comment("完成时间"),

		field.Time("created_at").Immutable().Default(time.Now).Annotations(entsql.Default("CURRENT_TIMESTAMP")).Comment("创建时间"),
	}
}

func (RenewTask) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("status"),
		index.Fields("created_at"),
		index.Fields("domain", "created_at"),
		index.Fields("status", "created_at"),
	}
}
