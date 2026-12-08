// Package audit extracts redacted request summaries and records API / admin activity logs.
package audit

import (
	"context"
	json "encoding/json/v2"
	"net/url"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent/apiauditlog"
)

const (
	maxSummaryLen = 2048
	maxReasonLen  = 256
	maxErrorLen   = 1024
	maxUALen      = 256
)

// Entry represents a single audit log record to persist.
type Entry struct {
	ActorType      apiauditlog.ActorType
	ActorID        string
	ActorName      string
	KeyPrefix      string
	Method         string
	Action         string
	IsWrite        bool
	Resource       string
	RequestSummary string
	Reason         string
	StatusCode     string
	ErrorMessage   string
	DurationMs     int64
	ClientIP       string
	UserAgent      string
}

// ExtractMetadata extracts target resource, optional reason field, and redacted JSON summary from a protobuf message.
func ExtractMetadata(msg proto.Message) (string, string, string) {
	if msg == nil {
		return "", "{}", ""
	}
	ref := msg.ProtoReflect()
	if !ref.IsValid() {
		return "", "{}", ""
	}

	summary := make(map[string]any)
	var domainVal, idVal, nameVal, reason string

	ref.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		name := string(fd.Name())
		jsonName := fd.JSONName()

		switch {
		case isSecretField(name):
			summary[jsonName] = "[REDACTED]"
		case strings.Contains(strings.ToLower(name), "webhook_url") && fd.Kind() == protoreflect.StringKind && !fd.IsList():
			summary[jsonName] = redactURL(v.String())
		default:
			summary[jsonName] = reflectValue(fd, v)
		}

		if fd.Kind() == protoreflect.StringKind && !fd.IsList() {
			s := strings.TrimSpace(v.String())
			switch name {
			case "domain":
				domainVal = s
			case "id":
				idVal = s
			case "name":
				nameVal = s
			case "reason":
				reason = s
			}
		}
		return true
	})

	var resource string
	switch {
	case domainVal != "":
		resource = domainVal
	case idVal != "":
		resource = idVal
	case nameVal != "":
		resource = nameVal
	default:
	}

	encoded, err := json.Marshal(summary)
	if err != nil {
		return resource, "{}", reason
	}
	return resource, truncate(string(encoded), maxSummaryLen), truncate(reason, maxReasonLen)
}

func isSecretField(name string) bool {
	lower := strings.ToLower(name)
	for _, needle := range []string{"password", "secret", "token", "key_pem", "cert_pem", "plain_key"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[REDACTED_URL]"
	}
	return u.Scheme + "://" + u.Host + "/..."
}

func reflectValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) any {
	if fd.IsList() {
		list := v.List()
		out := make([]any, 0, min(list.Len(), 20))
		for i := range min(list.Len(), 20) {
			out = append(out, scalarValue(fd, list.Get(i)))
		}
		return out
	}
	if fd.IsMap() {
		return "[map]"
	}
	return scalarValue(fd, v)
}

func scalarValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) any {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return v.Bool()
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return v.Int()
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return v.Uint()
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return v.Float()
	case protoreflect.StringKind:
		return truncate(v.String(), 256)
	case protoreflect.BytesKind:
		return "[bytes]"
	case protoreflect.EnumKind:
		return int32(v.Enum())
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return "[message]"
	default:
		return nil
	}
}

// Record persists an audit log entry if the database client is active.
func Record(ctx context.Context, entry Entry) {
	if !database.HasClient() || entry.ActorID == "" {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	err := database.GetClient().APIAuditLog.Create().
		SetActorType(entry.ActorType).
		SetActorID(entry.ActorID).
		SetActorName(defaultIfEmpty(entry.ActorName, entry.ActorID)).
		SetKeyPrefix(entry.KeyPrefix).
		SetMethod(entry.Method).
		SetAction(entry.Action).
		SetIsWrite(entry.IsWrite).
		SetResource(truncate(entry.Resource, 256)).
		SetRequestSummary(truncate(entry.RequestSummary, maxSummaryLen)).
		SetReason(truncate(entry.Reason, maxReasonLen)).
		SetStatusCode(entry.StatusCode).
		SetErrorMessage(truncate(entry.ErrorMessage, maxErrorLen)).
		SetDurationMs(entry.DurationMs).
		SetClientIP(truncate(entry.ClientIP, 128)).
		SetUserAgent(truncate(entry.UserAgent, maxUALen)).
		Exec(writeCtx)
	if err != nil {
		zap.L().Named("audit").Warn("写入 API 审计日志失败", zap.String("action", entry.Action), zap.Error(err))
	}
}

func defaultIfEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit])
}
