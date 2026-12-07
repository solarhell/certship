// Package renewerr 把续期过程中的各类错误分类,并据此决定重试节奏和结构化诊断码。
//
// 分类的意义:域名归属校验失败、AK 失效这类错误重试一万次也不会成功,
// 只会每轮浪费一次 Let's Encrypt 配额并制造一条告警;而限流、网络抖动值得退避后再来。
package renewerr

import (
	"context"
	"errors"
	"fmt"
	rand "math/rand/v2"
	"net"
	"strings"
	"time"

	dara "github.com/alibabacloud-go/tea/dara"
	tea "github.com/alibabacloud-go/tea/tea"
	alioss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/go-acme/lego/v5/acme"

	alidnsutil "github.com/solarhell/certship/internal/alidns"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
)

const (
	// baseDelay 首次可重试错误的退避起点,之后按 2 的幂增长
	baseDelay = 30 * time.Minute
	// maxDelay 单次退避上限
	maxDelay = 24 * time.Hour
	// rateLimitedDelay 被限速后的固定等待。要大于一个扫描周期,
	// 否则 Let's Encrypt 的 7 天滚动窗口会被每日重试持续撑满。
	rateLimitedDelay = 48 * time.Hour
	// maxAttempts 连续失败多少次后不再自动重试,转为需要人工介入
	maxAttempts = 8
)

// Detail describes the classified retry behavior, machine-readable code, and suggested remediation.
type Detail struct {
	Kind            entdomain.ErrorKind
	Code            string
	SuggestedAction string
}

// permanentOSSCodes OSS 侧重试无意义的错误码
var permanentOSSCodes = map[string]struct{}{
	"NeedVerifyDomainOwnership": {}, // 域名归属校验不过:解析已摘掉或未配 CNAME/TXT
	"AccessDenied":              {},
	"InvalidAccessKeyId":        {},
	"SignatureDoesNotMatch":     {},
	"SecurityTokenExpired":      {},
	"NoSuchBucket":              {},
	"NoSuchCname":               {},
	"CnameNotExist":             {},
	"InvalidArgument":           {},
	"MalformedXML":              {},
}

// permanentAliCodes 阿里云 OpenAPI(CDN 等)侧重试无意义的错误码
var permanentAliCodes = map[string]struct{}{
	"InvalidDomain.NotFound":      {},
	"InvalidDomain.Offline":       {},
	"InvalidDomain.NotOnline":     {},
	"DomainNotFound":              {},
	"Forbidden":                   {},
	"Forbidden.NotAllowed":        {},
	"Unauthorized":                {},
	"InvalidAccessKeyId.NotFound": {},
	"SignatureDoesNotMatch":       {},
	"InvalidCertificate":          {},
}

// rateLimitedAliCodes 阿里云侧的限流错误码
var rateLimitedAliCodes = map[string]struct{}{
	"Throttling":      {},
	"Throttling.User": {},
	"Throttling.Api":  {},
	"ServiceBusy":     {},
}

// permanentACMETypes ACME 侧需要人工介入的问题类型
var permanentACMETypes = map[string]struct{}{
	"urn:ietf:params:acme:error:malformed":             {},
	"urn:ietf:params:acme:error:unauthorized":          {},
	"urn:ietf:params:acme:error:accountDoesNotExist":   {},
	"urn:ietf:params:acme:error:caa":                   {},
	"urn:ietf:params:acme:error:rejectedIdentifier":    {},
	"urn:ietf:params:acme:error:invalidContact":        {},
	"urn:ietf:params:acme:error:unsupportedIdentifier": {},
}

// permanentError 显式标记"重试也没用"的错误。
// 用于 SDK 之外我们自己判定出的死局,比如域名早已从 bucket 解绑。
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }

func (e *permanentError) Unwrap() error { return e.err }

// Permanent 把一个错误标记为无需重试
func Permanent(format string, args ...any) error {
	return &permanentError{err: fmt.Errorf(format, args...)}
}

// Classify 判断错误属于哪一类。无法识别的错误按可重试处理——
// 宁可多试几次,也不要把一个偶发故障永久标记成需要人工介入。
func Classify(err error) entdomain.ErrorKind {
	return Analyze(err).Kind
}

// Analyze inspects err and returns structured retry kind, error code, and suggested action.
func Analyze(err error) Detail {
	if err == nil {
		return Detail{Kind: entdomain.ErrorKindNone}
	}

	// context 取消是进程自身的调度行为,不该计入域名的失败次数
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return Detail{
			Kind:            entdomain.ErrorKindTransient,
			Code:            "context_timeout",
			SuggestedAction: "检查外部 DNS/云 API 网络连通性后重试",
		}
	}

	if errors.Is(err, alidnsutil.ErrExternalDNS) {
		return Detail{
			Kind:            entdomain.ErrorKindPermanent,
			Code:            "dns_external",
			SuggestedAction: "DNS 权威解析不在阿里云；如需自动续期请将 NS 切回阿里云，或暂停托管该域名",
		}
	}
	if errors.Is(err, alidnsutil.ErrDNSAccountMissing) {
		return Detail{
			Kind:            entdomain.ErrorKindPermanent,
			Code:            "dns_account_missing",
			SuggestedAction: "在「云账号」中添加托管该 DNS Zone 的阿里云账号及 AliDNS 权限",
		}
	}
	if errors.Is(err, alidnsutil.ErrDNSZoneAmbiguous) {
		return Detail{
			Kind:            entdomain.ErrorKindPermanent,
			Code:            "dns_zone_ambiguous",
			SuggestedAction: "多个已接入阿里云账号下存在同名 Zone，请清理冗余账号中的同名 Zone",
		}
	}

	if _, ok := errors.AsType[*permanentError](err); ok {
		return Detail{
			Kind:            entdomain.ErrorKindPermanent,
			Code:            permanentDetailCode(err),
			SuggestedAction: "确认域名仍正常绑定在对应云资源且处于启用状态后再重试",
		}
	}

	if ossErr, ok := errors.AsType[*alioss.ServiceError](err); ok {
		return analyzeOSSError(ossErr)
	}

	if code, status, ok := aliyunError(err); ok {
		return analyzeAliyunError(code, status)
	}

	if problem, ok := errors.AsType[*acme.ProblemDetails](err); ok {
		return analyzeACMEProblem(problem)
	}

	if _, ok := errors.AsType[net.Error](err); ok {
		return Detail{
			Kind:            entdomain.ErrorKindTransient,
			Code:            "network_error",
			SuggestedAction: "网络抖动或超时，等待自动退避重试即可",
		}
	}

	return Detail{
		Kind:            entdomain.ErrorKindTransient,
		Code:            "unknown_error",
		SuggestedAction: "查看任务日志与完整报错以排查原因",
	}
}

func permanentDetailCode(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "CDN") || strings.Contains(msg, "online"):
		return "cdn_domain_offline"
	case strings.Contains(msg, "bucket") || strings.Contains(msg, "自定义域名"):
		return "oss_cname_not_found"
	case strings.Contains(msg, "暂停托管"):
		return "domain_unmanaged"
	default:
		return "permanent_error"
	}
}

func analyzeOSSError(ossErr *alioss.ServiceError) Detail {
	if _, ok := permanentOSSCodes[ossErr.Code]; ok {
		switch ossErr.Code {
		case "AccessDenied":
			if strings.Contains(ossErr.Message, "yundun-cert") || strings.Contains(ossErr.Message, "CreateSSLCertificate") {
				return Detail{
					Kind:            entdomain.ErrorKindPermanent,
					Code:            "oss_cas_permission_denied",
					SuggestedAction: "为对应阿里云账号的 RAM 策略补充 yundun-cert:CreateSSLCertificate 等 CAS 证书写入权限",
				}
			}
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "oss_access_denied",
				SuggestedAction: "检查对应阿里云账号对目标 OSS Bucket 的 PutBucketCname 权限",
			}
		case "NeedVerifyDomainOwnership":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "oss_domain_ownership_unverified",
				SuggestedAction: "检查域名 DNS 解析是否已正确指向 OSS Bucket CNAME 或完成所有权 TXT 验证",
			}
		case "NoSuchCname", "CnameNotExist":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "oss_cname_not_found",
				SuggestedAction: "确认域名仍绑定在 OSS Bucket 自定义域名列表内",
			}
		case "NoSuchBucket":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "oss_bucket_not_found",
				SuggestedAction: "目标 OSS Bucket 已不存在，请刷新资源状态",
			}
		case "InvalidAccessKeyId", "SignatureDoesNotMatch", "SecurityTokenExpired":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cloud_auth_failed",
				SuggestedAction: "对应阿里云账号 AccessKey 无效或已过期，请在「云账号」中更新凭证",
			}
		default:
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "oss_permanent_error",
				SuggestedAction: "根据 OSS 错误信息修正配置后手动重试",
			}
		}
	}

	kind := byStatusCode(ossErr.StatusCode)
	switch kind {
	case entdomain.ErrorKindRateLimited:
		return Detail{Kind: kind, Code: "cloud_rate_limited", SuggestedAction: "云 API 触发限流，等待退避后自动重试"}
	case entdomain.ErrorKindPermanent:
		return Detail{Kind: kind, Code: "oss_permanent_error", SuggestedAction: "根据 OSS 返回错误检查配置后再手动触发续期"}
	default:
		return Detail{Kind: kind, Code: "oss_transient_error", SuggestedAction: "OSS 服务端临时异常，等待自动退避重试即可"}
	}
}

func analyzeAliyunError(code string, status int) Detail {
	if _, bad := permanentAliCodes[code]; bad {
		switch code {
		case "InvalidDomain.Offline", "InvalidDomain.NotOnline":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cdn_domain_offline",
				SuggestedAction: "CDN 加速域名未处于 online 状态，确认状态后再续期或暂停托管",
			}
		case "InvalidDomain.NotFound", "DomainNotFound":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cdn_domain_not_found",
				SuggestedAction: "CDN 域名在当前云账号下已不存在，请刷新资源视图",
			}
		case "InvalidAccessKeyId.NotFound", "SignatureDoesNotMatch":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cloud_auth_failed",
				SuggestedAction: "对应阿里云账号 AccessKey 无效，请在「云账号」中检查更新",
			}
		case "Forbidden", "Forbidden.NotAllowed", "Unauthorized":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cloud_forbidden",
				SuggestedAction: "检查对应阿里云账号对 CDN/AliDNS 的 RAM 授权策略",
			}
		default:
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "cloud_permanent_error",
				SuggestedAction: "根据云厂商返回错误信息修正配置后重试",
			}
		}
	}
	if _, limited := rateLimitedAliCodes[code]; limited {
		return Detail{
			Kind:            entdomain.ErrorKindRateLimited,
			Code:            "cloud_rate_limited",
			SuggestedAction: "云 API 请求被限流，等待系统自动退避重试",
		}
	}
	kind := byStatusCode(status)
	switch kind {
	case entdomain.ErrorKindRateLimited:
		return Detail{Kind: kind, Code: "cloud_rate_limited", SuggestedAction: "云 API 请求被限流，等待自动退避重试"}
	case entdomain.ErrorKindPermanent:
		return Detail{Kind: kind, Code: "cloud_permanent_error", SuggestedAction: "检查账号权限与域名配置后重试"}
	default:
		return Detail{Kind: kind, Code: "cloud_transient_error", SuggestedAction: "云 API 临时故障，等待自动退避重试"}
	}
}

func analyzeACMEProblem(problem *acme.ProblemDetails) Detail {
	if problem.Type == "urn:ietf:params:acme:error:rateLimited" {
		return Detail{
			Kind:            entdomain.ErrorKindRateLimited,
			Code:            "acme_rate_limited",
			SuggestedAction: "触发 Let's Encrypt 限流，等待 48 小时退避窗口结束",
		}
	}
	if _, ok := permanentACMETypes[problem.Type]; ok {
		switch problem.Type {
		case "urn:ietf:params:acme:error:caa":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "acme_caa_blocked",
				SuggestedAction: "域名的 DNS CAA 记录阻止 Let's Encrypt 签发，请补充允许 letsencrypt.org",
			}
		case "urn:ietf:params:acme:error:unauthorized":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "acme_unauthorized",
				SuggestedAction: "ACME DNS-01 TXT 验证失败，请检查权威 NS 指向、解析延迟或 DNS API 权限",
			}
		case "urn:ietf:params:acme:error:malformed":
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "acme_malformed",
				SuggestedAction: "检查域名格式及 ACME 请求参数",
			}
		default:
			return Detail{
				Kind:            entdomain.ErrorKindPermanent,
				Code:            "acme_permanent_error",
				SuggestedAction: "检查 ACME 报错详情后手动触发续期",
			}
		}
	}
	return Detail{
		Kind:            entdomain.ErrorKindTransient,
		Code:            "acme_transient_error",
		SuggestedAction: "ACME 服务临时异常，等待自动退避重试",
	}
}

// aliyunError 从 tea / darabonba 两种 SDK 错误里取出错误码与 HTTP 状态码
func aliyunError(err error) (code string, status int, ok bool) {
	if teaErr, ok := errors.AsType[*tea.SDKError](err); ok {
		return derefString(teaErr.Code), derefInt(teaErr.StatusCode), true
	}
	if daraErr, ok := errors.AsType[*dara.SDKError](err); ok {
		return derefString(daraErr.Code), derefInt(daraErr.StatusCode), true
	}
	return "", 0, false
}

// byStatusCode 没有可识别错误码时,退回用 HTTP 状态码判断
func byStatusCode(status int) entdomain.ErrorKind {
	switch {
	case status == 429:
		return entdomain.ErrorKindRateLimited
	case status >= 500:
		return entdomain.ErrorKindTransient
	case status == 403 || status == 404 || status == 400:
		return entdomain.ErrorKindPermanent
	default:
		return entdomain.ErrorKindTransient
	}
}

// Backoff 根据错误分类与已连续失败次数,给出下次允许重试的时间。
// 返回 nil 表示不再自动重试,需要人工处理。
//
// attempts 是包含本次失败在内的连续失败次数。
func Backoff(kind entdomain.ErrorKind, attempts int, now time.Time) *time.Time {
	switch kind {
	case entdomain.ErrorKindPermanent:
		return nil
	case entdomain.ErrorKindRateLimited:
		t := now.Add(withJitter(rateLimitedDelay))
		return &t
	case entdomain.ErrorKindTransient:
		if attempts >= maxAttempts {
			return nil
		}
		delay := baseDelay << min(attempts-1, 16)
		if delay > maxDelay || delay <= 0 {
			delay = maxDelay
		}
		t := now.Add(withJitter(delay))
		return &t
	default:
		return nil
	}
}

// Exhausted 报告可重试错误是否已经试到上限,该转人工了
func Exhausted(kind entdomain.ErrorKind, attempts int) bool {
	return kind == entdomain.ErrorKindPermanent ||
		(kind == entdomain.ErrorKindTransient && attempts >= maxAttempts)
}

// withJitter 给退避加 ±10% 抖动,避免大批域名在同一时刻一起重试
func withJitter(d time.Duration) time.Duration {
	jitter := float64(d) * 0.1
	return d + time.Duration((rand.Float64()*2-1)*jitter)
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefInt(i *int) int {
	if i == nil {
		return 0
	}
	return *i
}
