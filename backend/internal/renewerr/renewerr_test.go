package renewerr_test

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"testing"
	"time"

	tea "github.com/alibabacloud-go/tea/tea"
	alioss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/go-acme/lego/v5/acme"

	alidnsutil "github.com/solarhell/certship/internal/alidns"
	"github.com/solarhell/certship/internal/renewerr"
	entdomain "github.com/solarhell/certship/pkg/ent/domain"
)

// 与 renewerr 包内的退避参数一致：首次 30 分钟、单次上限 24 小时、第 8 次失败转人工。
const (
	baseDelay   = 30 * time.Minute
	maxDelay    = 24 * time.Hour
	maxAttempts = 8
)

func ossError(code string, status int, message string) *alioss.ServiceError {
	return &alioss.ServiceError{
		XMLName:       xml.Name{Space: "", Local: ""},
		Code:          code,
		Message:       message,
		RequestID:     "",
		EC:            "",
		StatusCode:    status,
		Snapshot:      nil,
		Timestamp:     time.Time{},
		RequestTarget: "",
		Headers:       nil,
	}
}

func acmeProblem(typ string) *acme.ProblemDetails {
	return &acme.ProblemDetails{
		Type:        typ,
		Detail:      "",
		HTTPStatus:  0,
		Instance:    "",
		SubProblems: nil,
		Method:      "",
		URL:         "",
		RetryAfter:  0,
	}
}

func teaError(code string, status int) error {
	return &tea.SDKError{
		Code:               &code,
		StatusCode:         &status,
		Message:            nil,
		Data:               nil,
		Stack:              nil,
		Description:        nil,
		Detail:             nil,
		AccessDeniedDetail: nil,
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want entdomain.ErrorKind
	}{
		{"nil 不是错误", nil, entdomain.ErrorKindNone},
		{
			// 线上真实场景:域名解析已摘掉,OSS 拒绝绑定证书。再签一万张也没用。
			"域名归属校验失败是永久错误",
			fmt.Errorf("put cname: %w", ossError("NeedVerifyDomainOwnership", 403, "")),
			entdomain.ErrorKindPermanent,
		},
		{"AK 失效是永久错误", ossError("InvalidAccessKeyId", 403, ""), entdomain.ErrorKindPermanent},
		{"OSS 服务端错误可重试", ossError("InternalError", 500, ""), entdomain.ErrorKindTransient},
		{"OSS 429 是限速", ossError("TooManyRequests", 429, ""), entdomain.ErrorKindRateLimited},
		{"OSS 未知 4xx 按状态码视为永久", ossError("Whatever", 400, ""), entdomain.ErrorKindPermanent},
		{"OSS 参数错误是永久错误", ossError("MalformedXML", 400, ""), entdomain.ErrorKindPermanent},
		{"CDN 域名不存在是永久错误", teaError("InvalidDomain.NotFound", 404), entdomain.ErrorKindPermanent},
		{"CDN 证书无效是永久错误", teaError("InvalidCertificate", 500), entdomain.ErrorKindPermanent},
		{"CDN 限流", teaError("Throttling.User", 400), entdomain.ErrorKindRateLimited},
		{"CDN 429 是限速", teaError("Unknown", 429), entdomain.ErrorKindRateLimited},
		{"CDN 服务端错误可重试", teaError("InternalError", 500), entdomain.ErrorKindTransient},
		{
			"ACME 限速",
			fmt.Errorf("obtain: %w", acmeProblem("urn:ietf:params:acme:error:rateLimited")),
			entdomain.ErrorKindRateLimited,
		},
		{"ACME 授权失败需人工", acmeProblem("urn:ietf:params:acme:error:unauthorized"), entdomain.ErrorKindPermanent},
		{"ACME 联系方式无效需人工", acmeProblem("urn:ietf:params:acme:error:invalidContact"), entdomain.ErrorKindPermanent},
		{"ACME 服务端错误可重试", acmeProblem("urn:ietf:params:acme:error:serverInternal"), entdomain.ErrorKindTransient},
		{"显式标记的永久错误", renewerr.Permanent("域名 %s 已解绑", "a.example.com"), entdomain.ErrorKindPermanent},
		{"包了一层的永久错误仍可识别", fmt.Errorf("预检失败: %w", renewerr.Permanent("已解绑")), entdomain.ErrorKindPermanent},
		{"context 取消不算域名的错", context.Canceled, entdomain.ErrorKindTransient},
		{"未知错误保守按可重试处理", errors.New("boom"), entdomain.ErrorKindTransient},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := renewerr.Classify(tc.err); got != tc.want {
				t.Errorf("Classify() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)

	if got := renewerr.Backoff(entdomain.ErrorKindPermanent, 1, now); got != nil {
		t.Errorf("永久错误不该再安排重试,got %v", got)
	}
	if got := renewerr.Backoff(entdomain.ErrorKindNone, 1, now); got != nil {
		t.Errorf("无错误不该安排重试,got %v", got)
	}

	// 可重试错误的间隔应当逐次拉长
	var prev time.Duration
	for attempts := 1; attempts <= 5; attempts++ {
		next := renewerr.Backoff(entdomain.ErrorKindTransient, attempts, now)
		if next == nil {
			t.Fatalf("第 %d 次失败不该停止重试", attempts)
		}
		delay := next.Sub(now)
		if delay <= prev {
			t.Errorf("第 %d 次退避 %v 没有比上一次 %v 更长", attempts, delay, prev)
		}
		if delay > maxDelay*2 {
			t.Errorf("第 %d 次退避 %v 超出上限", attempts, delay)
		}
		prev = delay
	}

	if got := renewerr.Backoff(entdomain.ErrorKindTransient, maxAttempts, now); got != nil {
		t.Errorf("重试到上限后应转人工,got %v", got)
	}

	// 限速的等待必须跨过一个扫描周期,否则每日重试会持续撑满 LE 的滚动窗口
	next := renewerr.Backoff(entdomain.ErrorKindRateLimited, 1, now)
	if next == nil {
		t.Fatal("限速应当安排稍后重试")
	}
	if next.Sub(now) < 24*time.Hour {
		t.Errorf("限速退避 %v 太短", next.Sub(now))
	}
}

func TestExhausted(t *testing.T) {
	t.Parallel()
	if !renewerr.Exhausted(entdomain.ErrorKindPermanent, 1) {
		t.Error("永久错误应当直接转人工")
	}
	if renewerr.Exhausted(entdomain.ErrorKindTransient, 1) {
		t.Error("首次可重试错误不该转人工")
	}
	if !renewerr.Exhausted(entdomain.ErrorKindTransient, maxAttempts) {
		t.Error("重试到上限应当转人工")
	}
}

// 退避必须给出确定性的上界:大量域名同时失败时,抖动不能把重试时间推到离谱的位置。
func TestBackoffJitterStaysBounded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		kind     entdomain.ErrorKind
		attempts int
		want     time.Duration
	}{
		{entdomain.ErrorKindTransient, 3, baseDelay << 2}, // attempts-1 = 2
		{entdomain.ErrorKindTransient, 7, maxDelay},       // 30m<<6 = 32h,截断到 24h
		{entdomain.ErrorKindRateLimited, 1, 48 * time.Hour},
	}
	for _, tc := range cases {
		for range 200 {
			next := renewerr.Backoff(tc.kind, tc.attempts, now)
			if next == nil {
				t.Fatalf("%v 第 %d 次失败不该停止重试", tc.kind, tc.attempts)
			}
			delay := next.Sub(now)
			if delay < time.Duration(float64(tc.want)*0.9) || delay > time.Duration(float64(tc.want)*1.1) {
				t.Fatalf("退避 %v 超出 %v 的 ±10%% 抖动范围", delay, tc.want)
			}
		}
	}
}

func TestAnalyzeStructuredCodes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		err      error
		wantKind entdomain.ErrorKind
		wantCode string
	}{
		{
			"OSS CAS permission denied",
			ossError("AccessDenied", 403, "You are forbidden to yundun-cert:CreateSSLCertificate."),
			entdomain.ErrorKindPermanent,
			"oss_cas_permission_denied",
		},
		{
			"Other OSS AccessDenied",
			ossError("AccessDenied", 403, "AccessDenied on bucket"),
			entdomain.ErrorKindPermanent,
			"oss_access_denied",
		},
		{"OSS rate limited", ossError("SlowDown", 429, ""), entdomain.ErrorKindRateLimited, "cloud_rate_limited"},
		{"CDN throttling", teaError("ServiceBusy", 503), entdomain.ErrorKindRateLimited, "cloud_rate_limited"},
		{"CDN auth failed", teaError("SignatureDoesNotMatch", 400), entdomain.ErrorKindPermanent, "cloud_auth_failed"},
		{
			"External DNS error",
			fmt.Errorf("定位 DNS 账号失败: %w", alidnsutil.ErrExternalDNS),
			entdomain.ErrorKindPermanent,
			"dns_external",
		},
		{
			"Missing DNS account",
			fmt.Errorf("定位 DNS 账号失败: %w", alidnsutil.ErrDNSAccountMissing),
			entdomain.ErrorKindPermanent,
			"dns_account_missing",
		},
		{"ACME CAA", acmeProblem("urn:ietf:params:acme:error:caa"), entdomain.ErrorKindPermanent, "acme_caa_blocked"},
		{
			"ACME other permanent",
			acmeProblem("urn:ietf:params:acme:error:rejectedIdentifier"),
			entdomain.ErrorKindPermanent,
			"acme_permanent_error",
		},
		{"CDN offline", teaError("InvalidDomain.Offline", 400), entdomain.ErrorKindPermanent, "cdn_domain_offline"},
		{"FC domain not found", teaError("DomainNameNotFound", 404), entdomain.ErrorKindPermanent, "fc_domain_not_found"},
		{"FC access denied", teaError("AccessDenied", 403), entdomain.ErrorKindPermanent, "cloud_forbidden"},
		{
			"FC preflight permanent",
			renewerr.Permanent("域名 api.example.com 已不在 FC (cn-hangzhou) 自定义域名列表中"),
			entdomain.ErrorKindPermanent,
			"fc_domain_not_found",
		},
		{
			"FC preflight permanent with online in hostname",
			renewerr.Permanent("域名 online.example.com 已不在 FC (cn-hangzhou) 自定义域名列表中"),
			entdomain.ErrorKindPermanent,
			"fc_domain_not_found",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := renewerr.Analyze(tc.err)
			if got.Kind != tc.wantKind || got.Code != tc.wantCode {
				t.Fatalf("Analyze() = %+v, want kind=%v code=%q", got, tc.wantKind, tc.wantCode)
			}
			if got.SuggestedAction == "" {
				t.Fatalf("expected non-empty SuggestedAction for %s", tc.name)
			}
		})
	}
}
