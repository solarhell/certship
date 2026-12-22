package audit_test

import (
	json "encoding/json/v2"
	"strings"
	"testing"

	certshipv1 "github.com/solarhell/certship/pkg/api/certship/v1"
	"github.com/solarhell/certship/pkg/audit"
)

func TestExtractMetadataRedactsSecrets(t *testing.T) {
	t.Parallel()
	resource, summaryJSON, _ := audit.ExtractMetadata(&certshipv1.CreateCloudAccountRequest{
		Name:            "阿里云 测试",
		AccessKeyId:     "LTAI5tTestKey",
		AccessKeySecret: "super-secret-value-12345",
		Enabled:         true,
		FcRegions:       nil,
	})
	if resource != "阿里云 测试" {
		t.Fatalf("resource = %q, want %q", resource, "阿里云 测试")
	}
	if strings.Contains(summaryJSON, "super-secret-value-12345") {
		t.Fatalf("secret leaked into summaryJSON: %s", summaryJSON)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(summaryJSON), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["accessKeySecret"] != "[REDACTED]" {
		t.Fatalf("expected [REDACTED], got %v", parsed["accessKeySecret"])
	}
}

func TestExtractMetadataWebhookURLAndReason(t *testing.T) {
	t.Parallel()
	resource, summaryJSON, _ := audit.ExtractMetadata(&certshipv1.CreateNotificationChannelRequest{
		Name:       "飞书群",
		Type:       "feishu",
		WebhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-token",
		Enabled:    true,
	})
	if resource != "飞书群" {
		t.Fatalf("resource = %q", resource)
	}
	if strings.Contains(summaryJSON, "secret-hook-token") {
		t.Fatalf("webhook token leaked into summaryJSON: %s", summaryJSON)
	}
	if !strings.Contains(summaryJSON, "https://open.feishu.cn/...") {
		t.Fatalf("expected masked URL host in %s", summaryJSON)
	}

	reason := "verify RAM fix before renew"
	domainRes, _, gotReason := audit.ExtractMetadata(&certshipv1.CreateRenewTaskRequest{
		Domain: "www.grtfz.com",
		Reason: &reason,
	})
	if domainRes != "www.grtfz.com" || gotReason != reason {
		t.Fatalf("domain=%q reason=%q", domainRes, gotReason)
	}
}
