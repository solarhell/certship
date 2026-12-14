// Package pebbletest 在测试进程内启动 Let's Encrypt 的 Pebble 测试 CA。
//
// Pebble 实现了 ARI(RFC 9773)、订单 replaces 与证书 profile,用来端到端验证签发与续期,
// 不访问外网。挑战一律视为通过,DNS-01 由 acme.WithDNS01Provider 换成空实现。
package pebbletest

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"

	"github.com/solarhell/certship/internal/acme"
)

// 两个 profile 的有效期,与 Let's Encrypt 的 classic(90 天)和 tlsserver(45 天)一致。
const (
	ClassicLifetime   = 90 * 24 * time.Hour
	TLSServerLifetime = 45 * 24 * time.Hour
)

// CA 是一个运行中的 Pebble。
type CA struct {
	directoryURL string
	client       *http.Client
	mgmtURL      string
	mgmtClient   *http.Client
}

// Start 启动 Pebble,测试结束时自动关闭。会设置环境变量,调用方测试不能并行。
func Start(t *testing.T) *CA {
	t.Helper()
	t.Setenv("PEBBLE_VA_ALWAYS_VALID", "1")
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	logger := slog.NewLogLogger(slog.DiscardHandler, slog.LevelInfo)
	store := db.NewMemoryStore()
	profiles := map[string]ca.Profile{
		"classic":   {Description: "classic", PromoteCommonName: true, ValidityPeriod: uint64(ClassicLifetime / time.Second)},
		"tlsserver": {Description: "tlsserver", PromoteCommonName: false, ValidityPeriod: uint64(TLSServerLifetime / time.Second)},
	}
	authority := ca.New(logger, store, "", "ecdsa", 0, 1, profiles)
	validator := va.New(logger, 0, 0, false, "", store)
	frontend := wfe.New(logger, store, validator, authority, []string{"pebble.letsencrypt.org"}, false, false, 0, 0)

	server := httptest.NewTestServer(t, frontend.Handler())
	mgmt := httptest.NewTestServer(t, frontend.ManagementHandler())
	// 内存网络的客户端把任意主机的请求都发给对应 server;lego 要求 HTTPS,目录走 https。
	return &CA{directoryURL: "https://acme.pebble.test/dir", client: server.Client(), mgmtURL: "https://mgmt.pebble.test", mgmtClient: mgmt.Client()}
}

// Options 返回让 acme.Manager 使用这个 CA 的选项。
func (c *CA) Options() []acme.Option {
	return []acme.Option{acme.WithDirectory(c.directoryURL, c.client), acme.WithDNS01Provider(noopProvider{})}
}

// Directory 返回 ACME 目录地址与能访问它的 HTTP 客户端。
func (c *CA) Directory() (string, *http.Client) {
	return c.directoryURL, c.client
}

// SetRenewalInfo 覆盖 certPEM 的 ARI 应答,用于模拟 CA 调整续期窗口。
func (c *CA) SetRenewalInfo(t *testing.T, certPEM string, start, end time.Time, explanationURL string) {
	t.Helper()
	window := map[string]any{
		"suggestedWindow": map[string]string{"start": start.UTC().Format(time.RFC3339), "end": end.UTC().Format(time.RFC3339)},
		"explanationURL":  explanationURL,
	}
	ari, err := json.Marshal(window)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"Certificate": certPEM, "ARIResponse": string(ari)})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.mgmtURL+"/set-renewal-info/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.mgmtClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("set renewal info: %s: %s", resp.Status, msg)
	}
}

// noopProvider 是不写任何 DNS 记录的 DNS-01 实现;Pebble 不校验挑战。
type noopProvider struct{}

func (noopProvider) Present(context.Context, string, string, string) error { return nil }
func (noopProvider) CleanUp(context.Context, string, string, string) error { return nil }
