package notify

import (
	"context"
	"fmt"
	"net/http"

	"github.com/go-lark/lark/v2"
)

type FeishuNotifier struct {
	webhookURL string
	httpClient *http.Client
}

// Option 调整 FeishuNotifier 的构造参数。
type Option func(*FeishuNotifier)

// WithHTTPClient 指定发送 webhook 请求的 HTTP 客户端；默认使用 lark SDK 自带客户端。
func WithHTTPClient(client *http.Client) Option {
	return func(f *FeishuNotifier) { f.httpClient = client }
}

func NewFeishuNotifier(webhookURL string, opts ...Option) *FeishuNotifier {
	f := &FeishuNotifier{webhookURL: webhookURL, httpClient: nil}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

func (f *FeishuNotifier) SendText(ctx context.Context, text string) error {
	var botOpts []lark.BotOption
	if f.httpClient != nil {
		botOpts = append(botOpts, lark.WithHTTPClient(stdHTTPClient{client: f.httpClient}))
	}
	bot := lark.NewNotificationBot(f.webhookURL, botOpts...)
	resp, err := bot.PostNotification(ctx, lark.NewMsgBuffer(lark.MsgText).Text(text).Build())
	if err != nil {
		return err
	}
	if resp.Code != 0 {
		return fmt.Errorf("飞书通知失败: code=%d msg=%s", resp.Code, resp.Msg)
	}
	return nil
}

// stdHTTPClient 把 *[http.Client] 适配成 lark.HTTPClient。
type stdHTTPClient struct {
	client *http.Client
}

func (c stdHTTPClient) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	return c.client.Do(req.WithContext(ctx)) //nolint:gosec // G704: 只转发 lark SDK 构造的请求，目标是管理员配置的 webhook 地址
}
