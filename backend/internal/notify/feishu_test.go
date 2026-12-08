package notify_test

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/solarhell/certship/internal/notify"
)

type textPayload struct {
	Type    string      `json:"msg_type"`
	Content textContent `json:"content"`
}

type textContent struct {
	Text string `json:"text"`
}

// webhookHandler 校验飞书 webhook 请求的方法、路径与文本消息体，并回复 response。
func webhookHandler(t *testing.T, requests *atomic.Int32, response string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/webhook" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("unexpected content type: %s", r.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var payload textPayload
		if decodeErr := json.Unmarshal(body, &payload); decodeErr != nil {
			t.Error(decodeErr)
		}
		if payload.Type != "text" || payload.Content.Text != "证书续期成功\nexample.com" {
			t.Errorf("unexpected notification payload: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, response)
	}
}

func TestSendText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		response string
		wantErr  bool
	}{
		{"success", `{"code":0,"msg":"success"}`, false},
		{"rejected webhook", `{"code":19024,"msg":"invalid token"}`, true},
		{"invalid response", `not json`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			server := httptest.NewTestServer(t, webhookHandler(t, &requests, tc.response))
			client := server.Client()
			err := notify.NewFeishuNotifier(server.URL+"/webhook", notify.WithHTTPClient(client)).
				SendText(t.Context(), "证书续期成功\nexample.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("SendText() error = %v, wantErr %v", err, tc.wantErr)
			}
			if requests.Load() != 1 {
				t.Fatalf("expected one webhook request, got %d", requests.Load())
			}
		})
	}
}

func TestSendTextCanceled(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, `{"code":0}`)
	}))
	client := server.Client()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := notify.NewFeishuNotifier(server.URL, notify.WithHTTPClient(client)).SendText(ctx, "canceled")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if requests.Load() != 0 {
		t.Fatal("canceled notification reached the webhook")
	}
}
