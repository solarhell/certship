package acme_test

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/acme"
)

// idleCounter 记录 CloseIdleConnections 被调用的次数。
type idleCounter struct {
	http.RoundTripper

	closed atomic.Int32
}

func (c *idleCounter) CloseIdleConnections() { c.closed.Add(1) }

// 每次 ACME 调用结束都要关闭底层 Transport 的空闲连接；lego 换掉 Transport 之后再关就关不到了。
//
//nolint:paralleltest // pebbletest.Start 设置环境变量
func TestACMECallsReleaseIdleConnections(t *testing.T) {
	p := newPebbleSession(t)
	_, leaf := p.mustObtain("classic", "", 90*24*time.Hour)

	url, base := p.pebble.Directory()
	counter := &idleCounter{RoundTripper: base.Transport, closed: atomic.Int32{}}
	client := new(http.Client)
	client.Transport = counter
	mgr := acme.NewManager(zap.NewNop(), acme.WithDirectory(url, client))
	if _, err := mgr.RenewalInfo(t.Context(), p.account, leaf); err != nil {
		t.Fatal(err)
	}
	if counter.closed.Load() == 0 {
		t.Fatal("idle connections of the underlying transport were not closed")
	}
}
