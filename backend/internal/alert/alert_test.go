package alert_test

import (
	"testing"
	"time"

	"github.com/solarhell/certship/internal/alert"
)

func TestShouldNotify(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	justNow := now.Add(-time.Hour)
	longAgo := now.Add(-8 * 24 * time.Hour)

	cases := []struct {
		name   string
		prev   alert.State
		prevAt *time.Time
		next   alert.State
		want   bool
	}{
		{"首次失败要通知", "", nil, alert.StateFailed, true},
		{"刚通知过的同一失败不再刷屏", alert.StateFailed, &justNow, alert.StateFailed, false},
		{"失败持续超过一周再提醒一次", alert.StateFailed, &longAgo, alert.StateFailed, true},
		{"失败转阻塞是状态变化", alert.StateFailed, &justNow, alert.StateBlocked, true},
		{"从失败恢复要通知", alert.StateFailed, &justNow, alert.StateOK, true},
		{"从未报过错就不报恢复", "", nil, alert.StateOK, false},
		{"一直正常不重复通知", alert.StateOK, &longAgo, alert.StateOK, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := alert.ShouldNotify(tc.prev, tc.prevAt, tc.next, now); got != tc.want {
				t.Errorf("ShouldNotify(%q, %v, %q) = %v, want %v", tc.prev, tc.prevAt, tc.next, got, tc.want)
			}
		})
	}
}
