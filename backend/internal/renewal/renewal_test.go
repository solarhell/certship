package renewal_test

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/renewal"
)

const day = 24 * time.Hour

//nolint:gochecknoglobals // 固定基准时间让表驱动用例可读
var now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

func validity(start time.Time, lifetime time.Duration) *renewal.Validity {
	return &renewal.Validity{NotBefore: start, NotAfter: start.Add(lifetime)}
}

// pending 返回没有 ARI 状态的本地未上线证书。
func pending(v *renewal.Validity) *renewal.Pending {
	return &renewal.Pending{Validity: *v, CertID: "", ARI: nil}
}

func TestLifetimeRenewAt(t *testing.T) {
	t.Parallel()
	start := now
	cases := []struct {
		name     string
		validity renewal.Validity
		lead     time.Duration
	}{
		{"90 天证书提前 30 天", *validity(start, 90*day), 30 * day},
		{"64 天证书提前寿命三分之一", *validity(start, 64*day), 64 * day / 3},
		{"45 天证书提前 15 天", *validity(start, 45*day), 15 * day},
		{"6 天证书提前 2 天", *validity(start, 6*day), 2 * day},
		{"一年期外来证书最多提前 30 天", *validity(start, 365*day), 30 * day},
		{"起始时间未知按 30 天", renewal.Validity{NotBefore: time.Time{}, NotAfter: start.Add(45 * day)}, 30 * day},
		{"起止颠倒按 30 天", renewal.Validity{NotBefore: start.Add(50 * day), NotAfter: start.Add(45 * day)}, 30 * day},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, want := renewal.LifetimeRenewAt(tc.validity), tc.validity.NotAfter.Add(-tc.lead); !got.Equal(want) {
				t.Fatalf("renewAt = %s, want %s", got, want)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	t.Parallel()
	deployed := validity(now.Add(-50*day), 90*day) // 40 天后到期
	window := func(startIn, endIn time.Duration) *renewal.ARI {
		return &renewal.ARI{
			CertID:      "cert-a",
			WindowStart: now.Add(startIn),
			WindowEnd:   now.Add(endIn),
			RenewAt:     now.Add((startIn + endIn) / 2),
			CheckedAt:   now.Add(-time.Hour),
		}
	}
	lifetimeAt := renewal.LifetimeRenewAt(*deployed)
	cases := []struct {
		name   string
		in     renewal.Input
		basis  renewal.Basis
		at     time.Time
		dueNow bool
	}{
		{
			name:  "云上无证书立即续期",
			in:    renewal.Input{Now: now, Deployed: nil, CertID: "", ARI: nil, Pending: nil},
			basis: renewal.BasisMissing, at: now, dueNow: true,
		},
		{
			name:  "云上证书已过期立即续期",
			in:    renewal.Input{Now: now, Deployed: validity(now.Add(-91*day), 90*day), CertID: "cert-a", ARI: window(day, 2*day), Pending: nil},
			basis: renewal.BasisExpired, at: now, dueNow: true,
		},
		{
			name:  "新鲜 ARI 优先于寿命规则",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "cert-a", ARI: window(5*day, 7*day), Pending: nil},
			basis: renewal.BasisARI, at: now.Add(6 * day), dueNow: false,
		},
		{
			name:  "ARI 窗口在过去时立即续期",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "cert-a", ARI: window(-3*day, -day), Pending: nil},
			basis: renewal.BasisARI, at: now.Add(-2 * day), dueNow: true,
		},
		{
			name:  "ARI 属于别的证书时用寿命规则",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "cert-b", ARI: window(5*day, 7*day), Pending: nil},
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name:  "线上是外来证书时用寿命规则",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "", ARI: window(5*day, 7*day), Pending: nil},
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name: "ARI 过时用寿命规则",
			in: func() renewal.Input {
				a := window(5*day, 7*day)
				a.CheckedAt = now.Add(-renewal.ARIFreshness - time.Minute)
				return renewal.Input{Now: now, Deployed: deployed, CertID: "cert-a", ARI: a, Pending: nil}
			}(),
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name:  "ARI 窗口起点晚于到期视为无效",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "cert-a", ARI: window(41*day, 42*day), Pending: nil},
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name: "选定时刻不在窗口内视为无效",
			in: func() renewal.Input {
				a := window(5*day, 7*day)
				a.RenewAt = now.Add(8 * day)
				return renewal.Input{Now: now, Deployed: deployed, CertID: "cert-a", ARI: a, Pending: nil}
			}(),
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name:  "本地有明显更新的证书未上线时立即部署",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "", ARI: nil, Pending: pending(validity(now.Add(-time.Hour), 45*day))},
			basis: renewal.BasisUndeployed, at: now, dueNow: true,
		},
		{
			name:  "本地证书不比线上新时不重复部署",
			in:    renewal.Input{Now: now, Deployed: deployed, CertID: "", ARI: nil, Pending: pending(&renewal.Validity{NotBefore: now.Add(-50 * day), NotAfter: deployed.NotAfter.Add(30 * time.Minute)})},
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name:  "本地新证书自身也到期时按线上证书判断",
			in:    renewal.Input{Now: now, Deployed: validity(now.Add(-80*day), 90*day), CertID: "", ARI: nil, Pending: pending(validity(now.Add(-40*day), 45*day))},
			basis: renewal.BasisLifetime, at: now.Add(-20 * day), dueNow: true,
		},
		{
			name: "本地新证书的 CA 建议已到期时不补部署",
			in: func() renewal.Input {
				a := window(-2*day, -day)
				a.CertID = "cert-b"
				p := &renewal.Pending{Validity: *validity(now.Add(-time.Hour), 45*day), CertID: "cert-b", ARI: a}
				return renewal.Input{Now: now, Deployed: deployed, CertID: "", ARI: nil, Pending: p}
			}(),
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: false,
		},
		{
			name: "本地新证书的 CA 建议未到期时补部署",
			in: func() renewal.Input {
				a := window(20*day, 22*day)
				a.CertID = "cert-b"
				p := &renewal.Pending{Validity: *validity(now.Add(-time.Hour), 45*day), CertID: "cert-b", ARI: a}
				return renewal.Input{Now: now, Deployed: deployed, CertID: "", ARI: nil, Pending: p}
			}(),
			basis: renewal.BasisUndeployed, at: now, dueNow: true,
		},
		{
			name:  "寿命规则到点即续期",
			in:    renewal.Input{Now: lifetimeAt, Deployed: deployed, CertID: "", ARI: nil, Pending: nil},
			basis: renewal.BasisLifetime, at: lifetimeAt, dueNow: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := renewal.Decide(tc.in)
			if got.Basis != tc.basis || !got.RenewAt.Equal(tc.at) {
				t.Fatalf("Decide = %s @ %s, want %s @ %s", got.Basis, got.RenewAt, tc.basis, tc.at)
			}
			if got.Due(tc.in.Now) != tc.dueNow {
				t.Fatalf("Due = %v, want %v", got.Due(tc.in.Now), tc.dueNow)
			}
		})
	}
}

func TestScheduleRenewAt(t *testing.T) {
	t.Parallel()
	start, end, notAfter := now.Add(10*day), now.Add(12*day), now.Add(30*day)
	for range 200 {
		at := renewal.ScheduleRenewAt(nil, "cert-a", start, end, notAfter)
		if at.Before(start) || !at.Before(end) {
			t.Fatalf("renewAt %s outside window [%s, %s)", at, start, end)
		}
	}

	prev := &renewal.ARI{CertID: "cert-a", WindowStart: start, WindowEnd: end, RenewAt: now.Add(11 * day), CheckedAt: now}
	if at := renewal.ScheduleRenewAt(prev, "cert-a", start, end, notAfter); !at.Equal(prev.RenewAt) {
		t.Fatalf("same window must keep chosen time, got %s", at)
	}
	if at := renewal.ScheduleRenewAt(prev, "cert-b", now, now.Add(time.Nanosecond), notAfter); !at.Equal(now) {
		t.Fatalf("different cert must reschedule inside new window, got %s", at)
	}
	if at := renewal.ScheduleRenewAt(prev, "cert-a", now.Add(29*day), now.Add(40*day), notAfter); at.After(notAfter) {
		t.Fatalf("renewAt %s must not exceed expiry %s", at, notAfter)
	}
	// 保存的是 CA 原始窗口(终点超过到期时间);同一窗口再次返回时沿用已选时刻
	rawEnd := notAfter.Add(2 * time.Hour)
	capped := &renewal.ARI{CertID: "cert-a", WindowStart: notAfter.Add(-2 * time.Hour), WindowEnd: rawEnd, RenewAt: notAfter.Add(-time.Hour), CheckedAt: now}
	if at := renewal.ScheduleRenewAt(capped, "cert-a", capped.WindowStart, rawEnd, notAfter); !at.Equal(capped.RenewAt) {
		t.Fatalf("window beyond expiry must keep chosen time, got %s", at)
	}
	if at := renewal.ScheduleRenewAt(nil, "cert-a", start, start, notAfter); !at.Equal(start) {
		t.Fatalf("empty window must return start, got %s", at)
	}
}

func TestMovedEarlier(t *testing.T) {
	t.Parallel()
	prev := &renewal.ARI{CertID: "cert-a", WindowStart: now.Add(20 * day), WindowEnd: now.Add(22 * day), RenewAt: now.Add(21 * day), CheckedAt: now}
	cases := []struct {
		name   string
		prev   *renewal.ARI
		certID string
		start  time.Time
		want   bool
	}{
		{"首次拉取不算提前", nil, "cert-a", now, false},
		{"换了证书不算提前", prev, "cert-b", now, false},
		{"小幅漂移不算提前", prev, "cert-a", now.Add(19*day + time.Hour), false},
		{"窗口提前一天以上", prev, "cert-a", now.Add(18 * day), true},
		{"窗口恰好提前一天", prev, "cert-a", now.Add(19 * day), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := renewal.MovedEarlier(tc.prev, tc.certID, tc.start); got != tc.want {
				t.Fatalf("MovedEarlier = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDueWithUnknownTime(t *testing.T) {
	t.Parallel()
	if (renewal.Decision{Basis: renewal.BasisUnknown, RenewAt: time.Time{}}).Due(now) {
		t.Fatal("unknown renewal time must never be due")
	}
}

func TestNextPoll(t *testing.T) {
	t.Parallel()
	cases := []struct {
		retryAfter time.Duration
		want       time.Duration
	}{
		{0, renewal.ARIDefaultPoll},
		{time.Minute, renewal.ARIMinPoll},
		{3 * time.Hour, 3 * time.Hour},
		{72 * time.Hour, renewal.ARIMaxPoll},
	}
	for _, tc := range cases {
		if got := renewal.NextPoll(now, tc.retryAfter); !got.Equal(now.Add(tc.want)) {
			t.Fatalf("NextPoll(%s) = %s, want +%s", tc.retryAfter, got, tc.want)
		}
	}
}

func TestSameCert(t *testing.T) {
	t.Parallel()
	leaf := new(x509.Certificate)
	leaf.NotBefore, leaf.NotAfter = now, now.Add(90*day)
	cases := []struct {
		name     string
		deployed renewal.Validity
		want     bool
	}{
		{"起止一致", renewal.Validity{NotBefore: now, NotAfter: now.Add(90 * day)}, true},
		{"云侧时间截断到秒", renewal.Validity{NotBefore: now.Add(-500 * time.Millisecond), NotAfter: now.Add(90*day + 999*time.Millisecond)}, true},
		{"云侧无起始时间只比到期", renewal.Validity{NotBefore: time.Time{}, NotAfter: now.Add(90 * day)}, true},
		{"到期不同", renewal.Validity{NotBefore: now, NotAfter: now.Add(90*day + 2*time.Second)}, false},
		{"起始不同", renewal.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * day)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := renewal.SameCert(tc.deployed, leaf); got != tc.want {
				t.Fatalf("SameCert = %v, want %v", got, tc.want)
			}
		})
	}
	if renewal.SameCert(renewal.Validity{NotBefore: now, NotAfter: now}, nil) {
		t.Fatal("nil leaf must not match")
	}
}
