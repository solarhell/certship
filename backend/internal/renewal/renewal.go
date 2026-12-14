// Package renewal 决定一张已部署证书该在什么时候续期。
//
// 规则只有一套,守护进程建任务、复用本地证书、证书列表、诊断与仪表盘都用它:
//
//  1. 云上没有证书或已过期:立即续期;
//  2. 云上就是 certship 签发的那张,且 CA 的 ARI(RFC 9773)建议新鲜有效:按建议窗口里选定的时刻续期;
//  3. 其余情况:到期前 min(寿命/3, 30 天) 续期。寿命未知时按 30 天。
//
// 寿命比例让 90 / 64 / 45 天证书分别提前 30 / 21 / 15 天续期,不必随 CA 缩短有效期改配置;
// ARI 让 CA 在吊销事故时把续期提前,而不是等到固定阈值。
package renewal

import (
	"crypto/x509"
	"math/rand/v2"
	"time"
)

// Basis 是续期时间的依据。
type Basis string

const (
	BasisMissing  Basis = "missing"  // 云上没有证书
	BasisExpired  Basis = "expired"  // 云上证书已过期
	BasisARI      Basis = "ari"      // CA 的 ARI 建议窗口
	BasisLifetime Basis = "lifetime" // 寿命比例兜底
	// BasisUndeployed 表示本地已有明显更新的签发材料、但线上仍是旧证书(通常是上次部署失败),应立即重试部署。
	BasisUndeployed Basis = "undeployed"
	// BasisUnknown 表示云上证书查询失败,无法判断;不建任务,也不计入即将续期。
	BasisUnknown Basis = "unknown"
)

const (
	// MaxLead 是寿命比例规则的提前量上限,长寿命(外来)证书也只提前这么多。
	MaxLead = 30 * 24 * time.Hour
	// ARIFreshness 是 ARI 建议的有效期,超过就视为过时,回到寿命比例规则。
	ARIFreshness = 48 * time.Hour
	// ARIMinPoll 是查询 ARI 的最短间隔:CA 的 Retry-After 更短时也按它。
	ARIMinPoll = time.Hour
	// ARIMaxPoll 是查询 ARI 的最长间隔:CA 的 Retry-After 更长时也按它。
	ARIMaxPoll = 24 * time.Hour
	// ARIDefaultPoll 是 CA 未给出 Retry-After 时的查询间隔。
	ARIDefaultPoll = 6 * time.Hour
	// earlierThreshold 是判定 CA 把窗口明显提前(事故/吊销预警)的幅度。
	earlierThreshold = 24 * time.Hour
	// sameCertTolerance 是云侧证书时间与本地证书时间视为同一张证书的误差。
	sameCertTolerance = time.Second
	// newerThreshold 是本地证书比线上证书晚到期多少才算"更新的证书待部署",
	// 留足余量,避免云侧时间精度问题让同一张证书被反复部署。
	newerThreshold = time.Hour
)

// Validity 是证书有效期。NotBefore 为零表示云侧未给出起始时间。
type Validity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

// ValidityOf 返回 leaf 的有效期。
func ValidityOf(leaf *x509.Certificate) Validity {
	return Validity{NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
}

// ARI 是持久化的 ARI 建议及据此选定的续期时刻。
type ARI struct {
	CertID      string
	WindowStart time.Time
	WindowEnd   time.Time
	RenewAt     time.Time
	CheckedAt   time.Time
}

// Input 是一次续期判断的全部输入。
type Input struct {
	Now time.Time
	// Deployed 是线上证书有效期,nil 表示没有证书。
	Deployed *Validity
	// CertID 是线上证书的 ARI 证书 ID,仅当线上证书就是 certship 本地签发材料时非空。
	CertID string
	// ARI 是已保存的 ARI 状态,可为 nil。
	ARI *ARI
	// Pending 是尚未上线的本地签发材料,本地材料就是线上证书或不可用时为 nil。
	Pending *Pending
}

// Pending 是尚未上线的本地签发材料:有效期,以及它自己的 ARI 证书 ID 与已保存的 ARI 状态。
type Pending struct {
	Validity Validity
	CertID   string
	ARI      *ARI
}

// Due 报告 now 时这张本地证书本身是否已到续期时间(与把它当作线上证书时的判断一致)。
// 到期的本地证书不再补部署,而是重新签发。
func (p Pending) Due(now time.Time) bool {
	return Decide(Input{Now: now, Deployed: &p.Validity, CertID: p.CertID, ARI: p.ARI, Pending: nil}).Due(now)
}

// Decision 是续期时间与依据。
type Decision struct {
	Basis   Basis
	RenewAt time.Time
}

// Due 报告 now 时是否该续期。续期时间未知(BasisUnknown)时永不到期。
func (d Decision) Due(now time.Time) bool { return !d.RenewAt.IsZero() && !d.RenewAt.After(now) }

// Decide 按包注释里的规则计算续期时间。
func Decide(in Input) Decision {
	if in.Deployed == nil {
		return Decision{Basis: BasisMissing, RenewAt: in.Now}
	}
	if !in.Deployed.NotAfter.After(in.Now) {
		return Decision{Basis: BasisExpired, RenewAt: in.Now}
	}
	if p := in.Pending; p != nil && p.Validity.NotAfter.After(in.Deployed.NotAfter.Add(newerThreshold)) && !p.Due(in.Now) {
		return Decision{Basis: BasisUndeployed, RenewAt: in.Now}
	}
	if UsableARI(in) {
		return Decision{Basis: BasisARI, RenewAt: in.ARI.RenewAt}
	}
	return Decision{Basis: BasisLifetime, RenewAt: LifetimeRenewAt(*in.Deployed)}
}

// LifetimeRenewAt 返回寿命比例规则下的续期时刻:到期前 min(寿命/3, MaxLead)。
func LifetimeRenewAt(v Validity) time.Time {
	lead := MaxLead
	if !v.NotBefore.IsZero() && v.NotAfter.After(v.NotBefore) {
		lead = min(v.NotAfter.Sub(v.NotBefore)/3, MaxLead)
	}
	return v.NotAfter.Add(-lead)
}

// UsableARI 报告 in.ARI 是否属于线上这张证书、足够新鲜,且窗口与选定时刻有效。
func UsableARI(in Input) bool {
	a := in.ARI
	if a == nil || in.Deployed == nil || in.CertID == "" || a.CertID != in.CertID {
		return false
	}
	if a.CheckedAt.IsZero() || in.Now.Sub(a.CheckedAt) > ARIFreshness {
		return false
	}
	if !WindowValid(a.WindowStart, a.WindowEnd, in.Deployed.NotAfter) {
		return false
	}
	return !a.RenewAt.Before(a.WindowStart) && !a.RenewAt.After(a.WindowEnd)
}

// WindowValid 报告 ARI 窗口是否可用:起点早于终点,且早于证书到期。
func WindowValid(start, end, notAfter time.Time) bool {
	return !start.IsZero() && end.After(start) && start.Before(notAfter)
}

// ScheduleRenewAt 为新收到的 ARI 窗口选定续期时刻。
//
// 窗口与上次相同且上次选定的时刻仍在窗口内时沿用,否则在窗口内均匀随机选一个(RFC 9773 §4.2)。
// 必须持久化选定结果:每轮重新随机会让实际续期时间系统性地偏向窗口起点。
// 超过证书到期的部分不参与选择。
func ScheduleRenewAt(prev *ARI, certID string, start, end, notAfter time.Time) time.Time {
	end = minTime(end, notAfter)
	// 保存的是 CA 原始窗口,比较时同样截到到期时间
	if prev != nil && prev.CertID == certID && prev.WindowStart.Equal(start) && minTime(prev.WindowEnd, notAfter).Equal(end) &&
		!prev.RenewAt.Before(start) && !prev.RenewAt.After(end) {
		return prev.RenewAt
	}
	window := end.Sub(start)
	if window <= 0 {
		return start
	}
	return start.Add(time.Duration(rand.Int64N(int64(window)))) //nolint:gosec // 续期时刻抖动不需要密码学随机数
}

// MovedEarlier 报告新窗口是否比上次明显提前,通常意味着 CA 计划吊销或发生事故。
func MovedEarlier(prev *ARI, certID string, start time.Time) bool {
	return prev != nil && prev.CertID == certID && !prev.WindowStart.IsZero() &&
		!start.After(prev.WindowStart.Add(-earlierThreshold))
}

// NextPoll 返回下次查询 ARI 的时刻:遵循 Retry-After,并限制在 [ARIMinPoll, ARIMaxPoll]。
func NextPoll(now time.Time, retryAfter time.Duration) time.Time {
	if retryAfter <= 0 {
		retryAfter = ARIDefaultPoll
	}
	return now.Add(min(max(retryAfter, ARIMinPoll), ARIMaxPoll))
}

// SameCert 报告云侧观测到的证书是否就是 leaf:起止时间都在误差内一致,
// 云侧未给起始时间时只比到期时间。
func SameCert(deployed Validity, leaf *x509.Certificate) bool {
	if leaf == nil || (deployed.NotAfter.Sub(leaf.NotAfter)).Abs() > sameCertTolerance {
		return false
	}
	return deployed.NotBefore.IsZero() || deployed.NotBefore.Sub(leaf.NotBefore).Abs() <= sameCertTolerance
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
