package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/acme"
	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/internal/management"
	"github.com/solarhell/certship/internal/renewal"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
)

// ariConcurrency 同时查询 ARI 的域名数。ARI 是无需签名的 GET,但仍不该一次性打满 CA。
const ariConcurrency = 4

// refreshRenewalInfo 为线上正是 certship 签发证书的托管域名刷新 ARI 建议。
//
// 只在到达 ari_next_check_at 后查询;查询失败不影响续期,过时的建议会让续期规则回到寿命比例。
func (d *Daemon) refreshRenewalInfo(ctx context.Context, mgr *acme.Manager, account *acme.Account, snapshot discovery.Result) {
	states, err := management.Load(ctx, snapshot)
	if err != nil {
		d.logger.Error("读取托管设置失败", zap.Error(err))
		return
	}
	now := time.Now()
	var wg sync.WaitGroup
	sem := make(chan struct{}, ariConcurrency)
	for _, info := range snapshot.Domains {
		dom := states[info.Domain]
		if dom == nil || !dom.Managed || dom.BlockedReason != "" {
			continue
		}
		plan := management.PlanFor(info, dom, now)
		if plan.CertID == "" || (dom.AriCertID == plan.CertID && dom.AriNextCheckAt != nil && dom.AriNextCheckAt.After(now)) {
			continue
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Go(func() {
			defer func() { <-sem }()
			d.refreshDomainARI(ctx, mgr, account, dom, plan)
		})
	}
	wg.Wait()
}

// refreshDomainARI 查询一张证书的 ARI 建议并持久化。
func (d *Daemon) refreshDomainARI(ctx context.Context, mgr *acme.Manager, account *acme.Account, dom *ent.Domain, plan management.Plan) {
	log := d.logger.With(zap.String("domain", dom.Domain), zap.String("ari_cert_id", plan.CertID))
	now := time.Now()
	info, err := mgr.RenewalInfo(ctx, account, plan.Local)
	if err != nil {
		msg := err.Error()
		next := renewal.NextPoll(now, renewal.ARIMinPoll)
		if errors.Is(err, acme.ErrNoARI) {
			msg = "CA 未提供有效的 ARI 建议窗口"
			next = renewal.NextPoll(now, renewal.ARIMaxPoll)
		}
		log.Warn("查询 ARI 失败,按寿命规则续期", zap.Error(err))
		update := dom.Update()
		if dom.AriCertID != plan.CertID {
			// 旧证书的窗口对新证书没有意义
			update = clearARIWindow(update).SetAriCertID(plan.CertID)
		}
		if execErr := update.SetAriError(msg).SetAriNextCheckAt(next).Exec(ctx); execErr != nil {
			log.Warn("保存 ARI 查询错误失败", zap.Error(execErr))
		}
		return
	}
	if !renewal.WindowValid(info.WindowStart, info.WindowEnd, plan.Local.NotAfter) {
		log.Warn("ARI 窗口无效,按寿命规则续期", zap.Time("start", info.WindowStart), zap.Time("end", info.WindowEnd))
		update := clearARIWindow(dom.Update()).SetAriCertID(plan.CertID).
			SetAriError(fmt.Sprintf("ARI 窗口无效: %s ~ %s", info.WindowStart.Format(time.RFC3339), info.WindowEnd.Format(time.RFC3339))).
			SetAriNextCheckAt(renewal.NextPoll(now, info.RetryAfter))
		if execErr := update.Exec(ctx); execErr != nil {
			log.Warn("保存 ARI 查询错误失败", zap.Error(execErr))
		}
		return
	}

	prev := management.ARIState(dom, plan.CertID)
	renewAt := renewal.ScheduleRenewAt(prev, plan.CertID, info.WindowStart, info.WindowEnd, plan.Local.NotAfter)
	err = dom.Update().
		SetAriCertID(plan.CertID).
		SetAriWindowStart(info.WindowStart).
		SetAriWindowEnd(info.WindowEnd).
		SetAriRenewAt(renewAt).
		SetAriExplanationURL(info.ExplanationURL).
		SetAriCheckedAt(now).
		SetAriNextCheckAt(renewal.NextPoll(now, info.RetryAfter)).
		SetAriError("").
		Exec(ctx)
	if err != nil {
		log.Warn("保存 ARI 建议失败", zap.Error(err))
		return
	}
	log.Debug("ARI 建议已更新", zap.Time("window_start", info.WindowStart), zap.Time("window_end", info.WindowEnd), zap.Time("renew_at", renewAt))

	if renewal.MovedEarlier(prev, plan.CertID, info.WindowStart) {
		text := fmt.Sprintf("⚠️ CA 提前了证书续期窗口\n域名: %s\n原窗口起点: %s\n新窗口: %s ~ %s\n计划续期: %s",
			dom.Domain,
			prev.WindowStart.Format(time.DateTime), info.WindowStart.Format(time.DateTime), info.WindowEnd.Format(time.DateTime),
			renewAt.Format(time.DateTime))
		if info.ExplanationURL != "" {
			text += "\n说明: " + info.ExplanationURL
		}
		log.Warn("CA 提前了续期窗口", zap.Time("prev_start", prev.WindowStart), zap.Time("start", info.WindowStart), zap.String("explanation", info.ExplanationURL))
		database.SendToAllFeishuChannels(ctx, text, d.logger)
	}
}
