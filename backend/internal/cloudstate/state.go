// Package cloudstate keeps short-lived cloud observations in memory. The database
// stores management intent and certificate material, never the current inventory.
package cloudstate

import (
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/discovery"
	"github.com/solarhell/certship/pkg/database"
	"github.com/solarhell/certship/pkg/ent"
	"github.com/solarhell/certship/pkg/ent/cloudaccount"
)

const freshness = 30 * time.Second

// Observation bundles a discovery snapshot with whether it was served from cache.
type Observation struct {
	Result    discovery.Result
	FromCache bool
}

// cache 合并并发的云端扫描，并在 30 秒内复用同一组账号与解析器的观测结果。
type cache struct {
	gate       chan struct{}
	key        [32]byte
	value      discovery.Result
	validUntil time.Time
}

func newCache() *cache {
	return &cache{gate: make(chan struct{}, 1), key: [32]byte{}, value: discovery.Result{Domains: nil, Coverage: discovery.Coverage{}, ObservedAt: time.Time{}}, validUntil: time.Time{}}
}

//nolint:gochecknoglobals // 进程级观测缓存：daemon 与 API 层经包级函数共享同一份，才能合并并发扫描
var observations = newCache()

// last 返回最近一次观测，不触发扫描；正在扫描或尚无观测时返回 false。
func (c *cache) last() (Observation, bool) {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	default:
		return Observation{}, false
	}
	if c.validUntil.IsZero() {
		return Observation{}, false
	}
	return Observation{Result: c.value, FromCache: true}, true
}

// refreshAt 在 key 未变、缓存未过期且观测时间不早于 minObservedAt（零值表示不限）时复用缓存，
// 否则调用 load 重新观测；force 为 true 时总是重新观测。并发调用串行化，后来者可复用前者的结果。
func (c *cache) refreshAt(ctx context.Context, key [32]byte, force bool, minObservedAt time.Time, load func() (discovery.Result, error)) (Observation, error) {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return Observation{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	if !force && key == c.key && time.Now().Before(c.validUntil) && (minObservedAt.IsZero() || !c.value.ObservedAt.Before(minObservedAt)) {
		return Observation{Result: c.value, FromCache: true}, nil
	}
	value, err := load()
	if err != nil {
		return Observation{}, err
	}
	c.key, c.value, c.validUntil = key, value, time.Now().Add(freshness)
	return Observation{Result: value, FromCache: false}, nil
}

// Refresh forces a new observation for user refreshes and scheduled scans.
// Concurrent task execution can reuse that observation for at most 30 seconds;
// writes additionally verify the target immediately before deployment.
// opts 透传给 [discovery.Run]（如私有化/测试 endpoint）。
func Refresh(ctx context.Context, logger *zap.Logger, force bool, opts ...discovery.Option) (discovery.Result, error) {
	obs, err := RefreshWithMeta(ctx, logger, force, opts...)
	return obs.Result, err
}

// RefreshWithMeta returns a discovery snapshot together with cache provenance.
func RefreshWithMeta(ctx context.Context, logger *zap.Logger, force bool, opts ...discovery.Option) (Observation, error) {
	return refreshWith(ctx, logger, force, time.Time{}, opts)
}

// LastObservation returns the latest cached observation without triggering a scan.
func LastObservation() (Observation, bool) {
	return observations.last()
}

// RefreshSince returns a cloud observation collected at or after minObservedAt,
// coalescing concurrent callers into a single cloud scan when possible.
func RefreshSince(ctx context.Context, logger *zap.Logger, minObservedAt time.Time, opts ...discovery.Option) (discovery.Result, error) {
	obs, err := refreshWith(ctx, logger, false, minObservedAt, opts)
	return obs.Result, err
}

func refreshWith(ctx context.Context, logger *zap.Logger, force bool, minObservedAt time.Time, opts []discovery.Option) (Observation, error) {
	accounts, err := database.GetClient().CloudAccount.Query().Where(cloudaccount.EnabledEQ(true)).Order(ent.Asc(cloudaccount.FieldID)).All(ctx)
	if err != nil {
		return Observation{}, err
	}
	return refreshAccountsWith(ctx, logger, accounts, force, minObservedAt, opts)
}

func RefreshAccounts(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, force bool) (discovery.Result, error) {
	obs, err := refreshAccountsWith(ctx, logger, accounts, force, time.Time{}, nil)
	return obs.Result, err
}

func refreshAccountsWith(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, force bool, minObservedAt time.Time, opts []discovery.Option) (Observation, error) {
	resolvers := database.DNSResolvers(ctx)
	encoded, err := json.Marshal(struct {
		Accounts  []*ent.CloudAccount
		Resolvers []string
	}{Accounts: accounts, Resolvers: resolvers})
	if err != nil {
		return Observation{}, fmt.Errorf("identify cloud accounts: %w", err)
	}
	key := sha256.Sum256(encoded)
	return observations.refreshAt(ctx, key, force, minObservedAt, func() (discovery.Result, error) {
		result := discovery.Run(ctx, logger, accounts, resolvers, opts...)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return discovery.Result{}, ctxErr
		}
		return result, nil
	})
}

func Resolve(ctx context.Context, logger *zap.Logger, domain string, force bool, opts ...discovery.Option) (discovery.DomainInfo, error) {
	result, err := Refresh(ctx, logger, force, opts...)
	if err != nil {
		return discovery.DomainInfo{}, err
	}
	return selectDomainInfo(result, domain)
}

// ResolveSince resolves domain from a cloud observation collected at or after minObservedAt.
func ResolveSince(ctx context.Context, logger *zap.Logger, domain string, minObservedAt time.Time, opts ...discovery.Option) (discovery.DomainInfo, error) {
	result, err := RefreshSince(ctx, logger, minObservedAt, opts...)
	if err != nil {
		return discovery.DomainInfo{}, err
	}
	return selectDomainInfo(result, domain)
}

func selectDomainInfo(result discovery.Result, domain string) (discovery.DomainInfo, error) {
	info, ok := result.Lookup(domain)
	if !ok {
		return discovery.DomainInfo{}, fmt.Errorf("云上未确认域名 %s 的有效绑定，请检查云资源或扫描错误", domain)
	}
	if !result.Deployable(info) {
		return discovery.DomainInfo{}, fmt.Errorf("域名 %s 的部署目标尚未确认，暂不签发或部署", domain)
	}
	if !info.CertKnown {
		return discovery.DomainInfo{}, fmt.Errorf("域名 %s 的线上证书查询失败，暂不签发或部署", domain)
	}
	return info, nil
}
