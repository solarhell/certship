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

type cache struct {
	gate       chan struct{}
	key        [32]byte
	value      discovery.Result
	validUntil time.Time
}

func newCache() *cache { return &cache{gate: make(chan struct{}, 1)} }

var observations = newCache()

func (c *cache) refresh(ctx context.Context, key [32]byte, force bool, load func() (discovery.Result, error)) (discovery.Result, error) {
	return c.refreshAt(ctx, key, force, time.Time{}, load)
}

func (c *cache) refreshAt(ctx context.Context, key [32]byte, force bool, minObservedAt time.Time, load func() (discovery.Result, error)) (discovery.Result, error) {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return discovery.Result{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return discovery.Result{}, err
	}
	if !force && key == c.key && time.Now().Before(c.validUntil) && (minObservedAt.IsZero() || !c.value.ObservedAt.Before(minObservedAt)) {
		return c.value, nil
	}
	value, err := load()
	if err != nil {
		return discovery.Result{}, err
	}
	c.key, c.value, c.validUntil = key, value, time.Now().Add(freshness)
	return value, nil
}

// Refresh forces a new observation for user refreshes and scheduled scans.
// Concurrent task execution can reuse that observation for at most 30 seconds;
// writes additionally verify the target immediately before deployment.
func Refresh(ctx context.Context, logger *zap.Logger, force bool) (discovery.Result, error) {
	return refreshWith(ctx, logger, force, time.Time{})
}

// RefreshSince returns a cloud observation collected at or after minObservedAt,
// coalescing concurrent callers into a single cloud scan when possible.
func RefreshSince(ctx context.Context, logger *zap.Logger, minObservedAt time.Time) (discovery.Result, error) {
	return refreshWith(ctx, logger, false, minObservedAt)
}

func refreshWith(ctx context.Context, logger *zap.Logger, force bool, minObservedAt time.Time) (discovery.Result, error) {
	accounts, err := database.GetClient().CloudAccount.Query().Where(cloudaccount.EnabledEQ(true)).Order(ent.Asc(cloudaccount.FieldID)).All(ctx)
	if err != nil {
		return discovery.Result{}, err
	}
	return refreshAccountsWith(ctx, logger, accounts, force, minObservedAt)
}

func RefreshAccounts(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, force bool) (discovery.Result, error) {
	return refreshAccountsWith(ctx, logger, accounts, force, time.Time{})
}

func refreshAccountsWith(ctx context.Context, logger *zap.Logger, accounts []*ent.CloudAccount, force bool, minObservedAt time.Time) (discovery.Result, error) {
	resolvers := database.DNSResolvers(ctx)
	encoded, err := json.Marshal(struct {
		Accounts  []*ent.CloudAccount
		Resolvers []string
	}{Accounts: accounts, Resolvers: resolvers})
	if err != nil {
		return discovery.Result{}, fmt.Errorf("identify cloud accounts: %w", err)
	}
	key := sha256.Sum256(encoded)
	return observations.refreshAt(ctx, key, force, minObservedAt, func() (discovery.Result, error) {
		result := discovery.Run(ctx, logger, accounts, resolvers)
		if err := ctx.Err(); err != nil {
			return discovery.Result{}, err
		}
		return result, nil
	})
}

func Resolve(ctx context.Context, logger *zap.Logger, domain string, force bool) (discovery.DomainInfo, error) {
	result, err := Refresh(ctx, logger, force)
	if err != nil {
		return discovery.DomainInfo{}, err
	}
	return selectDomainInfo(result, domain)
}

// ResolveSince resolves domain from a cloud observation collected at or after minObservedAt.
func ResolveSince(ctx context.Context, logger *zap.Logger, domain string, minObservedAt time.Time) (discovery.DomainInfo, error) {
	result, err := RefreshSince(ctx, logger, minObservedAt)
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
