package cloudstate_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	pgx "github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/cloudstate"
	"github.com/solarhell/certship/internal/config"
	"github.com/solarhell/certship/pkg/database"
)

// setupDatabase 在 CERTSHIP_TEST_POSTGRES_DSN 指向的实例上建一个临时库并接入 database 包。
// 库里没有启用的云账号，因此每次观测都不会访问阿里云。
func setupDatabase(t *testing.T) {
	t.Helper()
	dsn := os.Getenv("CERTSHIP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("CERTSHIP_TEST_POSTGRES_DSN not set")
	}
	ctx := t.Context()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	name := fmt.Sprintf("certship_cloudstate_test_%d", os.Getpid())
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)") })
	database.Setup(config.DatabaseConfig{Host: cfg.Host, Port: uint(cfg.Port), Username: cfg.User, Password: cfg.Password, DB: name})
	t.Cleanup(func() { _ = database.GetClient().Close() })
}

// 进程级观测缓存只有一份，以下步骤必须按顺序在同一个测试里执行。
func TestObservationCacheThroughPublicAPI(t *testing.T) {
	t.Parallel()
	setupDatabase(t)

	if _, ok := cloudstate.LastObservation(); ok {
		t.Fatal("LastObservation reported an observation before any scan")
	}
	first := checkFreshThenCached(t)
	forced := checkForcedRefresh(t, first)
	checkRefreshSince(t, forced)
	checkResolverChangeInvalidates(t)

	if _, err := cloudstate.Resolve(t.Context(), zap.NewNop(), "missing.example.com", false); err == nil {
		t.Fatal("domain absent from cloud observation was resolved")
	}
}

// checkFreshThenCached：首次观测走扫描，紧接着的观测与 LastObservation 复用缓存。
func checkFreshThenCached(t *testing.T) cloudstate.Observation {
	t.Helper()
	first, err := cloudstate.RefreshWithMeta(t.Context(), zap.NewNop(), false)
	if err != nil {
		t.Fatal(err)
	}
	if first.FromCache || first.Result.ObservedAt.IsZero() || !first.Result.Complete() || len(first.Result.Domains) != 0 {
		t.Fatalf("first observation = %+v", first)
	}
	cached, err := cloudstate.RefreshWithMeta(t.Context(), zap.NewNop(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !cached.FromCache || !cached.Result.ObservedAt.Equal(first.Result.ObservedAt) {
		t.Fatalf("fresh observation was not reused: %+v", cached)
	}
	last, ok := cloudstate.LastObservation()
	if !ok || !last.FromCache || !last.Result.ObservedAt.Equal(first.Result.ObservedAt) {
		t.Fatalf("LastObservation = %+v, %v", last, ok)
	}
	return first
}

// checkForcedRefresh：force 总是重新扫描。
func checkForcedRefresh(t *testing.T, previous cloudstate.Observation) cloudstate.Observation {
	t.Helper()
	forced, err := cloudstate.RefreshWithMeta(t.Context(), zap.NewNop(), true)
	if err != nil {
		t.Fatal(err)
	}
	if forced.FromCache || forced.Result.ObservedAt.Before(previous.Result.ObservedAt) {
		t.Fatalf("forced refresh reused cache: %+v", forced)
	}
	return forced
}

// checkRefreshSince：观测时间要求早于缓存时直接复用；晚于缓存时必须重新观测。
func checkRefreshSince(t *testing.T, cached cloudstate.Observation) {
	t.Helper()
	reused, err := cloudstate.RefreshSince(t.Context(), zap.NewNop(), cached.Result.ObservedAt.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !reused.ObservedAt.Equal(cached.Result.ObservedAt) {
		t.Fatalf("older requirement did not reuse cache: %v != %v", reused.ObservedAt, cached.Result.ObservedAt)
	}
	minObservedAt := time.Now()
	since, err := cloudstate.RefreshSince(t.Context(), zap.NewNop(), minObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	if since.ObservedAt.Before(minObservedAt) {
		t.Fatalf("RefreshSince returned stale observation %v < %v", since.ObservedAt, minObservedAt)
	}
}

// checkResolverChangeInvalidates：解析器配置是缓存键的一部分，改配置后不得复用旧观测。
func checkResolverChangeInvalidates(t *testing.T) {
	t.Helper()
	settings, err := database.GetAppSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err = settings.Update().SetDNSResolvers("223.5.5.5:53").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	changed, err := cloudstate.RefreshWithMeta(t.Context(), zap.NewNop(), false)
	if err != nil {
		t.Fatal(err)
	}
	if changed.FromCache {
		t.Fatal("resolver configuration change reused previous inventory")
	}
}
