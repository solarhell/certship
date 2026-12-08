package cloudstate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/solarhell/certship/internal/discovery"
)

func observedAt(at time.Time) discovery.Result {
	return discovery.Result{Domains: nil, Coverage: discovery.Coverage{}, ObservedAt: at}
}

// nowLoad 返回一个记录调用次数、以当前时间为观测时间的扫描函数。
func nowLoad(calls *atomic.Int32) func() (discovery.Result, error) {
	return func() (discovery.Result, error) {
		calls.Add(1)
		return observedAt(time.Now()), nil
	}
}

func TestRefreshCoalescesAndInvalidates(t *testing.T) {
	t.Parallel()
	c := newCache()
	var calls atomic.Int32
	load := nowLoad(&calls)
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if _, err := c.refreshAt(t.Context(), [32]byte{1}, false, time.Time{}, load); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent refreshes called cloud %d times", calls.Load())
	}
	if _, err := c.refreshAt(t.Context(), [32]byte{2}, false, time.Time{}, load); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatal("account/config change reused previous inventory")
	}
	if _, err := c.refreshAt(t.Context(), [32]byte{2}, true, time.Time{}, load); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatal("explicit user refresh did not query cloud")
	}
}

func TestRefreshExpiresAfterFreshnessWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		var calls atomic.Int32
		load := nowLoad(&calls)
		for range 2 {
			if _, err := c.refreshAt(t.Context(), [32]byte{1}, false, time.Time{}, load); err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("fresh observation not reused, calls=%d", calls.Load())
		}
		synctest.Sleep(31 * time.Second)
		obs, err := c.refreshAt(t.Context(), [32]byte{1}, false, time.Time{}, load)
		if err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 2 || obs.FromCache {
			t.Fatalf("stale observation reused after freshness window, calls=%d", calls.Load())
		}
	})
}

func TestRefreshFailureDoesNotReturnOldInventory(t *testing.T) {
	t.Parallel()
	c := newCache()
	key := [32]byte{1}
	old := observedAt(time.Now())
	_, _ = c.refreshAt(t.Context(), key, true, time.Time{}, func() (discovery.Result, error) { return old, nil })
	failure := errors.New("cloud unavailable")
	result, err := c.refreshAt(t.Context(), key, true, time.Time{}, func() (discovery.Result, error) { return observedAt(time.Time{}), failure })
	if !errors.Is(err, failure) || !result.Result.ObservedAt.IsZero() {
		t.Fatal("failed explicit refresh returned stale cloud state")
	}
}

func TestLastObservation(t *testing.T) {
	t.Parallel()
	c := newCache()
	if _, ok := c.last(); ok {
		t.Fatal("empty cache reported an observation")
	}
	at := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	if _, err := c.refreshAt(t.Context(), [32]byte{1}, true, time.Time{}, func() (discovery.Result, error) { return observedAt(at), nil }); err != nil {
		t.Fatal(err)
	}
	obs, ok := c.last()
	if !ok || !obs.FromCache || !obs.Result.ObservedAt.Equal(at) {
		t.Fatalf("Last() = %+v, %v", obs, ok)
	}
}

func TestRefreshWaitIsCancellable(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		entered := make(chan struct{})
		release := make(chan struct{})
		go func() {
			_, _ = c.refreshAt(t.Context(), [32]byte{}, true, time.Time{}, func() (discovery.Result, error) {
				close(entered)
				<-release
				return observedAt(time.Now()), nil
			})
		}()
		<-entered

		// 正在进行的扫描占着缓存，已取消的等待者必须立即返回且不触发扫描。
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := c.refreshAt(ctx, [32]byte{}, false, time.Time{}, func() (discovery.Result, error) {
			t.Error("cancelled waiter scanned cloud")
			return observedAt(time.Time{}), nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		if _, ok := c.last(); ok {
			t.Error("Last() must not block or report while a scan is in flight")
		}
		close(release)
	})
}

func TestRefreshSinceRejectsStaleAndCoalescesConcurrentWaiters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		key := [32]byte{1}
		t0 := time.Now()

		// Seed cache with an older observation.
		first, err := c.refreshAt(t.Context(), key, false, time.Time{}, fixedLoad(nil, observedAt(t0)))
		if err != nil {
			t.Fatal(err)
		}
		if !first.Result.ObservedAt.Equal(t0) || first.FromCache {
			t.Fatalf("expected fresh t0=%v, got %+v", t0, first)
		}

		// Reusing with a requirement older than t0 should hit cache without calling load.
		var calls atomic.Int32
		cached, err := c.refreshAt(t.Context(), key, false, t0.Add(-time.Second), fixedLoad(&calls, observedAt(time.Time{})))
		if err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 0 || !cached.Result.ObservedAt.Equal(t0) || !cached.FromCache {
			t.Fatalf("expected cache hit without load, calls=%d cached=%+v", calls.Load(), cached)
		}

		// Multiple waiters with minObservedAt > t0 arriving while load is in flight
		// should coalesce into a single load whose ObservedAt satisfies all of them.
		minObservedAts := []time.Time{t0.Add(time.Second), t0.Add(time.Second), t0.Add(2 * time.Second), t0.Add(3 * time.Second)}
		runCoalescedWaiters(t, c, key, minObservedAts, &calls, observedAt(t0.Add(3*time.Second)))

		if calls.Load() != 1 {
			t.Fatalf("expected concurrent waiters to coalesce into 1 load, got %d", calls.Load())
		}
	})
}

// fixedLoad 返回一个总是成功返回 result 的扫描函数；calls 非 nil 时记录调用次数。
func fixedLoad(calls *atomic.Int32, result discovery.Result) func() (discovery.Result, error) {
	return func() (discovery.Result, error) {
		if calls != nil {
			calls.Add(1)
		}
		return result, nil
	}
}

// blockingLoad 返回的扫描函数在首次调用时通知 entered 并阻塞到 release 关闭。
func blockingLoad(calls *atomic.Int32, entered, release chan struct{}, result discovery.Result) func() (discovery.Result, error) {
	return func() (discovery.Result, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return result, nil
	}
}

// runCoalescedWaiters 让首个等待者的扫描卡住，其余等待者全部阻塞后再放行，并检查每个等待者拿到的观测足够新。
func runCoalescedWaiters(t *testing.T, c *cache, key [32]byte, minObservedAts []time.Time, calls *atomic.Int32, result discovery.Result) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	slowLoad := blockingLoad(calls, entered, release, result)

	var group sync.WaitGroup
	for i, minObs := range minObservedAts {
		group.Go(func() {
			res, refreshErr := c.refreshAt(t.Context(), key, false, minObs, slowLoad)
			if refreshErr != nil {
				t.Error(refreshErr)
				return
			}
			if res.Result.ObservedAt.Before(minObs) {
				t.Errorf("waiter %d got stale observation %v < %v", i, res.Result.ObservedAt, minObs)
			}
		})
		if i == 0 {
			<-entered
		}
	}
	// 所有等待者都阻塞在缓存锁上后再放行首个扫描。
	synctest.Wait()
	close(release)
	group.Wait()
}
