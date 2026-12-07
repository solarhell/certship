package cloudstate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solarhell/certship/internal/discovery"
)

func TestRefreshCoalescesAndInvalidates(t *testing.T) {
	c := newCache()
	var calls atomic.Int32
	load := func() (discovery.Result, error) { calls.Add(1); return discovery.Result{ObservedAt: time.Now()}, nil }
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if _, err := c.refresh(context.Background(), [32]byte{1}, false, load); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent refreshes called cloud %d times", calls.Load())
	}
	if _, err := c.refresh(context.Background(), [32]byte{2}, false, load); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatal("account/config change reused previous inventory")
	}
	if _, err := c.refresh(context.Background(), [32]byte{2}, true, load); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatal("explicit user refresh did not query cloud")
	}
}

func TestRefreshFailureDoesNotReturnOldInventory(t *testing.T) {
	c := newCache()
	key := [32]byte{1}
	old := discovery.Result{ObservedAt: time.Now()}
	_, _ = c.refresh(context.Background(), key, true, func() (discovery.Result, error) { return old, nil })
	failure := errors.New("cloud unavailable")
	result, err := c.refresh(context.Background(), key, true, func() (discovery.Result, error) { return discovery.Result{}, failure })
	if !errors.Is(err, failure) || !result.Result.ObservedAt.IsZero() {
		t.Fatal("failed explicit refresh returned stale cloud state")
	}
}

func TestRefreshWaitIsCancellable(t *testing.T) {
	c := newCache()
	c.gate <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.refresh(ctx, [32]byte{}, false, func() (discovery.Result, error) {
		t.Fatal("cancelled waiter scanned cloud")
		return discovery.Result{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRefreshSinceRejectsStaleAndCoalescesConcurrentWaiters(t *testing.T) {
	c := newCache()
	key := [32]byte{1}
	t0 := time.Now()

	// Seed cache with an older observation.
	first, err := c.refreshAt(context.Background(), key, false, time.Time{}, func() (discovery.Result, error) {
		return discovery.Result{ObservedAt: t0}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Result.ObservedAt.Equal(t0) || first.FromCache {
		t.Fatalf("expected fresh t0=%v, got %+v", t0, first)
	}

	// Reusing with a requirement older than t0 should hit cache without calling load.
	var calls atomic.Int32
	cached, err := c.refreshAt(context.Background(), key, false, t0.Add(-time.Second), func() (discovery.Result, error) {
		calls.Add(1)
		return discovery.Result{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 || !cached.Result.ObservedAt.Equal(t0) || !cached.FromCache {
		t.Fatalf("expected cache hit without load, calls=%d cached=%+v", calls.Load(), cached)
	}

	// Multiple concurrent waiters with minObservedAt > t0 arriving while load is in flight
	// should coalesce into a single load whose ObservedAt satisfies all of them.
	entered := make(chan struct{})
	release := make(chan struct{})
	t1 := t0.Add(time.Second)
	t2 := t0.Add(2 * time.Second)
	t3 := t0.Add(3 * time.Second)

	slowLoad := func() (discovery.Result, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return discovery.Result{ObservedAt: t3}, nil
	}

	var group sync.WaitGroup
	firstStarted := make(chan struct{})
	group.Go(func() {
		close(firstStarted)
		res, err := c.refreshAt(context.Background(), key, false, t1, slowLoad)
		if err != nil {
			t.Error(err)
			return
		}
		if res.Result.ObservedAt.Before(t1) {
			t.Errorf("waiter 1 got stale observation %v < %v", res.Result.ObservedAt, t1)
		}
	})
	<-firstStarted
	<-entered

	for _, minObs := range []time.Time{t1, t2, t3} {
		group.Go(func() {
			res, err := c.refreshAt(context.Background(), key, false, minObs, slowLoad)
			if err != nil {
				t.Error(err)
				return
			}
			if res.Result.ObservedAt.Before(minObs) {
				t.Errorf("waiter got stale observation %v < %v", res.Result.ObservedAt, minObs)
			}
		})
	}
	// Close release on the next turn; the concurrent goroutines will either already be blocked on c.gate
	// or run right after and observe the freshly populated cache with ObservedAt == t3 >= minObs.
	close(release)
	group.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected concurrent waiters to coalesce into 1 load, got %d", calls.Load())
	}
}
