package scanservice

import (
	"reflect"
	"sync"
	"testing"
)

func TestBackgroundExecutionManagerSharesNativeTaskUntilLastRelease(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	manager := newBackgroundExecutionManager(
		func(locale string) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, "start:"+locale)
		},
		func() {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, "stop")
		},
	)

	releaseScan := manager.acquire("zh")
	releaseRoute := manager.acquire("en")
	releaseScan()

	mu.Lock()
	gotAfterFirstRelease := append([]string(nil), calls...)
	mu.Unlock()
	if want := []string{"start:zh"}; !reflect.DeepEqual(gotAfterFirstRelease, want) {
		t.Fatalf("native calls after first release = %v, want %v", gotAfterFirstRelease, want)
	}

	releaseRoute()
	releaseRoute() // A lease is safe to release more than once.

	mu.Lock()
	got := append([]string(nil), calls...)
	mu.Unlock()
	if want := []string{"start:zh", "stop"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("native calls after final release = %v, want %v", got, want)
	}
}

func TestBackgroundExecutionManagerStopsAfterConcurrentLeasesFinish(t *testing.T) {
	var mu sync.Mutex
	starts, stops := 0, 0
	manager := newBackgroundExecutionManager(
		func(string) { mu.Lock(); starts++; mu.Unlock() },
		func() { mu.Lock(); stops++; mu.Unlock() },
	)

	const taskCount = 16
	leases := make([]func(), taskCount)
	for i := range leases {
		leases[i] = manager.acquire("en")
	}
	var wg sync.WaitGroup
	for _, release := range leases {
		wg.Add(1)
		go func(release func()) {
			defer wg.Done()
			release()
		}(release)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if starts != 1 || stops != 1 {
		t.Fatalf("native start/stop calls = %d/%d, want 1/1", starts, stops)
	}
}

func TestBackgroundExecutionManagerReopensAfterNativeExpiration(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	manager := newBackgroundExecutionManager(
		func(string) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, "start")
		},
		func() {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, "stop")
		},
	)

	releaseFirst := manager.acquire("en")
	manager.markExpired()
	releaseSecond := manager.acquire("zh")
	releaseFirst()
	releaseSecond()

	mu.Lock()
	got := append([]string(nil), calls...)
	mu.Unlock()
	if want := []string{"start", "start", "stop"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("native calls across expiration = %v, want %v", got, want)
	}
}
