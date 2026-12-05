package internet

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOutboundInterfaceIndexCacheHitAndExpiry(t *testing.T) {
	now := time.Unix(100, 0)
	var calls int
	c := &interfaceIndexCache{now: func() time.Time { return now }, lookup: func(string) (int, error) {
		calls++
		return calls, nil
	}}
	a, hit, err := c.get("en0")
	if err != nil || hit || a.index != 1 {
		t.Fatalf("first: %+v %v %v", a, hit, err)
	}
	b, hit, err := c.get("en0")
	if err != nil || !hit || b.index != 1 || calls != 1 {
		t.Fatalf("hit: %+v %v %v calls=%d", b, hit, err, calls)
	}
	now = now.Add(outboundInterfaceIndexTTL)
	b, hit, err = c.get("en0")
	if err != nil || hit || b.index != 2 || calls != 2 {
		t.Fatalf("expired: %+v %v %v calls=%d", b, hit, err, calls)
	}
}

func TestOutboundInterfaceIndexCoalescesConcurrentMiss(t *testing.T) {
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	c := &interfaceIndexCache{now: time.Now, lookup: func(string) (int, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return 7, nil
	}}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, _, err := c.get("en0")
			if err != nil || e.index != 7 {
				t.Errorf("lookup: %v %v", e, err)
			}
		}()
	}
	<-entered
	close(release)
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("lookups = %d, want 1", got)
	}
}

func TestOutboundInterfaceIndexBindRefreshOnFailure(t *testing.T) {
	var calls int
	c := &interfaceIndexCache{now: time.Now, lookup: func(string) (int, error) { calls++; return calls, nil }}
	if _, _, err := c.get("en0"); err != nil {
		t.Fatal(err)
	}
	var seen []int
	err := c.bind("en0", "IP_BOUND_IF", func(n int) error {
		seen = append(seen, n)
		if n == 1 {
			return errors.New("invalid index")
		}
		return nil
	})
	if err != nil || calls != 2 || len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("bind: err=%v calls=%d indexes=%v", err, calls, seen)
	}
}

func TestOutboundInterfaceIndexCoalescedWaiterRefreshOnFailure(t *testing.T) {
	// Recreate a waiter that has observed a flight which just completed.
	// The set callback publishes the completed lookup as the leader does.
	old := interfaceIndexEntry{index: 1, expires: time.Now().Add(time.Second)}
	done := make(chan struct{})
	close(done)
	var calls int
	c := &interfaceIndexCache{
		now:     time.Now,
		lookup:  func(string) (int, error) { calls++; return 2, nil },
		flights: map[string]*interfaceIndexFlight{"en0": {done: done, entry: old}},
	}
	var seen []int
	err := c.bind("en0", "IP_BOUND_IF", func(n int) error {
		seen = append(seen, n)
		if n == 1 {
			c.mu.Lock()
			delete(c.flights, "en0")
			c.entries = map[string]interfaceIndexEntry{"en0": old}
			c.mu.Unlock()
			return errors.New("invalid index")
		}
		return nil
	})
	if err != nil || calls != 1 || len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("bind: err=%v refreshes=%d indexes=%v", err, calls, seen)
	}
}

func TestOutboundInterfaceIndexBindUnchangedErrorEvicts(t *testing.T) {
	var calls, writes int
	c := &interfaceIndexCache{now: time.Now, lookup: func(string) (int, error) { calls++; return 4, nil }}
	if _, _, err := c.get("en0"); err != nil {
		t.Fatal(err)
	}
	err := c.bind("en0", "IP_BOUND_IF", func(int) error { writes++; return errors.New("failed") })
	if err == nil || calls != 2 || writes != 1 {
		t.Fatalf("err=%v lookups=%d writes=%d", err, calls, writes)
	}
	_, hit, err := c.get("en0")
	if err != nil || hit || calls != 3 {
		t.Fatalf("failing entry retained: hit=%v err=%v calls=%d", hit, err, calls)
	}
}
