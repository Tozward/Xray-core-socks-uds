package internet

import (
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	outboundInterfaceIndexTTL   = time.Second
	maxOutboundInterfaceIndexes = 64
)

type interfaceIndexEntry struct {
	index   int
	expires time.Time
}

type interfaceIndexFlight struct {
	done  chan struct{}
	entry interfaceIndexEntry
	err   error
}

// interfaceIndexCache coalesces concurrent lookups per name. Errors are not
// cached; entries are bounded and expire one second after a successful lookup.
type interfaceIndexCache struct {
	mu      sync.Mutex
	entries map[string]interfaceIndexEntry
	flights map[string]*interfaceIndexFlight
	lookup  func(string) (int, error)
	now     func() time.Time
}

var outboundInterfaceIndexes = &interfaceIndexCache{
	lookup: func(name string) (int, error) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return 0, err
		}
		return iface.Index, nil
	},
	now: time.Now,
}

func (c *interfaceIndexCache) get(name string) (interfaceIndexEntry, bool, error) {
	c.mu.Lock()
	if entry, ok := c.entries[name]; ok && c.now().Before(entry.expires) {
		c.mu.Unlock()
		return entry, true, nil
	}
	if flight := c.flights[name]; flight != nil {
		c.mu.Unlock()
		<-flight.done
		// This caller reused another lookup rather than performing its own.
		// Treat it like a cache hit so a failed bind can refresh stale data.
		return flight.entry, true, flight.err
	}
	flight := &interfaceIndexFlight{done: make(chan struct{})}
	if c.flights == nil {
		c.flights = make(map[string]*interfaceIndexFlight)
	}
	c.flights[name] = flight
	c.mu.Unlock()

	index, err := c.lookup(name)
	c.mu.Lock()
	if err == nil {
		flight.entry = interfaceIndexEntry{index: index, expires: c.now().Add(outboundInterfaceIndexTTL)}
		if c.entries == nil {
			c.entries = make(map[string]interfaceIndexEntry)
		}
		if len(c.entries) >= maxOutboundInterfaceIndexes {
			// Evict the earliest expiry; no background cleanup or goroutine.
			oldestName := ""
			var oldest time.Time
			for key, entry := range c.entries {
				if oldestName == "" || entry.expires.Before(oldest) {
					oldestName, oldest = key, entry.expires
				}
			}
			delete(c.entries, oldestName)
		}
		c.entries[name] = flight.entry
	}
	flight.err = err
	delete(c.flights, name)
	close(flight.done)
	c.mu.Unlock()
	return flight.entry, false, err
}

func (c *interfaceIndexCache) bind(name, option string, set func(int) error) error {
	entry, cached, err := c.get(name)
	if err != nil {
		return NewBindError(errors.New("failed to get interface ", name).Base(err))
	}
	err = set(entry.index)
	if err == nil {
		return nil
	}
	if cached {
		// Do not invalidate a newer result already installed by another caller.
		c.mu.Lock()
		if current, ok := c.entries[name]; ok && current == entry {
			delete(c.entries, name)
		}
		c.mu.Unlock()
		fresh, _, lookupErr := c.get(name)
		if lookupErr != nil {
			return NewBindError(errors.New("failed to get interface ", name).Base(lookupErr))
		}
		if fresh.index != entry.index {
			err = set(fresh.index)
		}
		if err != nil {
			c.mu.Lock()
			if current, ok := c.entries[name]; ok && current == fresh {
				delete(c.entries, name)
			}
			c.mu.Unlock()
		}
	}
	if err != nil {
		return NewBindError(errors.New("failed to set ", option).Base(err))
	}
	return nil
}
