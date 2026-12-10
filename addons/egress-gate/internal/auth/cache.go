package auth

import (
	"container/list"
	"sync"
	"time"
)

// Cache is a bounded LRU of verified identities keyed by sha256(token).
// Entries expire at min(cacheTTL, tokenExpiry).
type Cache struct {
	mu     sync.Mutex
	ttl    time.Duration
	max    int
	now    func() time.Time
	items  map[string]*list.Element
	order  *list.List // front = most recently used
	hits   int64
	misses int64
	evicts int64
}

type cacheItem struct {
	key     string
	id      Identity
	expires time.Time
}

// NewCache returns a cache with the given TTL and maximum entry count.
// now is injectable for tests.
func NewCache(ttl time.Duration, maxEntries int, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		ttl:   ttl,
		max:   maxEntries,
		now:   now,
		items: map[string]*list.Element{},
		order: list.New(),
	}
}

// Get returns the cached identity for key when present and unexpired.
func (c *Cache) Get(key string) (Identity, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return Identity{}, false
	}
	item := el.Value.(*cacheItem)
	if !c.now().Before(item.expires) {
		c.order.Remove(el)
		delete(c.items, key)
		return Identity{}, false
	}
	c.order.MoveToFront(el)
	return item.id, true
}

// Put stores id under key, evicting the least recently used entry when the
// cache is full. The entry expires at min(now+ttl, id.Expiry).
func (c *Cache) Put(key string, id Identity) {
	expiry := c.now().Add(c.ttl)
	if !id.Expiry.IsZero() && id.Expiry.Before(expiry) {
		expiry = id.Expiry
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		el.Value.(*cacheItem).expires = expiry
		return
	}
	el := c.order.PushFront(&cacheItem{key: key, id: id, expires: expiry})
	c.items[key] = el
	for len(c.items) > c.max {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheItem).key)
		c.evicts++
	}
}

// Len reports the current entry count.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
