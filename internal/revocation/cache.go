package revocation

import (
	"crypto/sha256"
	"crypto/x509"
	"sync"
	"time"
)

const (
	maxCacheEntries = 4096
	maxOCSPCacheTTL = 15 * time.Minute
	maxCRLCacheTTL  = 15 * time.Minute
	maxAIACacheTTL  = 1 * time.Hour
)

type cacheEntry struct {
	data      []byte
	cert      *x509.Certificate
	expiresAt time.Time
}

type responseCache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
}

var defaultCache = &responseCache{
	entries: make(map[string]cacheEntry, 64),
}

// ClearCache flushes all cached OCSP, CRL, and AIA responses.
func ClearCache() {
	defaultCache.mu.Lock()
	defaultCache.entries = make(map[string]cacheEntry, 64)
	defaultCache.mu.Unlock()
}

func (c *responseCache) getBytes(key string) ([]byte, bool) {
	now := time.Now()
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.After(e.expiresAt) {
		return nil, false
	}
	return e.data, true
}

func (c *responseCache) getCert(key string) (*x509.Certificate, bool) {
	now := time.Now()
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || e.cert == nil || now.After(e.expiresAt) {
		return nil, false
	}
	return e.cert, true
}

func (c *responseCache) putBytes(key string, data []byte, ttl time.Duration) {
	if ttl <= 0 || len(data) == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.entries) >= maxCacheEntries {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCacheEntries {
			// Still full: reset to keep memory strictly bounded
			c.entries = make(map[string]cacheEntry, 64)
		}
	}
	c.entries[key] = cacheEntry{data: data, expiresAt: now.Add(ttl)}
	c.mu.Unlock()
}

func (c *responseCache) putCert(key string, cert *x509.Certificate, ttl time.Duration) {
	if ttl <= 0 || cert == nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.entries) >= maxCacheEntries {
		c.entries = make(map[string]cacheEntry, 64)
	}
	c.entries[key] = cacheEntry{cert: cert, expiresAt: now.Add(ttl)}
	c.mu.Unlock()
}

func ocspCacheKey(url string, cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "ocsp:" + url + ":" + string(sum[:])
}

func clampTTL(until time.Time, maxTTL time.Duration) time.Duration {
	if until.IsZero() {
		return maxTTL
	}
	// Refresh 5 minutes before NextUpdate
	d := time.Until(until) - 5*time.Minute
	if d <= 0 {
		return 0
	}
	if d > maxTTL {
		return maxTTL
	}
	return d
}
