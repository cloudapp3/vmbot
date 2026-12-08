package cas

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultCASTimeout      = 2500 * time.Millisecond
	defaultPositiveTTL     = 1 * time.Hour
	defaultNegativeTTL     = 15 * time.Minute
	defaultMaxCacheEntries = 8192
)

type cacheEntry struct {
	banned    bool
	expiresAt time.Time
}

type casResponse struct {
	OK          bool   `json:"ok"`
	Description string `json:"description,omitempty"`
}

// Client queries the public Combot Anti-Spam (CAS) database with an in-memory TTL cache.
// Network or upstream failures fail open (false, error) so group chat never stalls.
type Client struct {
	baseURL    string
	httpClient *http.Client

	mu    sync.RWMutex
	cache map[int64]cacheEntry
}

// NewClient constructs a CAS lookup client.
func NewClient(baseURL string, httpClient *http.Client) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = "https://api.cas.chat"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultCASTimeout}
	}
	return &Client{
		baseURL:    trimmed,
		httpClient: httpClient,
		cache:      make(map[int64]cacheEntry),
	}
}

// IsBanned reports whether userID is listed as a known spammer in CAS.
func (c *Client) IsBanned(ctx context.Context, userID int64) (bool, error) {
	if c == nil || userID <= 0 {
		return false, nil
	}
	now := time.Now()
	c.mu.RLock()
	cached, found := c.cache[userID]
	c.mu.RUnlock()
	if found && now.Before(cached.expiresAt) {
		return cached.banned, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, defaultCASTimeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/check?user_id=%d", c.baseURL, userID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "vmbot/0.1 (+https://github.com/cloudapp3/vmbot)")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false, fmt.Errorf("cas unexpected HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil {
		return false, err
	}
	var parsed casResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, err
	}

	ttl := defaultNegativeTTL
	if parsed.OK {
		ttl = defaultPositiveTTL
	}

	c.mu.Lock()
	if len(c.cache) >= defaultMaxCacheEntries {
		// Evict expired entries, or clear half on saturation.
		for k, v := range c.cache {
			if now.After(v.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= defaultMaxCacheEntries {
			c.cache = make(map[int64]cacheEntry)
		}
	}
	c.cache[userID] = cacheEntry{
		banned:    parsed.OK,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()

	return parsed.OK, nil
}
