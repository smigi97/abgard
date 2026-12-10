// Package redis implements the decision cache, counters, scores and replay
// cache on Redis. Every key written has a TTL, and every key is passed to
// scripts through KEYS so a Redis ACL key pattern (~ag:*) applies.
package redis

import (
	"context"
	"crypto/tls"
	"errors"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/smigi97/abgard/internal/core"
)

// Options configure the cache.
type Options struct {
	Addr        string
	Username    string
	Password    string
	DB          int
	TLS         bool
	Prefix      string        // e.g. "ag:"
	Timeout     time.Duration // per operation
	MaxScoreTTL time.Duration
}

// Cache implements core.DecisionCache, core.Counters, core.ScoreStore and core.ReplayCache.
type Cache struct {
	c       *goredis.Client
	prefix  string
	timeout time.Duration
	maxTTL  time.Duration
}

// Open creates a client. It does not contact Redis.
func Open(o Options) *Cache {
	opts := &goredis.Options{
		Addr:                  o.Addr,
		Username:              o.Username,
		Password:              o.Password,
		DB:                    o.DB,
		DialTimeout:           time.Second,
		ReadTimeout:           o.Timeout,
		WriteTimeout:          o.Timeout,
		ContextTimeoutEnabled: true,
		PoolSize:              32,
		MaxRetries:            0, // a check must not wait for retries: it fails open instead
	}
	if o.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if o.MaxScoreTTL == 0 {
		o.MaxScoreTTL = 7 * 24 * time.Hour
	}
	return &Cache{c: goredis.NewClient(opts), prefix: o.Prefix, timeout: o.Timeout, maxTTL: o.MaxScoreTTL}
}

// Close closes the client.
func (c *Cache) Close() error { return c.c.Close() }

func (c *Cache) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.timeout)
}

func (c *Cache) dkey(k core.SubjectKey) string {
	return c.prefix + "d:" + string(k.Kind) + ":" + k.Hash.String()
}
func (c *Cache) akey(k core.SubjectKey) string {
	return c.prefix + "a:" + string(k.Kind) + ":" + k.Hash.String()
}

// Ping checks connectivity.
func (c *Cache) Ping(ctx context.Context) error {
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return c.c.Ping(ctx).Err()
}

func encodeDecision(d core.CachedDecision) string {
	return d.ID + "|" + strconv.Itoa(int(d.Action)) + "|" + strconv.Itoa(int(d.Mode)) + "|" + strconv.FormatInt(d.ExpiresAt.UnixMilli(), 10)
}

func decodeDecision(s string) (core.CachedDecision, bool) {
	p := strings.Split(s, "|")
	if len(p) != 4 {
		return core.CachedDecision{}, false
	}
	a, err1 := strconv.Atoi(p[1])
	m, err2 := strconv.Atoi(p[2])
	ms, err3 := strconv.ParseInt(p[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || a < 0 || a > int(core.ActionBlock) || (m != 0 && m != 1) {
		return core.CachedDecision{}, false
	}
	return core.CachedDecision{ID: p[0], Action: core.Action(a), Mode: core.Mode(m), ExpiresAt: time.UnixMilli(ms).UTC()}, true
}

// putDecision keeps a cached decision that outranks the new one (enforcing
// beats dry-run, then the stronger action; see core.Outranks).
var putDecision = goredis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if cur then
  local a, m = string.match(cur, '^[^|]*|(%d+)|(%d+)|')
  a, m = tonumber(a), tonumber(m)
  local na, nm = tonumber(ARGV[2]), tonumber(ARGV[4])
  if a and m and (m > nm or (m == nm and a > na)) then return 0 end
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[3])
return 1
`)

func (c *Cache) PutDecision(ctx context.Context, k core.SubjectKey, d core.CachedDecision, now time.Time) error {
	ttl := d.ExpiresAt.Sub(now)
	if ttl < time.Millisecond {
		return nil
	}
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return putDecision.Run(ctx, c.c, []string{c.dkey(k)}, encodeDecision(d), int(d.Action), ttl.Milliseconds(), int(d.Mode)).Err()
}

func (c *Cache) DeleteDecision(ctx context.Context, k core.SubjectKey) error {
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return c.c.Del(ctx, c.dkey(k)).Err()
}

func (c *Cache) PutAllow(ctx context.Context, k core.SubjectKey, ttl time.Duration) error {
	if ttl < time.Millisecond {
		return nil
	}
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return c.c.Set(ctx, c.akey(k), "1", ttl).Err()
}

func (c *Cache) DeleteAllow(ctx context.Context, k core.SubjectKey) error {
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return c.c.Del(ctx, c.akey(k)).Err()
}

// Lookup reads allow markers and decisions for all keys in one MGET.
func (c *Cache) Lookup(ctx context.Context, keys []core.SubjectKey) ([]core.LookupResult, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	names := make([]string, 0, 2*len(keys))
	for _, k := range keys {
		names = append(names, c.akey(k), c.dkey(k))
	}
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	vals, err := c.c.MGet(ctx, names...).Result()
	if err != nil {
		return nil, err
	}
	out := make([]core.LookupResult, len(keys))
	for i, k := range keys {
		out[i].Key = k
		out[i].Allowlisted = vals[2*i] != nil
		if s, ok := vals[2*i+1].(string); ok {
			if d, ok := decodeDecision(s); ok {
				out[i].Decision = &d
			}
		}
	}
	return out, nil
}

// scan iterates keys matching pattern in batches. Maintenance only: it uses
// a longer timeout than the hot path.
func (c *Cache) scan(ctx context.Context, pattern string, fn func([]string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var cursor uint64
	for {
		keys, next, err := c.c.Scan(ctx, cursor, pattern, 500).Result()
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			if err := fn(keys); err != nil {
				return err
			}
		}
		if next == 0 {
			return nil
		}
		cursor = next
	}
}

func (c *Cache) PruneDecisions(ctx context.Context, keep map[string]struct{}) (int, error) {
	n := 0
	err := c.scan(ctx, c.prefix+"d:*", func(keys []string) error {
		vals, err := c.c.MGet(ctx, keys...).Result()
		if err != nil {
			return err
		}
		var del []string
		for i, v := range vals {
			s, _ := v.(string)
			d, ok := decodeDecision(s)
			if _, kept := keep[d.ID]; v != nil && (!ok || !kept) {
				del = append(del, keys[i])
			}
		}
		if len(del) > 0 {
			n += len(del)
			return c.c.Del(ctx, del...).Err()
		}
		return nil
	})
	return n, err
}

func (c *Cache) PruneAllows(ctx context.Context, keep map[core.SubjectKey]struct{}) (int, error) {
	want := make(map[string]bool, len(keep))
	for k := range keep {
		want[c.akey(k)] = true
	}
	n := 0
	err := c.scan(ctx, c.prefix+"a:*", func(keys []string) error {
		var del []string
		for _, k := range keys {
			if !want[k] {
				del = append(del, k)
			}
		}
		if len(del) > 0 {
			n += len(del)
			return c.c.Del(ctx, del...).Err()
		}
		return nil
	})
	return n, err
}

var incr = goredis.NewScript(`
local n = redis.call('INCR', KEYS[1])
if redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return n
`)

// Incr implements core.Counters with fixed windows.
func (c *Cache) Incr(ctx context.Context, key string, window time.Duration, now time.Time) (int64, error) {
	bucket := now.UnixNano() / int64(window)
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	return incr.Run(ctx, c.c, []string{c.prefix + "c:" + key + ":" + strconv.FormatInt(bucket, 10)}, window.Milliseconds()).Int64()
}

var addDecayed = goredis.NewScript(`
local now = tonumber(ARGV[1])
local hl = tonumber(ARGV[2])
local w = tonumber(ARGV[3])
local maxttl = tonumber(ARGV[4])
local v = 0
local cur = redis.call('GET', KEYS[1])
if cur then
  local sv, st = string.match(cur, '^([^|]+)|(%d+)$')
  if sv then
    local el = now - tonumber(st)
    if el < 0 then el = 0 end
    v = tonumber(sv) * math.pow(2, -el / hl)
  end
end
v = v + w
local ttl = maxttl
if v > 0.01 then
  local t = math.floor(math.log(v / 0.01) / math.log(2) * hl) + 1000
  if t < ttl then ttl = t end
else
  ttl = 1000
end
redis.call('SET', KEYS[1], string.format('%.6f', v) .. '|' .. ARGV[1], 'PX', ttl)
return string.format('%.6f', v)
`)

// AddDecayed implements core.ScoreStore.
func (c *Cache) AddDecayed(ctx context.Context, k core.SubjectKey, p core.Provenance, w float64, halfLife time.Duration, now time.Time) (float64, error) {
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	key := c.prefix + "s:" + string(k.Kind) + ":" + k.Hash.String() + ":" + p.String()
	s, err := addDecayed.Run(ctx, c.c, []string{key},
		now.UnixMilli(), halfLife.Milliseconds(), strconv.FormatFloat(w, 'f', 6, 64), c.maxTTL.Milliseconds()).Text()
	if err != nil {
		return 0, err
	}
	return strconv.ParseFloat(s, 64)
}

// Remember implements core.ReplayCache.
func (c *Cache) Remember(ctx context.Context, keyID, nonce string, ttl time.Duration) (bool, error) {
	ctx, cancel := c.ctx(ctx)
	defer cancel()
	ok, err := c.c.SetNX(ctx, c.prefix+"n:"+keyID+":"+nonce, "1", ttl).Result()
	if errors.Is(err, goredis.Nil) {
		return false, nil
	}
	return ok, err
}

var (
	_ core.DecisionCache = (*Cache)(nil)
	_ core.Counters      = (*Cache)(nil)
	_ core.ScoreStore    = (*Cache)(nil)
	_ core.ReplayCache   = (*Cache)(nil)
)
