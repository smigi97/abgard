//go:build integration

// Run against a disposable Redis:
//
//	ABGARD_TEST_REDIS_ADDR=127.0.0.1:6379 go test -tags integration ./internal/cache/redis/
package redis

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

func open(t *testing.T) *Cache {
	t.Helper()
	addr := os.Getenv("ABGARD_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("ABGARD_TEST_REDIS_ADDR not set")
	}
	prefix := "agtest" + strconv.FormatInt(time.Now().UnixNano()%1e6, 10) + ":"
	c := Open(Options{Addr: addr, Prefix: prefix, Timeout: time.Second})
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c
}

func key(b byte) core.SubjectKey {
	var h core.Hash
	h[0] = b
	return core.SubjectKey{Kind: "ip", Hash: h}
}

// [T-8] Every key the cache writes has a TTL.
func TestEveryKeyHasTTL(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	now := time.Now()
	_ = c.PutDecision(ctx, key(1), core.CachedDecision{ID: "d1", Action: core.ActionBlock, Mode: 1, ExpiresAt: now.Add(time.Minute)}, now)
	_ = c.PutAllow(ctx, key(2), time.Minute)
	_, _ = c.Incr(ctx, "v:r:x", time.Minute, now)
	_, _ = c.AddDecayed(ctx, key(3), core.Proven, 5, time.Hour, now)
	_, _ = c.Remember(ctx, "k", "nonce-0123456789ab", time.Minute)
	var cursor uint64
	n := 0
	for {
		keys, next, err := c.c.Scan(ctx, cursor, c.prefix+"*", 100).Result()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			n++
			if ttl := c.c.PTTL(ctx, k).Val(); ttl <= 0 {
				t.Fatalf("key %s has no TTL (%s)", k, ttl)
			}
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	if n != 5 {
		t.Fatalf("expected 5 keys, found %d", n)
	}
}

func TestDecisionCacheSemantics(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	now := time.Now()
	k := key(9)
	block := core.CachedDecision{ID: "b", Action: core.ActionBlock, Mode: 1, ExpiresAt: now.Add(time.Hour)}
	watch := core.CachedDecision{ID: "w", Action: core.ActionWatch, Mode: 1, ExpiresAt: now.Add(time.Hour)}
	_ = c.PutDecision(ctx, k, block, now)
	_ = c.PutDecision(ctx, k, watch, now) // must not weaken
	res, err := c.Lookup(ctx, []core.SubjectKey{k, key(10)})
	if err != nil || res[0].Decision == nil || res[0].Decision.ID != "b" || res[1].Decision != nil {
		t.Fatalf("lookup: %+v %v", res, err)
	}
	// An enforcing decision replaces a stronger dry-run one, never the reverse.
	k2 := key(11)
	_ = c.PutDecision(ctx, k2, core.CachedDecision{ID: "dry", Action: core.ActionBlock, Mode: core.ModeDryRun, ExpiresAt: now.Add(time.Hour)}, now)
	_ = c.PutDecision(ctx, k2, core.CachedDecision{ID: "enf", Action: core.ActionThrottle, Mode: core.ModeEnforce, ExpiresAt: now.Add(time.Hour)}, now)
	_ = c.PutDecision(ctx, k2, core.CachedDecision{ID: "dry2", Action: core.ActionBlock, Mode: core.ModeDryRun, ExpiresAt: now.Add(time.Hour)}, now)
	if res, _ := c.Lookup(ctx, []core.SubjectKey{k2}); res[0].Decision == nil || res[0].Decision.ID != "enf" {
		t.Fatalf("mode ranking: %+v", res[0].Decision)
	}
	if n, _ := c.PruneDecisions(ctx, map[string]struct{}{"enf": {}}); n != 1 {
		t.Fatal("prune did not remove the unknown decision")
	}
	if ok, _ := c.Remember(ctx, "k", "nonce-aaaaaaaaaaaaaaaa", time.Minute); !ok {
		t.Fatal("first nonce refused")
	}
	if ok, _ := c.Remember(ctx, "k", "nonce-aaaaaaaaaaaaaaaa", time.Minute); ok {
		t.Fatal("replayed nonce accepted")
	}
	s1, _ := c.AddDecayed(ctx, k, core.Proven, 8, time.Hour, now)
	s2, _ := c.AddDecayed(ctx, k, core.Proven, 0, time.Hour, now.Add(time.Hour))
	if s1 != 8 || s2 < 3.99 || s2 > 4.01 {
		t.Fatalf("decay: %v then %v", s1, s2)
	}
	if s3, _ := c.AddDecayed(ctx, k, core.Claimed, 1, time.Hour, now); s3 != 1 {
		t.Fatal("claimed score shares the proven score")
	}
}

// A down Redis returns an error quickly (the caller fails open).
func TestUnreachableFailsFast(t *testing.T) {
	c := Open(Options{Addr: "127.0.0.1:1", Prefix: "ag:", Timeout: 25 * time.Millisecond})
	defer c.Close()
	start := time.Now()
	if _, err := c.Lookup(context.Background(), []core.SubjectKey{key(1)}); err == nil {
		t.Fatal("no error from unreachable Redis")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("lookup took %s", d)
	}
}
