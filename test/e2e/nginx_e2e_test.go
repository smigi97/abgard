//go:build e2e

// End-to-end tests against the example stack with real nginx, abgard,
// Postgres and Redis. They stop, pause and restart containers.
//
//	deploy/compose/gen-secrets.sh
//	docker compose -f deploy/compose/compose.yml -f test/e2e/compose.e2e.yml up -d --build --wait
//	go test -tags e2e -count=1 -v ./test/e2e/
package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/auth"
)

const (
	nginxURL  = "http://127.0.0.1:8080/"
	ingestURL = "http://127.0.0.1:18081/v1/events"
)

var client = &http.Client{Timeout: 5 * time.Second}

func root(t *testing.T) string {
	wd, _ := os.Getwd()
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func compose(t *testing.T, args ...string) {
	t.Helper()
	r := root(t)
	base := []string{"compose", "-f", filepath.Join(r, "deploy/compose/compose.yml"), "-f", filepath.Join(r, "test/e2e/compose.e2e.yml")}
	cmd := exec.Command(dockerBin(), append(base, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
}

func dockerBin() string {
	if d := os.Getenv("DOCKER"); d != "" {
		return d
	}
	return "docker"
}

func secret(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root(t), "deploy/compose/secrets", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(b)
}

func randomIP(t *testing.T) string {
	n, _ := rand.Int(rand.Reader, big.NewInt(250))
	m, _ := rand.Int(rand.Reader, big.NewInt(250))
	return fmt.Sprintf("198.18.%d.%d", n.Int64()+1, m.Int64()+1)
}

func ingest(t *testing.T, n int, ip string) {
	t.Helper()
	key := secret(t, "source_shop")
	for i := 0; i < n; i++ {
		body, _ := json.Marshal(map[string]any{"events": []any{map[string]any{
			"kind": "claim.rejected", "subjects": map[string]string{"ip": ip},
			"fields": map[string]string{"tx_hash": "0xdeadbeef"},
		}}})
		nb := make([]byte, 16)
		_, _ = rand.Read(nb)
		nonce := hex.EncodeToString(nb)
		ts := time.Now().Unix()
		req, _ := http.NewRequest("POST", ingestURL, bytes.NewReader(body))
		req.Header.Set(auth.HeaderKeyID, "shop-1")
		req.Header.Set(auth.HeaderTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(auth.HeaderNonce, nonce)
		req.Header.Set(auth.HeaderSignature, auth.Sign(key, "POST", "/v1/events", ts, nonce, body))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("ingest: %d", resp.StatusCode)
		}
	}
}

// get requests the protected app as client ip and returns the status and
// the time it took.
func get(t *testing.T, ip string) (int, time.Duration) {
	t.Helper()
	req, _ := http.NewRequest("GET", nginxURL, nil)
	req.Header.Set("X-Forwarded-For", ip)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("nginx unreachable: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode, time.Since(start)
}

func eventually(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestNginxEndToEnd(t *testing.T) {
	clean, blocked, throttled := randomIP(t), randomIP(t), randomIP(t)
	ingest(t, 5, blocked)   // score 35 with the example config: block
	ingest(t, 2, throttled) // score 14: throttle

	t.Run("live auth_request decisions", func(t *testing.T) {
		if c, _ := get(t, clean); c != 200 {
			t.Fatalf("clean ip: %d", c)
		}
		if c, _ := get(t, blocked); c != 403 {
			t.Fatalf("blocked ip: %d", c)
		}
		if c, _ := get(t, throttled); c != 429 {
			t.Fatalf("throttled ip: %d", c)
		}
	})

	// The deny file must contain the block before abgard goes away.
	eventually(t, "deny file with the blocked ip", 20*time.Second, func() bool {
		out, err := exec.Command(dockerBin(), "exec", "abgard-nginx-1", "cat", "/etc/nginx/abgard/deny.conf").Output()
		return err == nil && strings.Contains(string(out), blocked+" 1;")
	})
	time.Sleep(3 * time.Second) // nginx polls the file every 2 s and reloads

	t.Run("abgard stopped: fail open, deny file still blocks", func(t *testing.T) {
		compose(t, "stop", "abgard")
		defer compose(t, "start", "abgard")
		c, d := get(t, clean)
		if c != 200 {
			t.Fatalf("clean ip with abgard down: %d (must fail open)", c)
		}
		t.Logf("fail-open latency with abgard stopped, first request: %s", d)
		var worst time.Duration
		for i := 0; i < 20; i++ {
			if c, d := get(t, clean); c != 200 {
				t.Fatalf("clean ip with abgard down: %d", c)
			} else if d > worst {
				worst = d
			}
		}
		t.Logf("fail-open latency with abgard stopped, next 20 requests: max %s", worst)
		if worst > 40*time.Millisecond {
			t.Fatalf("after the first failure, requests still wait for the connect timeout (%s)", worst)
		}
		if c, _ := get(t, blocked); c != 403 {
			t.Fatalf("blocked ip with abgard down: %d (deny file must still block)", c)
		}
		if c, _ := get(t, throttled); c != 200 {
			t.Fatalf("throttled ip with abgard down: %d (throttles are live-only)", c)
		}
	})
	eventually(t, "abgard back", 60*time.Second, func() bool { c, _ := get(t, throttled); return c == 429 })

	t.Run("abgard frozen: timeout fails open within the budget", func(t *testing.T) {
		compose(t, "pause", "abgard")
		defer compose(t, "unpause", "abgard")
		c, d := get(t, clean)
		if c != 200 {
			t.Fatalf("clean ip with abgard frozen: %d", c)
		}
		t.Logf("fail-open latency with abgard frozen: %s", d)
		if d > time.Second {
			t.Fatalf("fail-open took %s; the 100 ms read timeout is not applied", d)
		}
		if c, _ := get(t, blocked); c != 403 {
			t.Fatalf("blocked ip with abgard frozen: %d", c)
		}
	})
	eventually(t, "abgard unpaused", 30*time.Second, func() bool { c, _ := get(t, throttled); return c == 429 })

	t.Run("redis stopped: abgard fails open", func(t *testing.T) {
		compose(t, "stop", "redis")
		defer compose(t, "start", "redis")
		if c, _ := get(t, throttled); c != 200 {
			t.Fatalf("throttled ip with redis down: %d (must fail open)", c)
		}
		if c, _ := get(t, clean); c != 200 {
			t.Fatalf("clean ip with redis down: %d", c)
		}
	})
	// Redis comes back empty; reconcile (every 60 s) restores decisions.
	eventually(t, "reconcile restores the throttle after a redis restart", 90*time.Second, func() bool { c, _ := get(t, throttled); return c == 429 })

	t.Run("kill switch stops live and file enforcement", func(t *testing.T) {
		exec := func(args ...string) {
			compose(t, append([]string{"exec", "-T", "-e", "ABGARD_ADMIN_TOKEN_FILE=/run/secrets/abgard_token_ops", "abgard", "/abgard"}, args...)...)
		}
		exec("killswitch", "on", "-reason", "e2e test")
		defer exec("killswitch", "off", "-reason", "e2e test done")
		eventually(t, "kill switch on: blocked ip allowed", 30*time.Second, func() bool { c, _ := get(t, blocked); return c == 200 })
	})
	eventually(t, "kill switch off: blocked again", 30*time.Second, func() bool { c, _ := get(t, blocked); return c == 403 })
}

// Latency through nginx from the host. On Docker Desktop this includes the
// host-to-VM port forwarding, so it is an upper bound for a Linux host.
func TestNginxLatency(t *testing.T) {
	ip := randomIP(t)
	const n = 1000
	var d []time.Duration
	for i := 0; i < n; i++ {
		c, took := get(t, ip)
		if c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
		d = append(d, took)
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	t.Logf("through nginx with auth_request, %d sequential requests: p50=%s p99=%s max=%s", n, d[n/2], d[n*99/100], d[n-1])
}
