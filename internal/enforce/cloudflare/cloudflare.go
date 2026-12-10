// Package cloudflare is an enforcer that keeps a Cloudflare custom IP list
// equal to abgard's active, enforced IP blocks (reconciliation, not deltas).
// A WAF custom rule such as `ip.src in $abgard_blocked` then blocks at the edge.
//
// API facts used here were checked against developers.cloudflare.com on
// 2026-12-10: item writes are asynchronous (operation_id, polled at
// rules/lists/bulk_operations/{id}); PUT .../items replaces all items; the
// token needs "Account Filter Lists Edit"; IPv4 /8-/32 and IPv6 /12-/128.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/enforce"
)

// DefaultAPI is Cloudflare's API base.
const DefaultAPI = "https://api.cloudflare.com/client/v4"

// CommentPrefix marks items abgard owns.
const CommentPrefix = "abgard"

// Options configure the enforcer.
type Options struct {
	AccountID     string
	ListID        string
	Token         string
	APIBase       string        // DefaultAPI unless testing
	AllowHTTP     bool          // tests only
	Enforce       bool          // false: compute and report the diff, write nothing
	MaxItems      int           // stay under the plan limit (Free: 10,000 across lists)
	TakeOwnership bool          // allow replacing items abgard did not create
	VerifyEvery   time.Duration // re-read the edge list at least this often when nothing changed
	PollTimeout   time.Duration // wait for an async bulk operation
	Now           func() time.Time
}

// Result describes one sync.
type Result struct {
	Desired, Current int
	Added, Removed   []string
	Applied          bool
	Skipped          bool // nothing changed and the last verify is recent
}

// Enforcer syncs one list.
type Enforcer struct {
	o          Options
	client     *http.Client
	lastSynced []string
	lastVerify time.Time
	Last       Result
}

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// New validates options.
func New(o Options) (*Enforcer, error) {
	if !idRe.MatchString(o.AccountID) || !idRe.MatchString(o.ListID) {
		return nil, errors.New("cloudflare account_id and list_id must be 32 lower-case hex characters")
	}
	if len(o.Token) < 20 {
		return nil, errors.New("cloudflare token missing or too short")
	}
	if o.APIBase == "" {
		o.APIBase = DefaultAPI
	}
	u, err := url.Parse(o.APIBase)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(o.AllowHTTP && u.Scheme == "http")) {
		return nil, errors.New("cloudflare api_base must be an https URL")
	}
	if o.MaxItems <= 0 || o.MaxItems > 500000 {
		return nil, errors.New("cloudflare max_items must be 1..500000")
	}
	if o.VerifyEvery <= 0 {
		o.VerifyEvery = 5 * time.Minute
	}
	if o.PollTimeout <= 0 {
		o.PollTimeout = 60 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.APIBase = strings.TrimRight(o.APIBase, "/")
	return &Enforcer{o: o, client: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name implements core.Enforcer.
func (e *Enforcer) Name() string { return "cloudflare" }

// Sync implements core.Enforcer: it makes the edge list equal the desired
// set. Items without the abgard comment prefix stop the sync unless
// TakeOwnership is set, so a hand-curated list is never wiped.
func (e *Enforcer) Sync(ctx context.Context, active []core.Decision, now time.Time, killed bool) (bool, int, error) {
	desired := enforce.DesiredIPBlocks(active, now, killed, e.o.MaxItems, []core.SubjectKind{"ip"})
	r := Result{Desired: len(desired)}
	if e.lastSynced != nil && slices.Equal(desired, e.lastSynced) && e.o.Now().Sub(e.lastVerify) < e.o.VerifyEvery {
		r.Skipped = true
		e.Last = r
		return false, len(desired), nil
	}
	if err := e.checkList(ctx); err != nil {
		return false, 0, err
	}
	current, foreign, err := e.items(ctx)
	if err != nil {
		return false, 0, err
	}
	r.Current = len(current)
	if foreign > 0 && !e.o.TakeOwnership {
		return false, 0, fmt.Errorf("cloudflare list has %d items not created by abgard; refusing to replace them (use a dedicated list or set take_ownership)", foreign)
	}
	r.Added, r.Removed = diff(current, desired)
	e.lastVerify = e.o.Now()
	if len(r.Added) == 0 && len(r.Removed) == 0 && foreign == 0 {
		e.lastSynced, e.Last = desired, r
		return false, len(desired), nil
	}
	if !e.o.Enforce {
		e.Last = r // dry-run: report only
		return false, len(desired), nil
	}
	if err := e.replace(ctx, desired, now); err != nil {
		return false, 0, err
	}
	r.Applied = true
	e.lastSynced, e.Last = desired, r
	return true, len(desired), nil
}

func diff(current, desired []string) (added, removed []string) {
	cur := map[string]bool{}
	for _, c := range current {
		cur[c] = true
	}
	want := map[string]bool{}
	for _, d := range desired {
		want[d] = true
		if !cur[d] {
			added = append(added, d)
		}
	}
	for _, c := range current {
		if !want[c] {
			removed = append(removed, c)
		}
	}
	return added, removed
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Cursors struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

// ErrRateLimited is returned on HTTP 429; the next interval retries.
var ErrRateLimited = errors.New("cloudflare rate limited the request; will retry next interval")

func (e *Enforcer) call(ctx context.Context, method, path string, body any) (*envelope, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.o.APIBase+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.o.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: request failed", method, redactPath(path))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ErrRateLimited
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: HTTP %d, unreadable body", method, redactPath(path), resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 || !env.Success {
		msg := ""
		for _, x := range env.Errors {
			msg += fmt.Sprintf(" [%d] %s", x.Code, truncate(x.Message, 200))
		}
		return nil, fmt.Errorf("cloudflare %s %s: HTTP %d%s", method, redactPath(path), resp.StatusCode, msg)
	}
	return &env, nil
}

// redactPath keeps account and list ids out of logs.
func redactPath(p string) string {
	return idRe32.ReplaceAllString(p, "…")
}

var idRe32 = regexp.MustCompile(`[0-9a-f]{32}`)

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (e *Enforcer) listPath() string {
	return "/accounts/" + e.o.AccountID + "/rules/lists/" + e.o.ListID
}

// checkList makes sure the target is an IP list.
func (e *Enforcer) checkList(ctx context.Context) error {
	env, err := e.call(ctx, http.MethodGet, e.listPath(), nil)
	if err != nil {
		return err
	}
	var l struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(env.Result, &l); err != nil || l.Kind != "ip" {
		return fmt.Errorf("cloudflare list is not an IP list (kind %q)", l.Kind)
	}
	return nil
}

// items reads the whole list and returns canonical values and the number of
// items abgard does not own.
func (e *Enforcer) items(ctx context.Context) ([]string, int, error) {
	var out []string
	foreign := 0
	cursor := ""
	for page := 0; ; page++ {
		if page > e.o.MaxItems/500+20 {
			return nil, 0, errors.New("cloudflare list pagination did not end")
		}
		q := url.Values{"per_page": {"500"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		env, err := e.call(ctx, http.MethodGet, e.listPath()+"/items?"+q.Encode(), nil)
		if err != nil {
			return nil, 0, err
		}
		var items []struct {
			IP      string `json:"ip"`
			Comment string `json:"comment"`
		}
		if err := json.Unmarshal(env.Result, &items); err != nil {
			return nil, 0, errors.New("cloudflare list items: unreadable result")
		}
		for _, it := range items {
			if !strings.HasPrefix(it.Comment, CommentPrefix) {
				foreign++
			}
			if v, ok := enforce.Canonical(it.IP); ok {
				out = append(out, v)
			} else {
				foreign++ // something we would never write
			}
		}
		cursor = env.ResultInfo.Cursors.After
		if cursor == "" {
			break
		}
	}
	slices.Sort(out)
	return slices.Compact(out), foreign, nil
}

// replace PUTs the full desired set and waits for the async operation.
func (e *Enforcer) replace(ctx context.Context, desired []string, now time.Time) error {
	type item struct {
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	}
	comment := CommentPrefix + ": active block, synced " + now.UTC().Format(time.RFC3339)
	body := make([]item, len(desired))
	for i, d := range desired {
		body[i] = item{IP: d, Comment: comment}
	}
	env, err := e.call(ctx, http.MethodPut, e.listPath()+"/items", body)
	if err != nil {
		return err
	}
	var op struct {
		OperationID string `json:"operation_id"`
	}
	if err := json.Unmarshal(env.Result, &op); err != nil || op.OperationID == "" {
		return errors.New("cloudflare did not return an operation id")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`).MatchString(op.OperationID) {
		return errors.New("cloudflare returned an unexpected operation id")
	}
	deadline := time.Now().Add(e.o.PollTimeout)
	for {
		env, err := e.call(ctx, http.MethodGet, "/accounts/"+e.o.AccountID+"/rules/lists/bulk_operations/"+op.OperationID, nil)
		if err != nil {
			return err
		}
		var st struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if err := json.Unmarshal(env.Result, &st); err != nil {
			return errors.New("cloudflare bulk operation: unreadable status")
		}
		switch st.Status {
		case "completed":
			return nil
		case "failed":
			return fmt.Errorf("cloudflare bulk operation failed: %s", truncate(st.Error, 200))
		}
		if time.Now().After(deadline) {
			return errors.New("cloudflare bulk operation still pending; the next sync will verify")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
