package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/smigi97/abgard/internal/clock"
	"github.com/smigi97/abgard/internal/config"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/memstore"
	"github.com/smigi97/abgard/internal/normalize"
)

// ReplayLine is one recorded ingest request:
//
//	{"source": "shop", "received_at": "2026-12-09T03:00:00Z", "body": {"events": [...]}}
type ReplayLine struct {
	Source     string          `json:"source"`
	ReceivedAt time.Time       `json:"received_at"`
	Body       json.RawMessage `json:"body"`
}

// ReplaySubject is one subject's outcome.
type ReplaySubject struct {
	Subject    string    `json:"subject"`
	Provenance string    `json:"provenance"`
	Strongest  string    `json:"strongest"`
	Decisions  int       `json:"decisions"`
	First      time.Time `json:"first"`
	Rules      []string  `json:"rules"`
}

// ReplayResult summarises a replay.
type ReplayResult struct {
	Lines     int             `json:"lines"`
	Events    int             `json:"events"`
	Rejected  map[string]int  `json:"rejected,omitempty"`
	ByAction  map[string]int  `json:"decisions_by_action"`
	Subjects  []ReplaySubject `json:"subjects"`
	Incidents []string        `json:"incidents"`
}

// Replay re-scores recorded events with cfg's sources, kinds, detectors and
// policy, entirely in memory with a fake clock that follows received_at. It
// never touches Postgres, Redis, notifiers or enforcers. With redact, subjects
// are shown as hash prefixes instead of values.
func Replay(ctx context.Context, cfg config.Config, in io.Reader, redact bool) (*ReplayResult, error) {
	var lines []ReplayLine
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var l ReplayLine
		if err := json.Unmarshal([]byte(text), &l); err != nil || l.Source == "" || l.ReceivedAt.IsZero() || len(l.Body) == 0 {
			return nil, fmt.Errorf("line %d: want {\"source\", \"received_at\", \"body\"}", n)
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("no events to replay")
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].ReceivedAt.Before(lines[j].ReceivedAt) })

	// Throwaway secrets: nothing is persisted or sent anywhere.
	secret := func() string { b := make([]byte, 32); _, _ = rand.Read(b); return hex.EncodeToString(b) }
	_ = os.Setenv("ABGARD_REPLAY_PEPPER", secret())
	_ = os.Setenv("ABGARD_REPLAY_SOURCE", secret())
	cfg.Pepper = config.SecretRef{Env: "ABGARD_REPLAY_PEPPER"}
	srcs := make([]config.Source, len(cfg.Sources))
	attests := map[string][]core.SubjectKind{}
	for i, s := range cfg.Sources {
		s.Secret = config.SecretRef{Env: "ABGARD_REPLAY_SOURCE"}
		srcs[i] = s
		for _, k := range s.Attests {
			attests[s.Name] = append(attests[s.Name], core.SubjectKind(k))
		}
	}
	cfg.Sources, cfg.Tokens = srcs, nil
	cfg.Notifiers.Webhook.Enabled = false
	cfg.Enforcers.DenyFile.Enabled = false
	cfg.Dashboard.Disabled = true

	clk := clock.NewFake(lines[0].ReceivedAt)
	st, ca := memstore.NewStore(), memstore.NewCache(clk)
	p, err := Build(ctx, &cfg, &Deps{Store: st, Cache: ca, Clock: clk}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, err
	}
	res := &ReplayResult{Rejected: map[string]int{}, ByAction: map[string]int{}}
	names := map[core.SubjectKey]string{} // hash -> raw value, for the report
	for i, l := range lines {
		res.Lines++
		clk.Set(l.ReceivedAt)
		if _, ok := attests[l.Source]; !ok {
			if !sourceKnown(cfg, l.Source) {
				res.Rejected["unknown source"]++
				continue
			}
		}
		r, err := p.Engine.Ingest(ctx, core.RawFact{Source: l.Source, Attests: attests[l.Source], Body: l.Body, ReceivedAt: clk.Now()})
		if err != nil {
			reason := "error"
			if errors.Is(err, normalize.ErrInvalid) {
				reason = "invalid: " + strings.TrimPrefix(err.Error()[strings.LastIndex(err.Error(), ":")+1:], " ")
			}
			res.Rejected[reason]++
			if !errors.Is(err, normalize.ErrInvalid) {
				return nil, fmt.Errorf("replay line %d: %w", i+1, err)
			}
			continue
		}
		res.Events += r.Accepted
		collectNames(p, l.Body, names)
		if _, err := p.Engine.CloseQuietIncidents(ctx); err != nil {
			return nil, err
		}
	}
	agg := map[string]*ReplaySubject{}
	for _, d := range st.AllDecisions() {
		res.ByAction[d.Action.String()]++
		label := string(d.Subject.Kind) + ":" + d.Subject.Hash.Short()
		if raw, ok := names[d.Subject.Key()]; ok && !redact {
			label = string(d.Subject.Kind) + ":" + raw
		}
		s, ok := agg[label]
		if !ok {
			s = &ReplaySubject{Subject: label, Provenance: d.Subject.Provenance.String(), First: d.CreatedAt}
			agg[label] = s
		}
		s.Decisions++
		if a, _ := core.ParseAction(s.Strongest); s.Strongest == "" || d.Action > a {
			s.Strongest = d.Action.String()
		}
		if d.CreatedAt.Before(s.First) {
			s.First = d.CreatedAt
		}
		for _, r := range d.Rules {
			if !contains(s.Rules, r) {
				s.Rules = append(s.Rules, r)
			}
		}
	}
	for _, s := range agg {
		sort.Strings(s.Rules)
		res.Subjects = append(res.Subjects, *s)
	}
	sort.Slice(res.Subjects, func(i, j int) bool {
		a, _ := core.ParseAction(res.Subjects[i].Strongest)
		b, _ := core.ParseAction(res.Subjects[j].Strongest)
		if a != b {
			return a > b
		}
		return res.Subjects[i].First.Before(res.Subjects[j].First)
	})
	incs, _ := st.ListIncidents(ctx, "", 1000)
	for _, in := range incs {
		res.Incidents = append(res.Incidents, fmt.Sprintf("%s: %d decisions, %d subjects, strongest %s", in.Title, in.DecisionCount, in.SubjectCount, in.MaxAction))
	}
	sort.Strings(res.Incidents)
	return res, nil
}

func sourceKnown(cfg config.Config, name string) bool {
	for _, s := range cfg.Sources {
		if s.Name == name {
			return true
		}
	}
	return false
}

// collectNames maps subject hashes back to the values in the input, so the
// report can show them (the input file already holds them).
func collectNames(p *Parts, body []byte, names map[core.SubjectKey]string) {
	var b struct {
		Events []struct {
			Subjects map[string]any `json:"subjects"`
		} `json:"events"`
	}
	if json.Unmarshal(body, &b) != nil {
		return
	}
	for _, e := range b.Events {
		for kind, v := range e.Subjects {
			raw := fmt.Sprint(v)
			if k, err := p.Engine.SubjectKey(core.SubjectKind(kind), raw); err == nil {
				if n, err := p.Engine.Normalize(core.SubjectKind(kind), raw); err == nil {
					names[k] = n
				}
			}
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
