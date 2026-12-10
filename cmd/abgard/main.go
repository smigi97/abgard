// Command abgard is the abuse-detection and enforcement service and its CLI.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/smigi97/abgard/internal/app"
	"github.com/smigi97/abgard/internal/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `abgard: abuse detection and enforcement

Server:
  abgard serve   -config FILE      run the API and admin listeners
  abgard migrate -config FILE      apply database migrations
  abgard config  -config FILE      validate a config file
  abgard healthcheck [-url URL]    exit 0 if /healthz answers (for container health checks)

Admin CLI (talks to the admin API; set ABGARD_ADMIN_URL and
ABGARD_ADMIN_TOKEN or ABGARD_ADMIN_TOKEN_FILE):
  abgard blocks list [-limit N]
  abgard explain KIND VALUE
  abgard unblock DECISION_ID -reason TEXT
  abgard unblock -subject KIND VALUE -reason TEXT
  abgard allowlist add KIND VALUE -reason TEXT [-ttl 720h]
  abgard allowlist remove KIND VALUE
  abgard killswitch status|on|off [-reason TEXT]
  abgard incidents list [-status open|closed] [-limit N]
  abgard incidents show INCIDENT_ID

Offline:
  abgard replay --dry-run -config FILE [-json] [-redact] EVENTS.ndjson
      re-score recorded events with a config, in memory; writes nothing
  abgard version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "migrate":
		err = migrate(os.Args[2:])
	case "config":
		err = checkConfig(os.Args[2:])
	case "blocks":
		err = blocks(os.Args[2:])
	case "explain":
		err = explain(os.Args[2:])
	case "unblock":
		err = unblock(os.Args[2:])
	case "allowlist":
		err = allowlist(os.Args[2:])
	case "killswitch":
		err = killswitch(os.Args[2:])
	case "incidents":
		err = incidents(os.Args[2:])
	case "replay":
		err = replay(os.Args[2:])
	case "healthcheck":
		err = healthcheck(os.Args[2:])
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadConfig(args []string, name string) (*config.Config, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	path := fs.String("config", "/etc/abgard/config.json", "config file")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(*path)
	return cfg, fs.Args(), err
}

func serve(args []string) error {
	cfg, _, err := loadConfig(args, "serve")
	if err != nil {
		return err
	}
	logger := app.NewLogger(os.Stderr, slog.LevelInfo)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p, err := app.Build(ctx, cfg, nil, logger)
	if err != nil {
		return err
	}
	defer p.Close()
	logger.Info("abgard starting", "version", version, "enforcement", cfg.Enforcement.Enabled, "check_enforce", cfg.Responders.Check.Enforce)
	return p.Serve(ctx)
}

func migrate(args []string) error {
	cfg, _, err := loadConfig(args, "migrate")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	applied, err := app.Migrate(ctx, cfg)
	for _, a := range applied {
		fmt.Println("applied", a)
	}
	if err == nil && len(applied) == 0 {
		fmt.Println("schema is up to date")
	}
	return err
}

func healthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	u := fs.String("url", "http://127.0.0.1:8081/healthz", "health endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(*u)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("health check: %s", resp.Status)
	}
	return nil
}

func checkConfig(args []string) error {
	if _, _, err := loadConfig(args, "config"); err != nil {
		return err
	}
	fmt.Println("config is valid")
	return nil
}

// client is the admin API client.
type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient() (*client, error) {
	base := os.Getenv("ABGARD_ADMIN_URL")
	if base == "" {
		base = "http://127.0.0.1:8082"
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ABGARD_ADMIN_URL must be an http(s) URL")
	}
	token := os.Getenv("ABGARD_ADMIN_TOKEN")
	if f := os.Getenv("ABGARD_ADMIN_TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("reading ABGARD_ADMIN_TOKEN_FILE: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return nil, errors.New("set ABGARD_ADMIN_TOKEN or ABGARD_ADMIN_TOKEN_FILE")
	}
	return &client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{
		Timeout: 30 * time.Second,
		// Never follow redirects: the token must only go to the configured host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *client) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
	}
	if out == nil {
		_, err = os.Stdout.Write(append(data, '\n'))
		return err
	}
	return json.Unmarshal(data, out)
}

func blocks(args []string) error {
	if len(args) < 1 || args[0] != "list" {
		return errors.New("usage: abgard blocks list [-limit N]")
	}
	fs := flag.NewFlagSet("blocks list", flag.ContinueOnError)
	limit := fs.Int("limit", 100, "maximum decisions")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	if *asJSON {
		return c.do("GET", fmt.Sprintf("/v1/decisions?limit=%d", *limit), nil, nil)
	}
	var out struct {
		Decisions []struct {
			ID, Subject, Provenance, Action, Mode, Reason string
			ExpiresAt                                     time.Time `json:"expires_at"`
			Offence                                       int
		} `json:"decisions"`
	}
	if err := c.do("GET", fmt.Sprintf("/v1/decisions?limit=%d", *limit), nil, &out); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tACTION\tMODE\tSUBJECT\tOFFENCE\tEXPIRES\tREASON")
	for _, d := range out.Decisions {
		subj := d.Subject
		if len(subj) > 30 {
			subj = subj[:30] + "…"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", d.ID, d.Action, d.Mode, subj, d.Offence, d.ExpiresAt.Format(time.RFC3339), d.Reason)
	}
	return tw.Flush()
}

func explain(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: abgard explain KIND VALUE")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	return c.do("POST", "/v1/explain", map[string]string{"kind": args[0], "value": args[1]}, nil)
}

// splitFlags separates positional arguments from flags so flags may follow them.
func splitFlags(args []string) (pos, flags []string) {
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && i+1 < len(args) && args[i] != "-subject" && args[i] != "--subject" {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, args[i])
	}
	return pos, flags
}

func unblock(args []string) error {
	pos, fl := splitFlags(args)
	fs := flag.NewFlagSet("unblock", flag.ContinueOnError)
	bySubject := fs.Bool("subject", false, "revoke every active decision for KIND VALUE")
	reason := fs.String("reason", "", "why (required, audited)")
	if err := fs.Parse(fl); err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	if *bySubject {
		if len(pos) != 2 {
			return errors.New("usage: abgard unblock -subject KIND VALUE -reason TEXT")
		}
		return c.do("POST", "/v1/subjects/revoke", map[string]string{"kind": pos[0], "value": pos[1], "reason": *reason}, nil)
	}
	if len(pos) != 1 {
		return errors.New("usage: abgard unblock DECISION_ID -reason TEXT")
	}
	return c.do("POST", "/v1/decisions/"+url.PathEscape(pos[0])+"/revoke", map[string]string{"reason": *reason}, nil)
}

func allowlist(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: abgard allowlist add|remove KIND VALUE")
	}
	pos, fl := splitFlags(args[1:])
	fs := flag.NewFlagSet("allowlist", flag.ContinueOnError)
	reason := fs.String("reason", "", "why (required for add, audited)")
	ttl := fs.String("ttl", "", "expiry, e.g. 720h (default: no expiry)")
	if err := fs.Parse(fl); err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: abgard allowlist add|remove KIND VALUE")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "add":
		body := map[string]string{"kind": pos[0], "value": pos[1], "reason": *reason}
		if *ttl != "" {
			body["ttl"] = *ttl
		}
		return c.do("POST", "/v1/allowlist", body, nil)
	case "remove":
		return c.do("DELETE", "/v1/allowlist", map[string]string{"kind": pos[0], "value": pos[1]}, nil)
	}
	return errors.New("usage: abgard allowlist add|remove KIND VALUE")
}

func killswitch(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: abgard killswitch status|on|off [-reason TEXT]")
	}
	fs := flag.NewFlagSet("killswitch", flag.ContinueOnError)
	reason := fs.String("reason", "", "why (required for on/off, audited)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		return c.do("GET", "/v1/killswitch", nil, nil)
	case "on", "off":
		return c.do("POST", "/v1/killswitch", map[string]any{"on": args[0] == "on", "reason": *reason}, nil)
	}
	return errors.New("usage: abgard killswitch status|on|off [-reason TEXT]")
}

func incidents(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: abgard incidents list|show")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("incidents list", flag.ContinueOnError)
		status := fs.String("status", "", "open or closed")
		limit := fs.Int("limit", 50, "maximum incidents")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		q := url.Values{"limit": {fmt.Sprint(*limit)}}
		if *status != "" {
			q.Set("status", *status)
		}
		if *asJSON {
			return c.do("GET", "/v1/incidents?"+q.Encode(), nil, nil)
		}
		var out struct {
			Incidents []struct {
				ID, Status, Title string
				MaxAction         string    `json:"max_action"`
				Decisions         int       `json:"decision_count"`
				Subjects          int       `json:"subject_count"`
				LastActivity      time.Time `json:"last_activity_at"`
			} `json:"incidents"`
		}
		if err := c.do("GET", "/v1/incidents?"+q.Encode(), nil, &out); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATUS\tSTRONGEST\tDECISIONS\tSUBJECTS\tLAST ACTIVITY\tTITLE")
		for _, i := range out.Incidents {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", i.ID, i.Status, i.MaxAction, i.Decisions, i.Subjects, i.LastActivity.Format(time.RFC3339), i.Title)
		}
		return tw.Flush()
	case "show":
		if len(args) != 2 {
			return errors.New("usage: abgard incidents show INCIDENT_ID")
		}
		return c.do("GET", "/v1/incidents/"+url.PathEscape(args[1]), nil, nil)
	}
	return errors.New("usage: abgard incidents list|show")
}

func replay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "required: replay only simulates")
	path := fs.String("config", "", "config file with the sources, kinds, detectors and policy to test")
	asJSON := fs.Bool("json", false, "print JSON")
	redact := fs.Bool("redact", false, "show subjects as hash prefixes instead of values")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if !*dry {
		return errors.New("replay only runs with --dry-run (it never writes anything)")
	}
	if *path == "" || len(pos) != 1 {
		return errors.New("usage: abgard replay --dry-run -config FILE EVENTS.ndjson")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	res, err := app.Replay(context.Background(), *cfg, f, *redact)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("Replayed %d lines, %d events accepted. Decisions: %v\n", res.Lines, res.Events, res.ByAction)
	for reason, n := range res.Rejected {
		fmt.Printf("  rejected %d: %s\n", n, reason)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STRONGEST\tSUBJECT\tPROVENANCE\tDECISIONS\tFIRST\tRULES")
	for _, s := range res.Subjects {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", s.Strongest, s.Subject, s.Provenance, s.Decisions, s.First.Format(time.RFC3339), strings.Join(s.Rules, ","))
	}
	_ = tw.Flush()
	for _, i := range res.Incidents {
		fmt.Println("incident:", i)
	}
	return nil
}
