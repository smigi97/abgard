// Package postgres implements core.Store on PostgreSQL with pgx.
// All queries use parameters; no SQL is built from input.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/smigi97/abgard/internal/core"
)

// Store implements core.Store.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to Postgres.
func Open(ctx context.Context, dsn string, maxConns int32) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("postgres: invalid DSN") // never echo the DSN: it may hold a password
	}
	cfg.MaxConns = maxConns
	cfg.ConnConfig.RuntimeParams["application_name"] = "abgard"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5000"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Ping checks connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Migrate applies embedded migrations under an advisory lock.
func Migrate(ctx context.Context, s *Store, files fs.FS) ([]string, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	const lockID = 0x61626761 // "abga"
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return nil, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID) //nolint:errcheck
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var applied []string
	for _, name := range names {
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, name).Scan(&exists); err != nil {
			return applied, err
		}
		if exists {
			continue
		}
		sql, err := fs.ReadFile(files, name)
		if err != nil {
			return applied, err
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name)
			return err
		})
		if err != nil {
			return applied, fmt.Errorf("migration %s: %w", name, err)
		}
		applied = append(applied, name)
	}
	return applied, nil
}

// AppendEvents stores events and their subjects in one transaction. Raw
// subject values are not stored.
func (s *Store) AppendEvents(ctx context.Context, evs []core.Event) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, e := range evs {
			fields := map[string]string{}
			for _, f := range e.Fields {
				fields[f.Name] = f.Value
			}
			fj, err := json.Marshal(fields)
			if err != nil {
				return err
			}
			b.Queue(`INSERT INTO events (id, source, kind, weight, fields, evidence_ref, occurred_at, received_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				e.ID, e.Source, e.Kind, e.Weight, fj, nullString(e.EvidenceRef), nullTime(e.OccurredAt), e.ReceivedAt)
			for _, sub := range e.Subjects {
				b.Queue(`INSERT INTO event_subjects (event_id, subject_kind, subject_hash, provenance)
					VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
					e.ID, string(sub.Kind), sub.Hash[:], int16(sub.Provenance))
			}
		}
		return tx.SendBatch(ctx, b).Close()
	})
}

const eventCols = `e.id::text, e.source, e.kind, e.weight, e.fields, coalesce(e.evidence_ref, ''), e.occurred_at, e.received_at`

func (s *Store) EventsBySubject(ctx context.Context, k core.SubjectKey, limit int) ([]core.Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+eventCols+` FROM events e
		JOIN event_subjects es ON es.event_id = e.id
		WHERE es.subject_kind = $1 AND es.subject_hash = $2
		ORDER BY e.received_at DESC LIMIT $3`, string(k.Kind), k.Hash[:], limit)
	if err != nil {
		return nil, err
	}
	return s.collectEvents(ctx, rows)
}

func (s *Store) EventsByID(ctx context.Context, ids []string) ([]core.Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+eventCols+` FROM events e WHERE e.id = ANY($1::uuid[]) ORDER BY e.received_at`, ids)
	if err != nil {
		return nil, err
	}
	return s.collectEvents(ctx, rows)
}

func (s *Store) collectEvents(ctx context.Context, rows pgx.Rows) ([]core.Event, error) {
	var evs []core.Event
	idx := map[string]int{}
	for rows.Next() {
		var e core.Event
		var fj []byte
		var occ *time.Time
		if err := rows.Scan(&e.ID, &e.Source, &e.Kind, &e.Weight, &fj, &e.EvidenceRef, &occ, &e.ReceivedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if occ != nil {
			e.OccurredAt = occ.UTC()
		}
		var fields map[string]string
		if err := json.Unmarshal(fj, &fields); err == nil {
			for n, v := range fields {
				e.Fields = append(e.Fields, core.Field{Name: n, Value: v})
			}
			sort.Slice(e.Fields, func(i, j int) bool { return e.Fields[i].Name < e.Fields[j].Name })
		}
		e.ReceivedAt = e.ReceivedAt.UTC()
		idx[e.ID] = len(evs)
		evs = append(evs, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(evs) == 0 {
		return evs, nil
	}
	ids := make([]string, 0, len(evs))
	for _, e := range evs {
		ids = append(ids, e.ID)
	}
	srows, err := s.pool.Query(ctx, `SELECT event_id::text, subject_kind, subject_hash, provenance FROM event_subjects WHERE event_id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		var eid, kind string
		var hash []byte
		var prov int16
		if err := srows.Scan(&eid, &kind, &hash, &prov); err != nil {
			return nil, err
		}
		var h core.Hash
		copy(h[:], hash)
		i := idx[eid]
		evs[i].Subjects = append(evs[i].Subjects, core.Subject{Kind: core.SubjectKind(kind), Hash: h, Provenance: core.Provenance(prov)})
	}
	return evs, srows.Err()
}

func (s *Store) PurgeEvents(ctx context.Context, before time.Time) (int64, error) {
	return batchDelete(ctx, s.pool, `DELETE FROM events WHERE id IN (SELECT id FROM events WHERE received_at < $1 LIMIT 5000)`, before)
}

func batchDelete(ctx context.Context, pool *pgxpool.Pool, sql string, before time.Time) (int64, error) {
	var total int64
	for i := 0; i < 1000; i++ {
		tag, err := pool.Exec(ctx, sql, before)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() == 0 {
			break
		}
	}
	return total, nil
}

// CreateDecision stores a decision and its evidence links.
func (s *Store) CreateDecision(ctx context.Context, d core.Decision) error {
	if err := d.Validate(); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO decisions (id, subject_kind, subject_hash, subject_raw, provenance, action, mode,
			score, offence, reason, rules, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
			d.ID, string(d.Subject.Kind), d.Subject.Hash[:], nullString(d.Subject.Raw), int16(d.Subject.Provenance),
			int16(d.Action), int16(d.Mode), d.Score, d.Offence, d.Reason, d.Rules, d.CreatedBy, d.CreatedAt, d.ExpiresAt)
		if err != nil {
			return err
		}
		if len(d.Evidence) == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO decision_evidence (decision_id, event_id)
			SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, d.ID, d.Evidence)
		return err
	})
}

const decisionCols = `id::text, subject_kind, subject_hash, coalesce(subject_raw, ''), provenance, action, mode, score, offence,
	reason, rules, created_by, created_at, expires_at, revoked_at, coalesce(revoked_by, '')`

func scanDecision(row pgx.Row) (core.Decision, error) {
	var d core.Decision
	var kind string
	var hash []byte
	var prov, action, mode int16
	err := row.Scan(&d.ID, &kind, &hash, &d.Subject.Raw, &prov, &action, &mode, &d.Score, &d.Offence,
		&d.Reason, &d.Rules, &d.CreatedBy, &d.CreatedAt, &d.ExpiresAt, &d.RevokedAt, &d.RevokedBy)
	if err != nil {
		return d, err
	}
	d.Subject.Kind = core.SubjectKind(kind)
	copy(d.Subject.Hash[:], hash)
	d.Subject.Provenance = core.Provenance(prov)
	d.Action, d.Mode = core.Action(action), core.Mode(mode)
	d.CreatedAt, d.ExpiresAt = d.CreatedAt.UTC(), d.ExpiresAt.UTC()
	if d.RevokedAt != nil {
		t := d.RevokedAt.UTC()
		d.RevokedAt = &t
	}
	return d, nil
}

func (s *Store) queryDecisions(ctx context.Context, sql string, args ...any) ([]core.Decision, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Decision
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) loadEvidence(ctx context.Context, ds []core.Decision) error {
	if len(ds) == 0 {
		return nil
	}
	ids := make([]string, len(ds))
	idx := map[string]int{}
	for i, d := range ds {
		ids[i] = d.ID
		idx[d.ID] = i
	}
	rows, err := s.pool.Query(ctx, `SELECT decision_id::text, event_id::text FROM decision_evidence WHERE decision_id = ANY($1::uuid[]) ORDER BY event_id`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var did, eid string
		if err := rows.Scan(&did, &eid); err != nil {
			return err
		}
		ds[idx[did]].Evidence = append(ds[idx[did]].Evidence, eid)
	}
	return rows.Err()
}

func (s *Store) RevokeDecision(ctx context.Context, id, by string, at time.Time) (core.Decision, error) {
	d, err := scanDecision(s.pool.QueryRow(ctx, `UPDATE decisions SET revoked_at = $2, revoked_by = $3, subject_raw = NULL
		WHERE id = $1 AND revoked_at IS NULL RETURNING `+decisionCols, id, at, by))
	if errors.Is(err, pgx.ErrNoRows) {
		return s.GetDecision(ctx, id) // already revoked, or not found
	}
	return d, err
}

func (s *Store) GetDecision(ctx context.Context, id string) (core.Decision, error) {
	d, err := scanDecision(s.pool.QueryRow(ctx, `SELECT `+decisionCols+` FROM decisions WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return d, core.ErrNotFound
	}
	if err != nil {
		return d, err
	}
	ds := []core.Decision{d}
	err = s.loadEvidence(ctx, ds)
	return ds[0], err
}

func (s *Store) ActiveDecisions(ctx context.Context, now time.Time, limit int) ([]core.Decision, error) {
	return s.queryDecisions(ctx, `SELECT `+decisionCols+` FROM decisions
		WHERE revoked_at IS NULL AND expires_at > $1 ORDER BY created_at DESC LIMIT $2`, now, limit)
}

func (s *Store) ActiveFor(ctx context.Context, k core.SubjectKey, now time.Time) ([]core.Decision, error) {
	return s.queryDecisions(ctx, `SELECT `+decisionCols+` FROM decisions
		WHERE subject_kind = $1 AND subject_hash = $2 AND revoked_at IS NULL AND expires_at > $3`, string(k.Kind), k.Hash[:], now)
}

func (s *Store) DecisionsFor(ctx context.Context, k core.SubjectKey, limit int) ([]core.Decision, error) {
	ds, err := s.queryDecisions(ctx, `SELECT `+decisionCols+` FROM decisions
		WHERE subject_kind = $1 AND subject_hash = $2 ORDER BY created_at DESC LIMIT $3`, string(k.Kind), k.Hash[:], limit)
	if err != nil {
		return nil, err
	}
	return ds, s.loadEvidence(ctx, ds)
}

func (s *Store) CountOffences(ctx context.Context, k core.SubjectKey, a core.Action, since, now time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM decisions
		WHERE subject_kind = $1 AND subject_hash = $2 AND action = $3 AND created_at >= $4
		AND revoked_at IS NULL AND expires_at <= $5`,
		string(k.Kind), k.Hash[:], int16(a), since, now).Scan(&n)
	return n, err
}

func (s *Store) ClearRawValues(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE decisions SET subject_raw = NULL
		WHERE subject_raw IS NOT NULL AND (revoked_at IS NOT NULL OR expires_at <= $1)`, now)
	return tag.RowsAffected(), err
}

func (s *Store) PurgeDecisions(ctx context.Context, before time.Time) (int64, error) {
	return batchDelete(ctx, s.pool, `DELETE FROM decisions WHERE id IN (SELECT id FROM decisions WHERE expires_at < $1 LIMIT 5000)`, before)
}

func (s *Store) AddAllow(ctx context.Context, e core.AllowEntry) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO allowlist (subject_kind, subject_hash, reason, added_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (subject_kind, subject_hash) DO UPDATE SET
		-- An automatic refresh never replaces an administrator's entry details.
		reason = CASE WHEN allowlist.added_by LIKE 'admin:%' AND $4 NOT LIKE 'admin:%' THEN allowlist.reason ELSE $3 END,
		added_by = CASE WHEN allowlist.added_by LIKE 'admin:%' AND $4 NOT LIKE 'admin:%' THEN allowlist.added_by ELSE $4 END,
		created_at = $5,
		expires_at = CASE WHEN allowlist.expires_at IS NULL OR $6::timestamptz IS NULL THEN NULL
		                  ELSE greatest(allowlist.expires_at, $6::timestamptz) END`,
		string(e.Key.Kind), e.Key.Hash[:], e.Reason, e.AddedBy, e.CreatedAt, e.ExpiresAt)
	return err
}

func (s *Store) RemoveAllow(ctx context.Context, k core.SubjectKey) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM allowlist WHERE subject_kind = $1 AND subject_hash = $2`, string(k.Kind), k.Hash[:])
	if err == nil && tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return err
}

func scanAllow(row pgx.Row) (core.AllowEntry, error) {
	var e core.AllowEntry
	var kind string
	var hash []byte
	err := row.Scan(&kind, &hash, &e.Reason, &e.AddedBy, &e.CreatedAt, &e.ExpiresAt)
	e.Key.Kind = core.SubjectKind(kind)
	copy(e.Key.Hash[:], hash)
	return e, err
}

func (s *Store) GetAllow(ctx context.Context, k core.SubjectKey, now time.Time) (*core.AllowEntry, error) {
	e, err := scanAllow(s.pool.QueryRow(ctx, `SELECT subject_kind, subject_hash, reason, added_by, created_at, expires_at
		FROM allowlist WHERE subject_kind = $1 AND subject_hash = $2 AND (expires_at IS NULL OR expires_at > $3)`,
		string(k.Kind), k.Hash[:], now))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) ActiveAllows(ctx context.Context, now time.Time, limit int) ([]core.AllowEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT subject_kind, subject_hash, reason, added_by, created_at, expires_at
		FROM allowlist WHERE expires_at IS NULL OR expires_at > $1 ORDER BY created_at DESC LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.AllowEntry
	for rows.Next() {
		e, err := scanAllow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) RecordAudit(ctx context.Context, a core.AuditEntry) error {
	var details []byte
	if len(a.Details) > 0 {
		var err error
		if details, err = json.Marshal(a.Details); err != nil {
			return err
		}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_log (at, actor, scope, action, target, details, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, a.At, a.Actor, a.Scope, a.Action, nullString(a.Target), details, nullString(a.RequestID))
	return err
}

func (s *Store) GetBool(ctx context.Context, key string) (bool, error) {
	var v bool
	err := s.pool.QueryRow(ctx, `SELECT (value #>> '{}')::boolean FROM settings WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return v, err
}

func (s *Store) SetBool(ctx context.Context, key string, v bool, at time.Time) error {
	val := "false"
	if v {
		val = "true"
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2::jsonb, $3)
		ON CONFLICT (key) DO UPDATE SET value = $2::jsonb, updated_at = $3`, key, val, at)
	return err
}

func nullString(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

var _ core.Store = (*Store)(nil)
