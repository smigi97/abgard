package postgres

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/smigi97/abgard/internal/core"
)

const incidentCols = `id::text, status, title, source, kinds, opened_at, last_activity_at, closed_at,
	decision_count, event_count, subject_count, max_action`

func scanIncident(row pgx.Row) (core.Incident, error) {
	var in core.Incident
	var max int16
	err := row.Scan(&in.ID, &in.Status, &in.Title, &in.Source, &in.Kinds, &in.OpenedAt, &in.LastActivityAt,
		&in.ClosedAt, &in.DecisionCount, &in.EventCount, &in.SubjectCount, &max)
	in.MaxAction = core.Action(max)
	in.OpenedAt, in.LastActivityAt = in.OpenedAt.UTC(), in.LastActivityAt.UTC()
	if in.ClosedAt != nil {
		t := in.ClosedAt.UTC()
		in.ClosedAt = &t
	}
	return in, err
}

func (s *Store) queryIncidents(ctx context.Context, sql string, args ...any) ([]core.Incident, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Incident
	for rows.Next() {
		in, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// FindOpenIncident returns the most recently active open incident that
// shares a subject, or (with GroupByKind) the same source and a kind.
func (s *Store) FindOpenIncident(ctx context.Context, m core.IncidentMatch) (*core.Incident, error) {
	kinds := make([]string, len(m.Subjects))
	hashes := make([][]byte, len(m.Subjects))
	for i, k := range m.Subjects {
		kinds[i] = string(k.Kind)
		h := k.Hash
		hashes[i] = h[:]
	}
	in, err := scanIncident(s.pool.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents i
		WHERE i.status = 'open' AND i.last_activity_at >= $1 AND (
			EXISTS (SELECT 1 FROM incident_subjects s
			        JOIN unnest($2::text[], $3::bytea[]) AS q(kind, hash)
			          ON s.subject_kind = q.kind AND s.subject_hash = q.hash
			        WHERE s.incident_id = i.id)
			OR ($4 AND i.source = $5 AND i.kinds && $6::text[]))
		ORDER BY i.last_activity_at DESC LIMIT 1`,
		m.ActiveSince, kinds, hashes, m.GroupByKind, m.Source, m.Kinds))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &in, nil
}

func (s *Store) CreateIncident(ctx context.Context, in core.Incident) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO incidents (id, status, title, source, kinds, opened_at, last_activity_at, max_action)
		VALUES ($1, 'open', $2, $3, $4, $5, $5, 0)`, in.ID, in.Title, in.Source, in.Kinds, in.OpenedAt)
	return err
}

// AttachToIncident links a decision, its events and subjects, and updates
// the counters in one transaction. The row lock serializes concurrent
// attaches to the same incident.
func (s *Store) AttachToIncident(ctx context.Context, id string, a core.IncidentAttach) (core.Incident, core.Incident, error) {
	var before, after core.Incident
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		before, err = scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO incident_decisions (incident_id, decision_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, a.Decision.ID); err != nil {
			return err
		}
		if len(a.EventIDs) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO incident_events (incident_id, event_id) SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, id, a.EventIDs); err != nil {
				return err
			}
		}
		room := a.MaxSubjects - before.SubjectCount
		for _, sub := range a.Subjects {
			if room <= 0 {
				break
			}
			tag, err := tx.Exec(ctx, `INSERT INTO incident_subjects (incident_id, subject_kind, subject_hash, provenance, first_seen)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, id, string(sub.Key.Kind), sub.Key.Hash[:], int16(sub.Provenance), a.At)
			if err != nil {
				return err
			}
			room -= int(tag.RowsAffected())
		}
		after, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET
			last_activity_at = greatest(last_activity_at, $2),
			kinds = coalesce((SELECT array_agg(DISTINCT k ORDER BY k) FROM unnest(kinds || $3::text[]) AS k), '{}'),
			decision_count = (SELECT count(*) FROM incident_decisions WHERE incident_id = $1),
			event_count = (SELECT count(*) FROM incident_events WHERE incident_id = $1),
			subject_count = (SELECT count(*) FROM incident_subjects WHERE incident_id = $1),
			max_action = greatest(max_action, $4)
			WHERE id = $1 RETURNING `+incidentCols, id, a.At, a.Kinds, int16(a.Decision.Action)))
		return err
	})
	return before, after, err
}

func (s *Store) CloseQuietIncidents(ctx context.Context, quietSince, now time.Time) ([]core.Incident, error) {
	return s.queryIncidents(ctx, `UPDATE incidents SET status = 'closed', closed_at = $2
		WHERE status = 'open' AND last_activity_at < $1 RETURNING `+incidentCols, quietSince, now)
}

func (s *Store) ListIncidents(ctx context.Context, status string, limit int) ([]core.Incident, error) {
	if status == "" {
		return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents ORDER BY last_activity_at DESC LIMIT $1`, limit)
	}
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE status = $1 ORDER BY last_activity_at DESC LIMIT $2`, status, limit)
}

func (s *Store) GetIncident(ctx context.Context, id string, maxSubjects int) (core.Incident, error) {
	in, err := scanIncident(s.pool.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return in, core.ErrNotFound
	}
	if err != nil {
		return in, err
	}
	rows, err := s.pool.Query(ctx, `SELECT subject_kind, subject_hash, provenance, first_seen FROM incident_subjects
		WHERE incident_id = $1 ORDER BY first_seen, subject_kind LIMIT $2`, id, maxSubjects)
	if err != nil {
		return in, err
	}
	for rows.Next() {
		var sub core.IncidentSubject
		var kind string
		var hash []byte
		var prov int16
		if err := rows.Scan(&kind, &hash, &prov, &sub.FirstSeen); err != nil {
			rows.Close()
			return in, err
		}
		sub.Key.Kind = core.SubjectKind(kind)
		copy(sub.Key.Hash[:], hash)
		sub.Provenance = core.Provenance(prov)
		sub.FirstSeen = sub.FirstSeen.UTC()
		in.Subjects = append(in.Subjects, sub)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return in, err
	}
	in.Decisions, err = s.queryDecisions(ctx, `SELECT `+decisionCols+` FROM decisions
		WHERE id IN (SELECT decision_id FROM incident_decisions WHERE incident_id = $1)
		ORDER BY created_at LIMIT 1000`, id)
	if err != nil {
		return in, err
	}
	err = s.loadEvidence(ctx, in.Decisions)
	return in, err
}

func (s *Store) TopSubjects(ctx context.Context, since time.Time, limit int) ([]core.SubjectCount, error) {
	rows, err := s.pool.Query(ctx, `SELECT subject_kind, subject_hash, count(*), max(action) FROM decisions
		WHERE created_at >= $1 GROUP BY subject_kind, subject_hash
		ORDER BY max(action) DESC, count(*) DESC LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.SubjectCount
	for rows.Next() {
		var c core.SubjectCount
		var kind string
		var hash []byte
		var max int16
		if err := rows.Scan(&kind, &hash, &c.Decisions, &max); err != nil {
			return nil, err
		}
		c.Key.Kind = core.SubjectKind(kind)
		copy(c.Key.Hash[:], hash)
		c.MaxAction = core.Action(max)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].MaxAction > out[j].MaxAction })
	return out, rows.Err()
}

func (s *Store) PurgeIncidents(ctx context.Context, before time.Time) (int64, error) {
	return batchDelete(ctx, s.pool, `DELETE FROM incidents WHERE id IN
		(SELECT id FROM incidents WHERE status = 'closed' AND closed_at < $1 LIMIT 5000)`, before)
}
