-- Incidents: bursts of related decisions.

CREATE TABLE incidents (
    id               uuid PRIMARY KEY,
    status           text        NOT NULL CHECK (status IN ('open', 'closed')),
    title            text        NOT NULL,
    source           text        NOT NULL,
    kinds            text[]      NOT NULL,
    opened_at        timestamptz NOT NULL,
    last_activity_at timestamptz NOT NULL,
    closed_at        timestamptz,
    decision_count   integer     NOT NULL DEFAULT 0,
    event_count      integer     NOT NULL DEFAULT 0,
    subject_count    integer     NOT NULL DEFAULT 0,
    max_action       smallint    NOT NULL CHECK (max_action BETWEEN 0 AND 4),
    CONSTRAINT closed_has_time CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX incidents_open ON incidents (last_activity_at) WHERE status = 'open';
CREATE INDEX incidents_opened ON incidents (opened_at);

CREATE TABLE incident_decisions (
    incident_id uuid NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    decision_id uuid NOT NULL,
    PRIMARY KEY (incident_id, decision_id)
);

CREATE TABLE incident_events (
    incident_id uuid NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    event_id    uuid NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE incident_subjects (
    incident_id  uuid        NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    subject_kind text        NOT NULL,
    subject_hash bytea       NOT NULL CHECK (octet_length(subject_hash) = 32),
    provenance   smallint    NOT NULL CHECK (provenance IN (0, 1)),
    first_seen   timestamptz NOT NULL,
    PRIMARY KEY (incident_id, subject_kind, subject_hash)
);
CREATE INDEX incident_subjects_subject ON incident_subjects (subject_kind, subject_hash);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'abgard_app') THEN
        REVOKE TRUNCATE ON incidents, incident_decisions, incident_events, incident_subjects FROM abgard_app;
    END IF;
END
$$;
