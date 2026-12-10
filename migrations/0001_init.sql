-- abgard initial schema.
-- Subjects are stored as HMAC-SHA256 hashes. Raw values exist only in
-- decisions.subject_raw while a decision is active and an enforcer needs it.

CREATE TABLE events (
    id           uuid PRIMARY KEY,
    source       text        NOT NULL,
    kind         text        NOT NULL,
    weight       real        NOT NULL,
    fields       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    evidence_ref text,
    occurred_at  timestamptz,
    received_at  timestamptz NOT NULL,
    CONSTRAINT fields_bounded CHECK (pg_column_size(fields) <= 16384)
);
CREATE INDEX events_received_at ON events (received_at);

CREATE TABLE event_subjects (
    event_id     uuid     NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    subject_kind text     NOT NULL,
    subject_hash bytea    NOT NULL CHECK (octet_length(subject_hash) = 32),
    provenance   smallint NOT NULL CHECK (provenance IN (0, 1)),
    PRIMARY KEY (event_id, subject_kind, subject_hash)
);
CREATE INDEX event_subjects_subject ON event_subjects (subject_kind, subject_hash);

CREATE TABLE decisions (
    id           uuid PRIMARY KEY,
    subject_kind text        NOT NULL,
    subject_hash bytea       NOT NULL CHECK (octet_length(subject_hash) = 32),
    subject_raw  text,
    provenance   smallint    NOT NULL CHECK (provenance IN (0, 1)),
    action       smallint    NOT NULL CHECK (action BETWEEN 1 AND 4),
    mode         smallint    NOT NULL CHECK (mode IN (0, 1)),
    score        real        NOT NULL,
    offence      integer     NOT NULL CHECK (offence >= 1),
    reason       text        NOT NULL,
    rules        text[]      NOT NULL,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    revoked_by   text,
    -- Block poisoning: claimed subjects (provenance 0) may only be watched.
    CONSTRAINT claimed_never_enforced CHECK (provenance = 1 OR action <= 1),
    -- Raw values are only kept for proven subjects.
    CONSTRAINT raw_only_for_proven CHECK (subject_raw IS NULL OR provenance = 1),
    CONSTRAINT expires_after_create CHECK (expires_at > created_at)
);
CREATE INDEX decisions_subject ON decisions (subject_kind, subject_hash, expires_at);
CREATE INDEX decisions_active ON decisions (expires_at) WHERE revoked_at IS NULL;

-- No foreign key to events: retention may purge events before decisions.
CREATE TABLE decision_evidence (
    decision_id uuid NOT NULL REFERENCES decisions (id) ON DELETE CASCADE,
    event_id    uuid NOT NULL,
    PRIMARY KEY (decision_id, event_id)
);

CREATE TABLE allowlist (
    subject_kind text        NOT NULL,
    subject_hash bytea       NOT NULL CHECK (octet_length(subject_hash) = 32),
    reason       text        NOT NULL,
    added_by     text        NOT NULL,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz,
    PRIMARY KEY (subject_kind, subject_hash)
);

CREATE TABLE audit_log (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         timestamptz NOT NULL,
    actor      text        NOT NULL,
    scope      text        NOT NULL,
    action     text        NOT NULL,
    target     text,
    details    jsonb,
    request_id text
);

-- The audit log is append-only, whatever role is used. Removing old rows
-- needs a privileged migration that drops this trigger on purpose.
CREATE FUNCTION abgard_audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION abgard_audit_append_only();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION abgard_audit_append_only();

CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb       NOT NULL,
    updated_at timestamptz NOT NULL
);
