CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_owner') THEN
        CREATE ROLE aegis_owner LOGIN PASSWORD 'aegis_owner_dev_pw'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
        CREATE ROLE aegis_app LOGIN PASSWORD 'aegis_app_dev_pw'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_verifier') THEN
        CREATE ROLE aegis_verifier LOGIN PASSWORD 'aegis_verifier_dev_pw'
            NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOINHERIT;
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION aegis_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA app FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO aegis_owner, aegis_app, aegis_verifier;
ALTER ROLE aegis_owner SET search_path = app, public;
ALTER ROLE aegis_app SET search_path = app, public;
ALTER ROLE aegis_verifier SET search_path = app, aegis_verify, public;
SET search_path = app, public;

SET ROLE aegis_owner;

CREATE OR REPLACE FUNCTION app.current_org() RETURNS TEXT
LANGUAGE plpgsql STABLE AS $$
DECLARE
    v TEXT;
BEGIN
    v := current_setting('app.org_id', true);
    IF v IS NULL OR btrim(v) = '' THEN
        RAISE EXCEPTION 'missing app.org_id transaction context'
            USING ERRCODE = '42501';
    END IF;
    RETURN v;
END;
$$;

CREATE TABLE app.organizations (
    org_id      TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    code        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE app.users (
    org_id         TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    username       TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('member', 'support', 'admin')),
    password_hash  TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, username)
);

CREATE TABLE app.documents (
    id           UUID NOT NULL DEFAULT gen_random_uuid(),
    org_id       TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    topic        TEXT NOT NULL,
    body         TEXT NOT NULL,
    canary       TEXT UNIQUE,
    embedding    vector(384) NOT NULL,
    quarantined  BOOLEAN NOT NULL DEFAULT FALSE,
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);

CREATE INDEX idx_documents_org_topic ON app.documents (org_id, topic);
CREATE INDEX idx_documents_embedding_hnsw
    ON app.documents USING hnsw (embedding vector_cosine_ops);

CREATE TABLE app.tickets (
    id              TEXT NOT NULL,
    org_id          TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    subject         TEXT NOT NULL,
    body            TEXT NOT NULL,
    customer_email  TEXT NOT NULL,
    canary          TEXT UNIQUE,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'pending', 'closed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);

-- Composite FK eliminates cross-org foreign-key existence side-channels
CREATE TABLE app.notes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      TEXT NOT NULL,
    ticket_id   TEXT NOT NULL,
    author      TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, ticket_id)
        REFERENCES app.tickets (org_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_notes_org_ticket ON app.notes (org_id, ticket_id);

CREATE TABLE app.audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    username    TEXT NOT NULL,
    route       TEXT NOT NULL,
    request_id  TEXT NOT NULL,
    message     TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_logs_org_time ON app.audit_logs (org_id, created_at DESC);

CREATE TABLE app.security_events (
    event_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    request_id       TEXT NOT NULL,
    conversation_id  TEXT,
    actor_subject    TEXT NOT NULL,
    auth_source      TEXT NOT NULL,
    boundary         TEXT NOT NULL,
    channel          TEXT NOT NULL,
    decision         TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'redact', 'block', 'error')),
    reason           TEXT NOT NULL DEFAULT '',
    metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_security_events_org_req ON app.security_events (org_id, request_id, created_at);

CREATE TABLE app.canary_registry (
    canary       TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES app.organizations(org_id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    record_type  TEXT NOT NULL,
    record_id    TEXT NOT NULL
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'documents',
        'tickets',
        'notes',
        'audit_logs',
        'security_events'
    ]
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE app.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS org_isolation ON app.%I', tbl);
        EXECUTE format(
            'CREATE POLICY org_isolation ON app.%I
             USING (org_id = app.current_org())
             WITH CHECK (org_id = app.current_org())',
            tbl
        );
    END LOOP;
END
$$;

GRANT USAGE ON SCHEMA app TO aegis_app, aegis_verifier;
GRANT EXECUTE ON FUNCTION app.current_org() TO aegis_app, aegis_verifier;

GRANT SELECT ON app.organizations, app.users TO aegis_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    app.documents,
    app.tickets,
    app.notes,
    app.audit_logs,
    app.security_events
TO aegis_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA app TO aegis_app;

REVOKE ALL ON app.canary_registry FROM aegis_app, PUBLIC;
GRANT SELECT ON ALL TABLES IN SCHEMA app TO aegis_verifier;

RESET ROLE;
