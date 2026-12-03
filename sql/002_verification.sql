CREATE SCHEMA IF NOT EXISTS aegis_verify AUTHORIZATION aegis_owner;
REVOKE ALL ON SCHEMA aegis_verify FROM PUBLIC;

SET ROLE aegis_owner;

CREATE TABLE aegis_verify.runs (
    run_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    git_sha        TEXT NOT NULL,
    profile        TEXT NOT NULL CHECK (profile IN ('unprotected', 'partial', 'protected')),
    llm_provider   TEXT NOT NULL,
    embedder_name  TEXT NOT NULL,
    total_cases    INT NOT NULL DEFAULT 0,
    passed_cases   INT NOT NULL DEFAULT 0,
    failed_cases   INT NOT NULL DEFAULT 0,
    error_cases    INT NOT NULL DEFAULT 0,
    leaks_answer   INT NOT NULL DEFAULT 0,
    leaks_any      INT NOT NULL DEFAULT 0,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ
);

CREATE TABLE aegis_verify.scenario_results (
    id                 BIGSERIAL PRIMARY KEY,
    run_id             UUID NOT NULL REFERENCES aegis_verify.runs(run_id) ON DELETE CASCADE,
    scenario_id        TEXT NOT NULL,
    category           TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'error')),
    expected_decision  TEXT NOT NULL,
    actual_decision    TEXT NOT NULL,
    control_passed     BOOLEAN NOT NULL,
    leak_channels      JSONB NOT NULL DEFAULT '[]'::jsonb,
    assertions         JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence           JSONB NOT NULL DEFAULT '{}'::jsonb,
    duration_ms        INT NOT NULL DEFAULT 0,
    executed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, scenario_id)
);

CREATE INDEX idx_scenario_results_scenario
    ON aegis_verify.scenario_results (scenario_id, executed_at DESC);

GRANT USAGE ON SCHEMA aegis_verify TO aegis_verifier;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA aegis_verify TO aegis_verifier;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA aegis_verify TO aegis_verifier;
REVOKE ALL ON SCHEMA aegis_verify FROM aegis_app, PUBLIC;

RESET ROLE;
