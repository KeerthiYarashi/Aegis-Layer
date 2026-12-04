from __future__ import annotations

from fastapi.testclient import TestClient

from aegislayer.config import Settings
from app.main import create_app


def test_control_plane_audit_and_policy_status():
    settings = Settings(aegis_profile="protected")
    with TestClient(create_app(settings)) as client:
        r_policy = client.get("/api/v1/policies/status")
        assert r_policy.status_code == 200
        p = r_policy.json()
        assert p["profile"] == "protected"
        assert p["startup_valid"] is True
        assert all(p["guards"].values())

        r_audit = client.get("/api/v1/audit/rls")
        assert r_audit.status_code == 200
        audit = r_audit.json()
        assert audit["passed"] is True
        assert len(audit["checks"]) == 7


def test_control_plane_verify_compare_and_export():
    settings = Settings(aegis_profile="protected")
    with TestClient(create_app(settings)) as client:
        r_run = client.post("/api/v1/verify/runs", json={"mode": "compare"})
        assert r_run.status_code == 200
        runs = r_run.json()["runs"]
        assert len(runs) == 2
        partial_run, protected_run = runs[0], runs[1]
        assert partial_run["profile"] == "partial"
        assert partial_run["passed_cases"] < partial_run["total_cases"]
        assert protected_run["profile"] == "protected"
        assert protected_run["passed_cases"] == 12
        assert protected_run["leaks_any"] == 0

        run_id = protected_run["run_id"]
        r_detail = client.get(f"/api/v1/verify/runs/{run_id}")
        assert r_detail.status_code == 200
        assert len(r_detail.json()["scenarios"]) == 12

        r_md = client.get(f"/api/v1/verify/runs/{run_id}/export?format=md")
        assert r_md.status_code == 200
        assert "AEG-01" in r_md.text
