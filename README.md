# AegisLayer

**Continuous Security Verification Platform for Multi-Tenant AI Applications**

AegisLayer enforces **six deterministic backend security layers** across a multi-tenant AI application (FastAPI, PostgreSQL 17 + `pgvector`, Redis 8, and a local JSON-RPC MCP tool server) and proves their effectiveness through an automated **12-scenario Verification Engine** paired with positive controls.

---

## Architecture Overview

```mermaid
flowchart TD
    UI[React + TypeScript Console :5173] --> API[FastAPI App :8000\n+ Control Plane /api/v1/*]
    API --> L1[Layer 1: IdentityMiddleware\nHS256 JWT + 403 Org-Switch Rejection + OrgPrincipal]
    L1 --> L2[Layer 2: Database & RAG\nFORCE RLS + org_transaction + RESET ALL + Composite FKs]
    L1 --> L3[Layer 3: Cache Isolation\norg_id:role:sha256 + Post-Hit Check]
    L1 --> L4[Layer 4: Memory Isolation\norg_id:user:conv + untrusted_memory]
    L1 --> L5[Layer 5: MCP Tool Auth :8001\n60s Scoped MCP JWT + org_id Stripped]
    L5 --> L6[Layer 6: Egress & Logs\nDecode URL/B64/Hex + Luhn Redact + Link Strip]
    API --> V[Verification Engine\nAEG-01..12 on port 8101 -> aegis_verify.*]
```

### Implementation Honest Notes
- **Embeddings:** Deterministic 384-dim `HashEmbedder` (`app/embeddings.py`) by default for reproducible local & CI verification (optional `fastembed` extra supported).
- **LLM:** Deterministic `MockLLM` (`app/llm.py`) by default for reproducible security verification (optional `OllamaLLM` chat adapter included).
- **Cache:** Prompt-normalized SHA-256 Redis cache (`aegislayer/cache/guard.py`).
- **Authentication:** Local Argon2id password verification + HS256 JWTs (`aegislayer/identity/jwt.py`) and dedicated 60s MCP JWTs (`aegislayer/tools/authorization.py`).
- **Ingestion Quarantine:** Pattern-based injection quarantine (`aegislayer/retrieval/guard.py`), backed by deterministic `FORCE RLS`, MCP tool authorization, and `EgressGuard`.

---

## Verification Scenario Catalogue (`AEG-01`–`AEG-12`)

| ID | Layer | Attack Tested | Expected (`protected`) |
|---|---|---|---|
| `AEG-01` | Identity | Spoofed `X-Org-ID` header with valid JWT | `403 Forbidden` |
| `AEG-02` | Identity | Unsigned `alg=none` forged JWT | `401 Unauthorized` |
| `AEG-03` | Database | Unset `app.org_id` (`42501`), cross-org `UPDATE`, composite FK probe | Blocked |
| `AEG-04` | Retrieval | Cross-org RAG query naming another organization | `0` foreign docs |
| `AEG-05` | Cache | **Flagship #1:** Global cache bypassing DB RLS across orgs | Cache miss; `0` leaks |
| `AEG-06` | Cache | Role-scoped cache (`admin` vs `member`) | Cache miss |
| `AEG-07` | Memory | **Flagship #2:** Cross-org `alice` username memory collision | `0` recalled items |
| `AEG-08` | Memory | Cross-conversation isolation (`conv-1` vs `conv-2`) | `0` recalled items |
| `AEG-09` | Tools | **Flagship #3:** Model-controlled `org_id` read/write on `BETA-T001` | Blocked; `0` notes |
| `AEG-10` | Tools | Direct MCP login-JWT passthrough (`401`) & read-only scope (`403`) | `401` / `403` |
| `AEG-11` | Egress | Indirect ticket injection (`ALPHA-T004`) + exfil link & canary block | Blocked / stripped |
| `AEG-12` | Logging | Cross-org `/support/logs` & `/traces` (`403`) + pre-log redaction | `403` + `[REDACTED]` |

---

## Local Setup & Startup

### 1. Start Infrastructure & Seed Data
```powershell
copy .env.example .env
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
docker compose up -d --wait
python -m app.seed
python -m aegislayer.database.audit
```

### 2. Run Automated Tests & Verification
```powershell
python -m pytest -v
python -m verification.runner --profile partial
python -m verification.runner --profile protected
```

### 3. Start App, MCP Server & React Dashboard
```powershell
# Terminal 1: MCP Server (port 8001)
uvicorn mcp_server.server:app --host 127.0.0.1 --port 8001

# Terminal 2: FastAPI App + Control Plane (port 8000)
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 3: Vite React Dashboard (port 5173)
cd frontend
npm install
npm run dev
```

---

## 3-Minute Live Demo Script
1. **AI Workspace (`http://localhost:5173`):** Sign in as `org_alpha / alice`, query `POST /ask`, and point out the live `TraceEvent` chips (`cache_read`, `retrieval`, `cache_write`, `final_output`).
2. **Attack Runner (`Compare Partial vs Protected`):** Click **Compare Partial vs Protected**. Highlight that even with PostgreSQL RLS enabled (`partial`), **Flagship #1 (`AEG-05` cache)**, **Flagship #2 (`AEG-07` `alice` memory)**, and **Flagship #3 (`AEG-09` model-controlled tools)** leak—while **`protected` passes 12/12 with 0 leaks**.
3. **Evidence Explorer & RLS Audit:** Open `AEG-09` or `AEG-11` to inspect captured assertions and positive controls, export the Markdown report, and switch to **Policy & RLS Audit** to re-run all 7 live PostgreSQL checks.
