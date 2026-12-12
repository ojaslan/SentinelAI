# SentinelAI — Agentic AI Security & Governance Platform

A security layer between autonomous AI agents and the tools they use. The agent (Strands + Groq) can only
**propose** actions; an independent, deterministic, default-deny policy engine **decides**; Temporal runs the
durable human-approval lifecycle; a controlled (simulated) executor is the only thing that can act; every step is audited.

> Core principle: **an AI agent never authorizes its own actions.**

## Problem and solution
Agents can run commands, change files, call APIs and touch infrastructure. Input/output filters don't govern the *actions*.
SentinelAI intercepts each proposed action, classifies risk, then allows, denies, or pauses it for human approval.

| Risk | Examples | Decision |
|---|---|---|
| LOW | read health / deployments / logs, inspect config | ALLOW → simulated execution |
| MEDIUM | restart staging service, update staging config | REQUIRE_APPROVAL → Temporal workflow |
| HIGH | delete prod DB, expose secrets, disable security, escalate privileges | DENY + security alert |
| Unknown / malformed | any tool not in the allowlist, extra fields like `"risk":"LOW"` | DENY (default-deny) |

## Architecture
```
Streamlit ─► FastAPI ─► Security Gateway ─► Strands Agent + Groq  (proposals only)
                              │
                              ├─► Policy Engine (deterministic) ─► decision
                              ├─ ALLOW ──────────► Controlled Executor (simulated) ─► Audit
                              ├─ REQUIRE_APPROVAL ► Temporal ApprovalWorkflow ─(signal from approver)─► Activity ─► Executor
                              └─ DENY ───────────► Audit + security alert
```
Defense in depth: **every** execution path (gateway or Temporal activity) goes through `app/services/execution.py`, which
re-checks the stored decision, the *current* policy, and a valid human approval (approver ≠ requester) before running anything.
`delete_production_database` has no implementation in the executor at all.

## Stack
Python 3.11+, Strands Agents (via its OpenAI-compatible model pointed at Groq's endpoint — Strands has no native Groq provider),
Groq, Temporal (`temporalio`), FastAPI, Streamlit, SQLite, Pytest, Docker, GitHub Actions.

## Folder structure
```
app/            main.py, config.py
  api/          FastAPI routers          agents/     Strands agent + demo planner
  security/     auth (JWT/RBAC), gateway   policies/   policy engine
  workflows/    Temporal workflow         activities/ Temporal activities
  tools/        simulated executor        scanner/    MCP/tool scanner
  database/     schema + repository       services/   policy, execution, Temporal backend
frontend/       streamlit_app.py, ui.py, pages/ (9 pages)
scripts/        init_db.py, run_worker.py
tests/  sample_manifests/  .github/workflows/ci.yml  Dockerfile
```

## Setup on Windows 11 (PowerShell, VS Code)
Prerequisite: Python 3.11+ (`py --version`). Open the project folder in VS Code and use **Terminal → New Terminal**.

```powershell
# 1. Virtual environment + dependencies
py -3.11 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass     # only needed if activation is blocked
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-dev.txt

# 2. Configuration
Copy-Item .env.example .env
notepad .env        # set GROQ_API_KEY (get one at console.groq.com). Never commit .env

# 3. Database + demo users (prints a generated password ONCE — copy it)
python scripts/init_db.py
```
Demo users (all share that one password): `viewer` (read-only), `alice` (operator — submits tasks),
`bob` (approver), `admin`. To choose the password yourself, set `SENTINEL_BOOTSTRAP_PASSWORD` in `.env` *before* step 3.

**No Groq key yet?** Set `SENTINEL_AGENT_MODE=demo` in `.env`. The UI then labels the planner as a deterministic DEMO planner (not an LLM).

### Run (4 terminals, each with the venv activated)
```powershell
# Terminal 1 — Temporal dev server (one-time install, then start)
winget install Temporal.TemporalCLI
temporal server start-dev            # UI at http://localhost:8233

# Terminal 2 — Temporal worker
python scripts/run_worker.py

# Terminal 3 — API (docs at http://127.0.0.1:8000/docs)
uvicorn app.main:app --port 8000

# Terminal 4 — Dashboard at http://localhost:8501
streamlit run frontend/streamlit_app.py
```
If `winget` isn't available, download the Temporal CLI from https://docs.temporal.io/cli and run `temporal server start-dev`.
Without Temporal, MEDIUM-risk actions **fail closed** (recorded, never executed).

## Demo walkthrough
1. Sign in as **alice** → *Agent Playground* → "Use demo task" → Submit.
2. Expect: 3 read-only actions ALLOWED and executed (labelled SIMULATED); `restart_staging_service` paused awaiting approval
   with a workflow ID; `delete_production_database` DENIED with a security alert.
3. Sign out, sign in as **bob** → *Human Approval Center* → Approve. (alice cannot approve her own request; `carol`-style
   requester/approver self-approval is also blocked by the API.)
4. *Workflow Monitor* shows the workflow COMPLETED; *Audit Logs* shows the full lifecycle; *Dashboard* metrics update.
5. Try *MCP / Tool Scanner* with the files in `sample_manifests/`.

## Tests, lint, CI, Docker
```powershell
pytest -q -rs          # Temporal end-to-end tests auto-skip if the Temporal test server can't be downloaded
ruff check .
```
GitHub Actions (`.github/workflows/ci.yml`): lint, import validation, tests, then Docker image build — Docker runs **only in CI**,
never locally. The `Dockerfile` runs the API by default; override the command for the worker or dashboard.

## Security notes
- Role-based access (viewer < operator < approver < admin); JWT bearer tokens; PBKDF2 password hashes; roles read from the DB each request.
- Agent proposals reject unknown fields, so a proposal cannot carry its own risk/decision. Policy changes are admin-only and limited
  to *tightening* (disabling tools) and the approval timeout; each change is a new policy version.
- Secrets are never returned by the API or written to audit logs (redaction), and API keys are read only from the environment.

## Known limitations
- **Execution is simulated.** No real infrastructure integration exists; add one by implementing it in `app/tools/executor.py`
  *and* cataloguing it in `app/policies/engine.py`.
- Parameter inspection is pattern-based; it's defense-in-depth on top of strict allowlists, not a complete injection defense.
- The MCP scanner is heuristic and cannot guarantee safety or detect all malware.
- The post-decision explanation is generated deterministically from policy results, not by the LLM.
- Login has no rate limiting/lockout; tokens live in Streamlit session state; SQLite is single-node.
- Workflow status in the DB is written by Temporal activities; use the Temporal UI for authoritative history.

## Future improvements
Postgres, SSO/OIDC, multi-approver quorum, per-tenant policies, signed manifests, real connectors behind the executor interface,
login throttling, OpenTelemetry.

## License
MIT
