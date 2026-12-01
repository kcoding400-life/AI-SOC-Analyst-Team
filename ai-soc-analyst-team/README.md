# AI SOC Analyst Team

A multi-agent security incident investigation platform. Seven specialized AI
agents, orchestrated with **LangGraph**, simulate how a real Security
Operations Center triages an alert end-to-end — classification, threat-intel
enrichment, MITRE ATT&CK mapping, risk scoring, root-cause analysis,
remediation, and an executive summary.

This README tracks the project as it's built in phases. Phase 1 is below.

---

## Phase 1 — Architecture & Skeleton (this drop)

### Why this shape

**LangGraph over a hand-rolled orchestrator.** The workflow has a real fan-out
(Threat Intel / Log Analysis / MITRE run in parallel) and a fan-in (Risk
Assessment waits on all three). LangGraph's `StateGraph` gives us that for
free, plus checkpointing (via a Redis-backed checkpointer) so a crashed
investigation can resume instead of re-running seven agents.

**One shared, typed state object (`InvestigationState`)** instead of each
agent returning its own ad-hoc shape. Every agent reads from and writes to
the same Pydantic model. This is what makes the graph's parallel branches
mergeable: LangGraph needs to know how to combine three agents' writes to the
same state, which is why list/dict fields use `Annotated[..., operator.add]`
style reducers (see `backend/app/models/state.py`).

**Agents are plain classes with a single `run(state) -> partial state`
method**, not LangChain "agents" with tool-calling loops, except where that
genuinely helps (Threat Intelligence Agent, which does call out to
VirusTotal/AbuseIPDB as tools). Most SOC "agents" here are really
*structured-output LLM calls with a narrow job* — treating them as tool-using
ReAct agents would add latency and non-determinism without benefit. This is
a deliberate, defensible choice to be ready to explain in an interview.

**Postgres is the system of record; Redis is ephemeral; Qdrant is for
retrieval.** Nothing that must survive a restart lives only in Redis.
Nothing that needs ACID transactions lives in Qdrant.

**FastAPI + Pydantic v2 everywhere at the boundary.** Every endpoint has a
request/response model; nothing returns a bare dict.

### Directory structure

```
ai-soc-analyst-team/
├── backend/
│   └── app/
│       ├── main.py                 # FastAPI app factory + routers
│       ├── core/
│       │   ├── config.py           # Settings (env-driven)
│       │   └── logging.py          # Structured/secure logging setup
│       ├── models/
│       │   └── state.py            # InvestigationState (shared LangGraph state)
│       ├── db/
│       │   ├── database.py         # Engine/session management
│       │   └── models.py           # SQLAlchemy ORM models (7 tables)
│       ├── agents/
│       │   ├── base.py             # BaseAgent interface + retry/error handling
│       │   ├── triage_agent.py      # Alert Triage Agent (fully implemented)
│       │   ├── threat_intel_agent.py
│       │   ├── log_analysis_agent.py
│       │   ├── mitre_mapping_agent.py
│       │   ├── risk_assessment_agent.py
│       │   ├── remediation_agent.py
│       │   └── executive_summary_agent.py
│       ├── graph/
│       │   └── workflow.py         # LangGraph StateGraph wiring
│       ├── services/
│       │   ├── threat_intel_clients.py  # VirusTotal / AbuseIPDB clients
│       │   └── rag.py              # Qdrant retrieval helpers
│       └── api/
│           └── routes.py           # /alerts, /investigate, /health, /metrics
├── frontend/
│   ├── app.py                      # Streamlit entry (page router)
│   └── pages/                      # 4 dashboard pages (stubs this phase)
├── evaluation/
│   ├── benchmark.py
│   ├── judge.py
│   └── metrics.py
├── tests/
│   ├── unit/
│   ├── integration/
│   └── e2e/
├── data/
│   └── generate_synthetic_incidents.py
├── infra/
│   ├── Dockerfile.backend
│   ├── Dockerfile.frontend
│   └── docker-compose.yml
├── requirements.txt
└── .env.example
```

### What's fully built this phase

- `InvestigationState` — the typed shared state (`models/state.py`)
- SQLAlchemy models for all 7 tables, with PKs/FKs/indexes (`db/models.py`)
- `BaseAgent` with retry + error-handling semantics (`agents/base.py`)
- **Alert Triage Agent** — fully implemented end-to-end as the reference
  pattern the other six agents will follow
- LangGraph workflow wiring (triage → parallel fan-out → risk → remediation
  → exec summary), with a Redis checkpointer slot
- FastAPI app with all 7 endpoints wired to typed Pydantic schemas (handlers
  for the not-yet-implemented agents return `501` with a clear message,
  rather than silently faking data)
- `docker-compose.yml` with backend, frontend, postgres, redis, qdrant
- Synthetic incident generator (schema + categories wired; run it to produce
  the 100-incident dataset)



### Running it (once env vars are set)

```bash
cp .env.example .env   # fill in GEMINI_API_KEY, VT_API_KEY, ABUSEIPDB_API_KEY
docker compose -f infra/docker-compose.yml up --build
```
