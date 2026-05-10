# Network Incident Triage System

A **3-agent pipeline** that ingests BGP flapping syslogs, performs AI-powered root-cause analysis via the Anthropic API, generates vendor-neutral config patches, and surfaces everything in a Streamlit dashboard with a human approval gate.

Built as a portfolio project targeting network/infrastructure roles at Cloudflare, Cisco, and AWS.

---

## Architecture

```
data/mock_incident.log
       │
       ▼  replay.py
┌────────────────────┐
│ Agent 1: Collector  │  FastAPI webhook  →  SQLite (db/incidents.db)
└────────────────────┘
       │
       ▼  agents/triager.py
┌────────────────────┐
│ Agent 2: Triager    │  Anthropic API (claude-opus-4-7)  →  triage_results
└────────────────────┘
       │
       ▼  agents/patch_generator.py
┌────────────────────┐
│ Agent 3: Patcher    │  Anthropic API  →  staging/*.patch  (never auto-applied)
└────────────────────┘
       │
       ▼  app.py
┌────────────────────┐
│ Human Approval Gate │  Streamlit dashboard  →  approve / reject patches
└────────────────────┘
       │
       ▼  mcp_server/server.py
┌────────────────────┐
│ MCP Server          │  read_config (open)  |  write_config (HMAC token)
└────────────────────┘
```

### MCP Security Model

| Tool           | Auth Required | Notes |
|----------------|---------------|-------|
| `read_config`  | None          | Always read-only |
| `write_config` | Signed token  | HMAC-SHA256, time-limited |

Generate a write token:
```bash
python mcp_server/server.py gen-token
```

---

## Quick Start

### 1. Install dependencies

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env — set ANTHROPIC_API_KEY and MCP_WRITE_SECRET at minimum
```

### 3. Start the collector

```bash
uvicorn agents.collector:app --port 8000 --reload
```

### 4. Replay the mock syslog

```bash
python replay.py                    # streams 200 BGP flapping lines to the collector
```

### 5. Run the full pipeline from the dashboard

```bash
streamlit run app.py
```

Then click in order:
1. **▶ Replay Log → Collector** (or use `replay.py`)
2. **🔍 Run Triager** — calls Anthropic API for root-cause analysis
3. **🩹 Generate Patches** — produces vendor-neutral config patches
4. Switch to the **Patches** tab and approve / reject each patch

---

## Repo Structure

```
network-triage-agent/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── data/
│   └── mock_incident.log          # 200-line BGP flapping syslog fixture
├── db/
│   └── schema.sql                 # SQLite schema (incidents, triage, patches)
├── agents/
│   ├── __init__.py
│   ├── collector.py               # Agent 1 – FastAPI webhook + SQLite writer
│   ├── triager.py                 # Agent 2 – Anthropic API root-cause analysis
│   └── patch_generator.py        # Agent 3 – Config patch writer
├── mcp_server/
│   ├── __init__.py
│   └── server.py                  # MCP server: read_config + write_config (token-gated)
├── staging/
│   └── .gitkeep                   # Patches land here, never committed
├── tests/
│   ├── test_mcp_readonly.py       # MCP rejects writes without valid signed token
│   ├── test_triager_schema.py     # Triager always returns valid JSON schema
│   └── test_collector.py          # Webhook writes to SQLite correctly
├── replay.py                      # Feeds mock_incident.log to the webhook line by line
└── app.py                         # Streamlit dashboard
```

---

## Running Tests

```bash
pytest tests/ -v
```

### Test coverage

| File | What it proves |
|------|----------------|
| `test_mcp_readonly.py` | Expired, tampered, and missing tokens are all rejected; valid token allows write; path traversal is blocked |
| `test_triager_schema.py` | `TriageResult` Pydantic model rejects bad severities, out-of-range confidence, missing fields; markdown code fences are stripped |
| `test_collector.py` | Webhook returns 201, writes the raw log and source to SQLite, rejects empty lines, 404s on missing incidents |

---

## Key Design Decisions

**Why SQLite?** Zero-ops, single-file, perfect for a local triage pipeline. Swap the `_get_conn` context manager for a Postgres pool for production.

**Why vendor-neutral patches?** A Cisco IOS patch won't apply on a Juniper router. The generator comments out vendor-specific variants so an operator can pick the right one.

**Why HMAC tokens instead of JWT?** HMAC-SHA256 has no library dependency beyond the standard library, is harder to misconfigure than RSA, and is trivially auditable.

**Why human approval?** Config pushes to production routers carry incident risk. The pipeline intentionally stops at `staging/` and requires an explicit approve action.

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | — | **Required.** Anthropic API key |
| `ANTHROPIC_MODEL` | `claude-opus-4-7` | Model for triager and patcher |
| `DB_PATH` | `db/incidents.db` | SQLite database path |
| `MCP_WRITE_SECRET` | `change-me-before-production` | HMAC secret for write tokens |
| `CONFIGS_DIR` | `configs` | Router config storage for MCP server |
| `TOKEN_TTL_SECONDS` | `3600` | Write token lifetime |
| `COLLECTOR_URL` | `http://localhost:8000` | Base URL for replay.py |
| `TRIAGE_BATCH_SIZE` | `100` | Incidents processed per triager run |
| `STAGING_DIR` | `staging` | Directory for generated patches |
