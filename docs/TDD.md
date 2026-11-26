# Technical Design Document: Automated AppSec Vulnerability Verification & Patching System (`PatchGuard`)

**Document Metadata**

Chorn Philipp
Rahbar Negar
Wang Li Wen
Wirawan Cahya

> * **Author(s):** Cahya Wirawan, Li Wen Wang, Negar Rahbar, Philipp Chorn
> * **Status:** Proposed / Architecture Specification
> * **Date Created:** 2026-11-26
> * **Last Updated:** 2026-11-26
> * **Template Basis:** Adapted from the Google ADK Technical Design Document Reference Architecture

---

## 1. Executive Summary & Context

### 1.1 Overview

This Technical Design Document (TDD) defines the end-to-end architecture, data model, messaging topology, frontend workbench, and containerized deployment of **PatchGuard**—an autonomous, production-ready Multi-Agent System (MAS) for Application Security (AppSec). Built on **Google ADK 2.x** and the **Model Context Protocol (MCP)**, the system ingests Static Application Security Testing (SAST) alerts (SARIF), verifies real-world exploitability inside hardened ephemeral sandboxes, synthesizes regression-tested patches via constrained decoding, and streams live investigation telemetry to a modern React workbench.

### 1.2 Problem Statement

Modern SAST scanners (Semgrep, CodeQL, Bandit) frequently report 40–70% false positives because pattern-based rules lack full runtime reachability context, causing severe developer alert fatigue. Conversely, relying on a single monolithic LLM to triage vulnerabilities and write patches introduces unacceptable risks: unverified hallucinations, malformed diffs, silent deletion of unit tests to fake passing builds, and indirect prompt injection from untrusted repository files.

### 1.3 Goals (In-Scope)

* **Multi-Agent Separation of Duties:** Orchestrate at least four specialized Google ADK 2.x agents paired with deterministic zero-token routing gates to isolate code reading, threat knowledge retrieval, exploit execution, and patch synthesis.
* **Least-Privilege MCP Tooling & Constrained Decoding:** Expose repository inspection, isolated sandbox execution, and vector RAG over scoped MCP servers, enforcing Pydantic / JSON Schema constrained decoding on critical verdicts and patch submissions.
* **Hybrid Memory Architecture:** Combine short-term ADK session state and sliding-window log compaction with persistent PostgreSQL 18 + `pgvector` long-term memory for repo-specific patch conventions and false-positive AST fingerprints.
* **Asynchronous, Scalable Backend:** Decouple HTTP API ingestion (FastAPI) from long-running multi-agent execution using RabbitMQ work queues, SQLAlchemy 2.0 async ORM, Alembic migrations, and time-ordered UUID v7 identifiers.
* **Full-Stack Observability:** Export OpenTelemetry traces (with W3C `traceparent` propagation across FastAPI, RabbitMQ, ADK, and MCP) to self-hosted LangFuse.
* **Elegant Analyst Workbench:** Deliver a responsive, developer-grade UI built with Vite, React, TypeScript, Tailwind CSS, and `shadcn/ui` featuring live agent graph streaming, side-by-side diff inspection, and benchmark analytics.

### 1.4 Non-Goals (Out-of-Scope)

* Automatic merging of generated patches into production branches without human Pull Request approval.
* Zero-day binary fuzzing, kernel exploitation, or dynamic DAST crawling of live production deployments.
* Multi-tenant SaaS billing, SAML/SCIM enterprise SSO, or distributed Kubernetes multi-cluster scheduling (single-host Docker Compose is the primary deployment target).

---

## 2. Architecture & Design Specifications

### 2.1 System Architecture Overview

The platform separates interactive web traffic, asynchronous multi-agent orchestration, sandboxed tool execution, and persistent storage into isolated Docker services:

```mermaid
flowchart TB
    subgraph Edge["Edge Network (Browser & Public Ports)"]
        UI["Frontend Workbench<br/>Vite + React 19 + Tailwind + shadcn/ui"]
        LFUI["LangFuse Dashboard<br/>(Port 3001)"]
    end

    subgraph AppPlane["Application & Messaging Plane (Internal Network)"]
        API["FastAPI Gateway<br/>REST API + WebSocket Streamer"]
        RMQ_JOBS[("RabbitMQ<br/>appsec.jobs / verification.jobs<br/>+ DLQ")]
        RMQ_EVTS[("RabbitMQ<br/>appsec.events Topic Exchange")]
        WORKER["Google ADK 2.x Worker<br/>Multi-Agent Workflow Engine"]
    end

    subgraph MCPPlane["Least-Privilege MCP Tool Plane"]
        REPO["repo-mcp<br/>Read-Only AST & Code Search"]
        RAG["sec-rag-mcp<br/>CWE & Repo Patch RAG"]
        SBX["sandbox-mcp<br/>PoC & Patch Test Runner"]
    end

    subgraph SandboxNet["Isolated Sandbox Control Network"]
        DIND["docker-dind-rootless<br/>Ephemeral Containers (--network=none)"]
    end

    subgraph DataPlane["Persistence & Observability Plane"]
        PG[("PostgreSQL 18 + pgvector<br/>UUID v7 Runs, Findings,<br/>ADK Sessions & HNSW Memory")]
        LF["LangFuse OTLP Collector<br/>+ ClickHouse + Redis"]
    end

    UI -->|"HTTPS REST & WS"| API
    API -->|"SQLAlchemy Async"| PG
    API -->|"Publish Job + traceparent"| RMQ_JOBS
    RMQ_JOBS -->|"Consume (prefetch=1)"| WORKER
    WORKER -->|"Publish Live Progress"| RMQ_EVTS
    RMQ_EVTS -->|"Subscribe run.<id>.*"| API

    WORKER -->|"Stdio / Streamable HTTP"| REPO
    WORKER -->|"Streamable HTTP + _meta.traceparent"| RAG
    WORKER -->|"Streamable HTTP + _meta.traceparent"| SBX

    SBX -->|"Spawn Rootless Container"| DIND
    RAG -->|"Cosine Similarity"| PG
    WORKER -->|"Session State & Memory"| PG

    API -.->|"OTLP Spans"| LF
    WORKER -.->|"OpenInference ADK Spans"| LF
    SBX -.->|"Child Exec Spans"| LF
    LFUI --> LF
```

| Layer / Component | Technology / Primitive | Responsibilities |
| :--- | :--- | :--- |
| **Frontend Workbench** | Vite 6, React 19, TypeScript, Tailwind CSS, `shadcn/ui` | SARIF/repo upload, live DAG execution viewer (`@xyflow/react`), syntax-highlighted unified diff review, and LangFuse benchmark dashboards. |
| **API & Streaming Gateway** | FastAPI (async), WebSockets / SSE, Pydantic v2 | Validates requests, creates UUID v7 run records, publishes verification jobs to RabbitMQ, and streams real-time agent events to clients. |
| **Message Broker** | RabbitMQ 4.x (`aio-pika` / `FastStream`) | Buffers long-running verification jobs with retries and Dead-Letter Queues (DLQ); fans out live progress events to WebSocket gateways. |
| **Multi-Agent Worker** | Google ADK 2.x `Workflow` + `Agent` | Executes the directed multi-agent graph (parallel discovery, exploit verification, bounded patch retry loop) with deterministic callbacks. |
| **MCP Tool Plane** | `repo-mcp`, `sandbox-mcp`, `sec-rag-mcp` (FastMCP) | Enforces strict least-privilege boundaries for read-only AST/file access, network-disabled container execution, and `pgvector` CWE lookups. |
| **Persistence & Memory** | PostgreSQL 18 (`uuidv7()`, `pgvector`), SQLAlchemy 2.0, Alembic | Stores runs, findings, patches, ADK session state (short-term), and vectorized remediation/FP history (long-term). |
| **Observability** | OpenTelemetry SDK, `openinference-instrumentation-google-adk`, LangFuse | Captures nested spans, prompt/completion tokens, tool latency, and evaluation runs across all services. |

### 2.2 Multi-Agent Workflow & Execution Breakdown

When an analyst submits a SARIF report and target Git repository via FastAPI, the API persists a `verification_runs` row (`status=QUEUED`), enqueues a job onto RabbitMQ, and returns immediately with a `run_id`. An **ADK Worker** consumes the message and executes the following directed workflow graph:

```mermaid
flowchart TD
    START(["START: SARIF Finding"]) --> INTAKE["Deterministic Node (0 Tokens)<br/>SARIF Parser & AST Fingerprint Check"]

    INTAKE -->|"Exact FP Match in Postgres"| CACHED_FP(["Exit: FALSE_POSITIVE (Cached)"])
    INTAKE -->|"New / Unverified Finding"| FANOUT{"Parallel Discovery Fan-Out"}

    FANOUT --> A1["Agent 1: Code Context Researcher<br/>(gpt-6-luna or local LLM + repo-mcp)"]
    FANOUT --> A2["Agent 2: Security Knowledge Researcher<br/>(gpt-6-luna or local LLM + sec-rag-mcp)"]

    A1 --> JOIN["ADK JoinNode<br/>Merge Taint Dossier + CWE/Patch Memory"]
    A2 --> JOIN

    JOIN --> A3["Agent 3: Exploit Verification Agent<br/>(gpt-6.2-sol or high performance open source LLM + sandbox-mcp)<br/>Output: ExploitVerdict Schema"]

    A3 --> ROUTE{"Deterministic Exploitability Router<br/>(0 Tokens)"}

    ROUTE -->|"FALSE_POSITIVE / INCONCLUSIVE"| REC_FP["Persist AST Fingerprint<br/>to Long-Term Memory"] --> DONE_FP(["Exit: FALSE_POSITIVE"])
    ROUTE -->|"EXPLOITABLE"| A4["Agent 4: Patch Engineer<br/>(gpt-6.2-sol or high performance open source LLM + sandbox-mcp + rag-mcp)<br/>Guardrail: before_tool_callback<br/>Output: VerifiedPatchSubmission Schema"]

    A4 --> GATE{"Deterministic Patch Verification Gate<br/>(0 Tokens)<br/>PoC Blocked? Tests Green? tests/ Hash Unchanged?"}

    GATE -->|"Fail & attempt < 3<br/>(Inject Compacted stderr)"| A4
    GATE -->|"Pass"| PERSIST["Persist Verified Diff & Embed<br/>in accepted_patch_memory"] --> DONE_FIX(["Exit: CONFIRMED_FIXED"])
    GATE -->|"Fail & attempt == 3"| ESC(["Exit: NEEDS_HUMAN_REVIEW"])
```

1. **SARIF Intake & FP Short-Circuit (Deterministic Python Node — 0 Tokens):**
   * Computes a normalized AST + rule fingerprint for the finding (`cwe_id`, `rule_id`, `file_hash`, `ast_signature`).
   * Queries `false_positive_fingerprints` in PostgreSQL 18. If an exact verified match exists, marks the finding `FALSE_POSITIVE (cached)` and exits immediately.
2. **Parallel Discovery Fan-Out (`JoinNode`):**
   * **Agent 1 — Code Context Researcher (`gpt-6-luna or local LLM`):** Bound exclusively to read-only `repo-mcp`. Traces taint propagation from untrusted sources (HTTP parameters, headers, CLI args) to the flagged sink and returns a concise call-graph dossier.
   * **Agent 2 — Security Knowledge Researcher (`gpt-6-luna or local LLM`):** Bound exclusively to `sec-rag-mcp`. Performs cosine similarity retrieval over indexed OWASP/CWE guidance and previously accepted patches from the same repository.
3. **Agent 3 — Exploit Verification Agent (`gpt-6.2-sol or high performance open source LLM`):**
   * Consumes the merged discovery context, writes a minimal self-contained Proof-of-Concept (PoC) test script, and invokes `sandbox-mcp:run_poc`.
   * Emits a schema-constrained `ExploitVerdict`.
4. **Exploitability Router (Deterministic Python Node):**
   * Routes `FALSE_POSITIVE` findings to the Long-Term Memory recorder (storing the fingerprint for future zero-token skips).
   * Routes `EXPLOITABLE` findings to the bounded patch synthesis loop.
5. **Agent 4 — Patch Engineer (`gpt-6.2-sol or high performance open source LLM`):**
   * Synthesizes the smallest idiomatic unified diff consistent with repository conventions retrieved from long-term memory.
   * Calls `sandbox-mcp:apply_patch_and_test`, which verifies that: (a) the diff applies cleanly, (b) the PoC is now blocked, (c) existing unit tests remain green, and (d) the cryptographic hash of `tests/` did not change.
   * Emits a constrained `VerifiedPatchSubmission`, gated by ADK's `before_tool_callback`.
6. **Patch Verification Gate (Deterministic Python Node):**
   * Approves and persists the patch + memory embedding when all cryptographic and test checks pass.
   * Loops back to **Patch Engineer** with compacted `stderr` diagnostics if verification fails and `attempt < 3`; otherwise escalates to `NEEDS_HUMAN_REVIEW`.

### 2.3 Data Schema, Persistence & Tool Specifications

#### PostgreSQL 18 Entity-Relationship Diagram

The single PostgreSQL 18 instance unifies relational workflow telemetry (`verification_runs`, `security_findings`), ADK short-term execution state (`adk_sessions`), and `pgvector` long-term memory (`accepted_patch_memory`, `false_positive_fingerprints`). Every domain primary key defaults to PostgreSQL 18's native `uuidv7()` function for monotonic B-tree index locality and zero primary-key page splits.

```mermaid
erDiagram
    VERIFICATION_RUNS ||--o{ SECURITY_FINDINGS : "contains (CASCADE)"
    VERIFICATION_RUNS ||--o{ ADK_SESSIONS : "tracks short-term state"
    SECURITY_FINDINGS ||--o{ ACCEPTED_PATCH_MEMORY : "promotes approved patch (SET NULL)"
    SECURITY_FINDINGS ||--o| FALSE_POSITIVE_FINGERPRINTS : "records verified FP (SET NULL)"

    VERIFICATION_RUNS {
        uuid id PK "default uuidv7()"
        varchar repo_url "NOT NULL (512)"
        varchar commit_sha "NOT NULL (64)"
        varchar status "QUEUED | RUNNING | COMPLETED | FAILED | ESCALATED"
        varchar langfuse_trace_id "OTel trace correlation"
        int total_tokens "default 0"
        int duration_ms "nullable"
        timestamptz created_at "default now()"
    }

    SECURITY_FINDINGS {
        uuid id PK "default uuidv7()"
        uuid run_id FK "-> verification_runs.id (indexed)"
        varchar rule_id "NOT NULL (128)"
        varchar cwe_id "NOT NULL (32, indexed)"
        varchar file_path "NOT NULL (512)"
        int start_line "NOT NULL"
        varchar ast_fingerprint "indexed SHA-256"
        varchar verdict "PENDING | EXPLOITABLE | FALSE_POSITIVE | CONFIRMED_FIXED | NEEDS_HUMAN_REVIEW"
        text poc_script "nullable"
        text verified_diff "nullable"
        varchar regression_risk "low | medium | high"
        int sandbox_iterations "default 0"
        jsonb structured_payload "VerifiedPatchSubmission / ExploitVerdict"
    }

    ACCEPTED_PATCH_MEMORY {
        uuid id PK "default uuidv7()"
        uuid source_finding_id FK "nullable -> security_findings.id"
        varchar repo_id "NOT NULL (256, indexed)"
        varchar cwe_id "NOT NULL (32, indexed)"
        varchar library_stack "e.g. fastapi+sqlalchemy2"
        text diff_summary "NOT NULL"
        text unified_diff "NOT NULL"
        vector embedding "VECTOR(768) HNSW cosine"
        timestamptz created_at "default now()"
    }

    FALSE_POSITIVE_FINGERPRINTS {
        uuid id PK "default uuidv7()"
        uuid source_finding_id FK "nullable -> security_findings.id"
        varchar repo_id "NOT NULL (256, indexed)"
        varchar rule_id "NOT NULL (128)"
        varchar ast_fingerprint UK "UNIQUE NOT NULL (128)"
        text rationale "NOT NULL"
        boolean verified_by_human "default false"
        timestamptz created_at "default now()"
    }

    ADK_SESSIONS {
        uuid id PK "default uuidv7()"
        uuid run_id FK "-> verification_runs.id"
        varchar app_name "patchguard_worker"
        jsonb state_delta "Compacted stderr window & retry counters"
        jsonb events_log "ADK DatabaseSessionService trace"
        timestamptz updated_at "default now()"
    }
```

#### SQLAlchemy 2.0 + UUID v7 ORM Models

All schema definitions and `pgvector` HNSW indexes are versioned via **Alembic** configured with async `asyncpg` migrations.

```python
import uuid
from datetime import datetime
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, Boolean, text, Index
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from pgvector.sqlalchemy import Vector

class Base(DeclarativeBase):
    pass

class VerificationRun(Base):
    __tablename__ = "verification_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    repo_url: Mapped[str] = mapped_column(String(512), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="QUEUED"
    )  # QUEUED | RUNNING | COMPLETED | FAILED | ESCALATED
    langfuse_trace_id: Mapped[str | None] = mapped_column(String(128))
    total_tokens: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )

    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="run")

class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("verification_runs.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    cwe_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    ast_fingerprint: Mapped[str] = mapped_column(String(128), index=True)
    verdict: Mapped[str] = mapped_column(
        String(32), default="PENDING"
    )  # PENDING | EXPLOITABLE | FALSE_POSITIVE | CONFIRMED_FIXED | NEEDS_HUMAN_REVIEW
    poc_script: Mapped[str | None] = mapped_column(Text)
    verified_diff: Mapped[str | None] = mapped_column(Text)
    regression_risk: Mapped[str | None] = mapped_column(String(16))
    sandbox_iterations: Mapped[int] = mapped_column(Integer, default=0)
    structured_payload: Mapped[dict | None] = mapped_column(JSONB)

    run: Mapped["VerificationRun"] = relationship(back_populates="findings")

class AcceptedPatchMemory(Base):
    """Long-Term Memory: vectorized repo conventions & historical security fixes."""
    __tablename__ = "accepted_patch_memory"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    source_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("security_findings.id", ondelete="SET NULL"), index=True
    )
    repo_id: Mapped[str] = mapped_column(String(256), index=True, nullable=False)
    cwe_id: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    library_stack: Mapped[str] = mapped_column(String(128))
    diff_summary: Mapped[str] = mapped_column(Text, nullable=False)
    unified_diff: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(Vector(768), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )

    __table_args__ = (
        Index(
            "ix_patch_memory_embedding_hnsw",
            "embedding",
            postgresql_using="hnsw",
            postgresql_with={"m": 16, "ef_construction": 64},
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
    )

class FalsePositiveFingerprint(Base):
    """Long-Term Memory: deterministic AST signatures for zero-token FP short-circuiting."""
    __tablename__ = "false_positive_fingerprints"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    source_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("security_findings.id", ondelete="SET NULL"), index=True
    )
    repo_id: Mapped[str] = mapped_column(String(256), index=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    ast_fingerprint: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    verified_by_human: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
```

#### MCP Tool Boundaries & Constrained Decoding Schemas

Three isolated MCP servers enforce least-privilege tool boundaries:

* **`repo-mcp` (Stdio / Streamable HTTP, Read-Only):** `read_file`, `search_code`, `get_ast_slice`, `git_blame`. Rejects path traversal (`..`) and binary files outside the checkout root.
* **`sandbox-mcp` (Streamable HTTP, Rootless Container Runner):** `run_poc`, `apply_patch_and_test`. Spawns ephemeral containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--pids-limit=64`, `--memory=512m`, 30s timeout) and computes SHA-256 hashes of `tests/` before and after execution.
* **`sec-rag-mcp` (Streamable HTTP, Read-Only `pgvector`):** `search_cwe_guidance`, `search_repo_patches`.

Critical tool and agent outputs are strictly constrained via JSON Schema 2020-12 / Pydantic v2 (`output_schema`):

```json
{
  "title": "VerifiedPatchSubmission",
  "type": "object",
  "required": [
    "finding_id",
    "cwe_id",
    "exploitability_verdict",
    "target_files",
    "unified_diff",
    "poc_blocked_after_patch",
    "unit_tests_passed",
    "regression_risk",
    "rationale"
  ],
  "properties": {
    "finding_id": { "type": "string", "format": "uuid" },
    "cwe_id": { "type": "string", "pattern": "^CWE-[0-9]+$" },
    "exploitability_verdict": {
      "type": "string",
      "enum": ["CONFIRMED_FIXED", "NEEDS_HUMAN_REVIEW"]
    },
    "target_files": {
      "type": "array",
      "items": { "type": "string" },
      "minItems": 1,
      "maxItems": 3
    },
    "unified_diff": { "type": "string", "minLength": 10 },
    "poc_blocked_after_patch": { "type": "boolean" },
    "unit_tests_passed": { "type": "boolean" },
    "regression_risk": { "type": "string", "enum": ["low", "medium", "high"] },
    "rationale": { "type": "string" }
  },
  "additionalProperties": false
}
```

### 2.4 API, RabbitMQ & Frontend Workbench Contracts

#### End-to-End Request, Messaging & Tracing Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Security Analyst (UI)
    participant API as FastAPI Gateway
    participant PG as PostgreSQL 18
    participant RMQ as RabbitMQ Broker
    participant ADK as ADK 2.x Worker
    participant MCP as sandbox-mcp (DinD)
    participant LF as LangFuse (OTel)

    Analyst->>API: POST /api/v1/runs (SARIF + repo_url + commit_sha)
    API->>PG: INSERT verification_runs & security_findings (UUID v7)
    PG-->>API: run_id = 019ac2f4-7b2a-7c10-...
    API->>RMQ: Publish to verification.jobs (headers: traceparent)
    API-->>Analyst: 202 Accepted { run_id, ws_url }

    Analyst->>API: Connect WS /ws/runs/{run_id}
    RMQ->>ADK: Deliver job (prefetch=1, extract traceparent)
    ADK->>RMQ: Publish event run.{run_id}.agent.started
    RMQ->>API: Forward event
    API-->>Analyst: WS frame: { type: "agent.started", node: "exploit_verifier" }

    ADK->>MCP: JSON-RPC apply_patch_and_test (_meta.traceparent)
    MCP-->>ADK: { applied: true, poc_blocked: true, tests_passed: true, test_hash_ok: true }
    ADK->>PG: UPDATE security_findings (verdict=CONFIRMED_FIXED, diff)
    ADK->>RMQ: Publish event run.{run_id}.patch.verified
    API-->>Analyst: WS frame: { type: "patch.verified", finding_id, diff }

    API--)LF: Export HTTP Span
    ADK--)LF: Export ADK Workflow & LLM Token Spans
    MCP--)LF: Export Container Exec Child Span
```

#### FastAPI REST & WebSocket Endpoints

| Method & Path | Purpose | Request / Response Highlights |
| :--- | :--- | :--- |
| `POST /api/v1/runs` | Submit SARIF file + Git repo/SHA | Returns `202 Accepted` with UUID v7 `run_id` and `ws_url`. |
| `GET /api/v1/runs` | Paginated run history | Cursor-paginated using monotonic UUID v7 timestamps. |
| `GET /api/v1/runs/{run_id}` | Run summary + findings + trace link | Includes LangFuse trace URL, token totals, and per-finding verdicts. |
| `POST /api/v1/findings/{id}/approve` | Analyst approval of patch or FP | Writes approved patch/FP into PostgreSQL 18 Long-Term Memory. |
| `GET /api/v1/benchmarks/summary` | Ablation & KPI telemetry | Returns Verified Fix Rate, FP Filter F1, avg iterations, and latency. |
| `WS /ws/runs/{run_id}` | Live agent execution stream | Pushes node transitions, tool calls, sandbox logs, and diff previews. |

#### Detailed API Request & Response Payloads

##### 1. `POST /api/v1/runs` — Submit a SAST Verification Run

**Request (`application/json`):**

```json
{
  "repo_url": "https://github.com/org/vulnerable-fastapi-shop.git",
  "commit_sha": "8f3a19c2e4b90d11c8a0f32e7d9a1b2c4e6f8012",
  "config": {
    "max_patch_retries": 3,
    "enable_long_term_memory": true,
    "model_profile": "balanced"
  },
  "sarif_payload": {
    "version": "2.1.0",
    "runs": [
      {
        "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
        "results": [
          {
            "ruleId": "python.sqlalchemy.security.audit.formatted-sql-query",
            "message": { "text": "Detected possible formatted SQL query with user input." },
            "properties": { "cwe": ["CWE-89"] },
            "locations": [
              {
                "physicalLocation": {
                  "artifactLocation": { "uri": "app/routes/orders.py" },
                  "region": { "startLine": 47, "endLine": 52 }
                }
              }
            ]
          }
        ]
      }
    ]
  }
}
```

**Response (`202 Accepted`):**

```json
{
  "run_id": "019ac2f4-7b2a-7c10-9e41-2d8b41a03f12",
  "status": "QUEUED",
  "findings_enqueued": 1,
  "ws_url": "ws://localhost:8000/ws/runs/019ac2f4-7b2a-7c10-9e41-2d8b41a03f12",
  "langfuse_trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "created_at": "2026-11-26T09:42:11.402Z"
}
```

##### 2. `GET /api/v1/runs/{run_id}` — Fetch Run Details & Verified Findings

**Response (`200 OK`):**

```json
{
  "run_id": "019ac2f4-7b2a-7c10-9e41-2d8b41a03f12",
  "repo_url": "https://github.com/org/vulnerable-fastapi-shop.git",
  "commit_sha": "8f3a19c2e4b90d11c8a0f32e7d9a1b2c4e6f8012",
  "status": "COMPLETED",
  "duration_ms": 24810,
  "total_tokens": 11420,
  "langfuse_trace_url": "http://localhost:3001/trace/4bf92f3577b34da6a3ce929d0e0e4736",
  "created_at": "2026-11-26T09:42:11.402Z",
  "findings": [
    {
      "finding_id": "019ac2f4-7b31-7a80-b122-9f4e10c7a554",
      "rule_id": "python.sqlalchemy.security.audit.formatted-sql-query",
      "cwe_id": "CWE-89",
      "file_path": "app/routes/orders.py",
      "start_line": 47,
      "verdict": "CONFIRMED_FIXED",
      "regression_risk": "low",
      "sandbox_iterations": 1,
      "memory_hits": [
        {
          "memory_id": "019a91c0-3310-7001-a219-88f10a4122bc",
          "similarity": 0.91,
          "summary": "Use SQLAlchemy text() with bound parameters instead of f-strings"
        }
      ],
      "poc_script": "def test_sqli_orders(client):\n    resp = client.get(\"/orders?status=' OR '1'='1\")\n    assert len(resp.json()) == 0\n",
      "verified_diff": "--- a/app/routes/orders.py\n+++ b/app/routes/orders.py\n@@ -46,4 +46,4 @@\n-    query = text(f\"SELECT * FROM orders WHERE status = '{status}'\")\n-    rows = await session.execute(query)\n+    query = text(\"SELECT * FROM orders WHERE status = :status\")\n+    rows = await session.execute(query, {\"status\": status})\n",
      "structured_payload": {
        "finding_id": "019ac2f4-7b31-7a80-b122-9f4e10c7a554",
        "cwe_id": "CWE-89",
        "exploitability_verdict": "CONFIRMED_FIXED",
        "target_files": ["app/routes/orders.py"],
        "poc_blocked_after_patch": true,
        "unit_tests_passed": true,
        "regression_risk": "low",
        "rationale": "Replaced interpolated f-string SQL with bound :status parameter matching repository SQLAlchemy 2.0 conventions."
      }
    }
  ]
}
```

##### 3. `POST /api/v1/findings/{finding_id}/approve` — Human Approval & Long-Term Memory Commit

**Request (`application/json`):**

```json
{
  "decision": "APPROVE_PATCH",
  "reviewer": "cahya.wirawan",
  "commit_to_memory": true,
  "library_stack": "fastapi+sqlalchemy2",
  "notes": "Clean bound-parameter fix; keep as convention for future CWE-89 alerts."
}
```

**Response (`200 OK`):**

```json
{
  "finding_id": "019ac2f4-7b31-7a80-b122-9f4e10c7a554",
  "approval_status": "APPROVED",
  "memory_record_id": "019ac2f8-10b4-7d22-8f11-c4a9b103e771",
  "memory_table": "accepted_patch_memory",
  "embedding_dimensions": 768
}
```

##### 4. `GET /api/v1/benchmarks/summary` — Ablation & Evaluation Telemetry

**Response (`200 OK`):**

```json
{
  "dataset_name": "owasp-cve-50-v1",
  "last_evaluated_at": "2026-11-26T08:15:00Z",
  "experiments": [
    {
      "variant": "single_agent_baseline",
      "verified_fix_rate": 0.64,
      "fp_filter_f1": 0.71,
      "schema_parse_error_rate": 0.14,
      "avg_sandbox_iterations": 2.4,
      "avg_latency_ms": 31200,
      "avg_tokens_per_finding": 18900
    },
    {
      "variant": "adk_multi_agent_cold_memory",
      "verified_fix_rate": 0.84,
      "fp_filter_f1": 0.88,
      "schema_parse_error_rate": 0.0,
      "avg_sandbox_iterations": 1.6,
      "avg_latency_ms": 25400,
      "avg_tokens_per_finding": 12650
    },
    {
      "variant": "adk_multi_agent_warm_memory",
      "verified_fix_rate": 0.90,
      "fp_filter_f1": 0.93,
      "schema_parse_error_rate": 0.0,
      "avg_sandbox_iterations": 1.1,
      "avg_latency_ms": 17850,
      "avg_tokens_per_finding": 9410
    }
  ]
}
```

##### 5. `WS /ws/runs/{run_id}` — Live Agent Execution Stream Frames

Each frame pushed to the frontend follows a discriminated union envelope:

```json
{
  "event_id": "019ac2f4-9c12-7e01-a440-10bc77a9e201",
  "run_id": "019ac2f4-7b2a-7c10-9e41-2d8b41a03f12",
  "finding_id": "019ac2f4-7b31-7a80-b122-9f4e10c7a554",
  "timestamp": "2026-11-26T09:42:23.118Z",
  "type": "sandbox.output",
  "node": "patch_engineer",
  "payload": {
    "attempt": 1,
    "tool": "sandbox-mcp:apply_patch_and_test",
    "poc_exit_code_before": 1,
    "poc_exit_code_after": 0,
    "unit_tests_passed": true,
    "tests_dir_hash_verified": true,
    "stdout_tail": "34 passed in 1.42s"
  }
}
```

#### RabbitMQ Topology & Message Contract (`aio-pika` / `FastStream`)

* **Work Queue (`appsec.jobs` Direct Exchange $\rightarrow$ `verification.jobs` Quorum Queue):**
  * Configured with manual `ack`/`nack`, `prefetch_count=1` per worker to prevent sandbox starvation, and automatic dead-lettering to `appsec.dlx` $\rightarrow$ `verification.dlq` after 3 broker-level crashes.
  * **AMQP Message Payload & Headers:**

```json
{
  "amqp_headers": {
    "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "x-attempt": 1
  },
  "body": {
    "run_id": "019ac2f4-7b2a-7c10-9e41-2d8b41a03f12",
    "finding_ids": ["019ac2f4-7b31-7a80-b122-9f4e10c7a554"],
    "repo_url": "https://github.com/org/vulnerable-fastapi-shop.git",
    "commit_sha": "8f3a19c2e4b90d11c8a0f32e7d9a1b2c4e6f8012",
    "enable_long_term_memory": true
  }
}
```

* **Live Telemetry Bus (`appsec.events` Topic Exchange):**
  * ADK Workers publish lightweight events to routing key `run.<run_id>.<stage>` (`agent.started`, `tool.called`, `sandbox.output`, `patch.verified`).
  * FastAPI subscribes to `run.<run_id>.*` and forwards frames over WebSockets to connected browsers.

#### Frontend Architecture & UI/UX Design (Vite + Tailwind CSS + `shadcn/ui`)

The frontend is engineered as a calm, high-contrast security engineering workbench inspired by modern developer tools (Linear/Vercel aesthetic) with full dark-studio default and light-mode toggle:

* **Core Stack:** Vite 6, React 19, TypeScript, Tailwind CSS v4, `shadcn/ui` (Radix primitives), `lucide-react`, TanStack Query v5 (REST cache), Zustand (WebSocket stream state), `@xyflow/react` (live interactive ADK agent graph), `@git-diff-view/react` (side-by-side unified diff inspector), and Recharts (ablation & latency charts).
* **Typography & Palette:** `Inter` for interface chrome and `JetBrains Mono` for SARIF traces, PoC scripts, terminal output, and unified diffs; neutral slate surfaces (`#0B0E14` / `#111622`) paired with restrained semantic accents (emerald for confirmed fixes, amber for escalations, crimson for verified exploits, indigo for active agent spans).
* **Primary Views:**
  1. **Command Overview & SARIF Dropzone:** Drag-and-drop SARIF upload, repo/branch picker, active queue depth, and headline security KPIs (Verified Fix Rate, False Positives Eliminated, Mean Time to Patch).
  2. **Live Agent Execution Canvas:** Split-pane workspace combining an interactive `@xyflow/react` DAG (highlighting active ADK nodes, retry counts, and token badges in real time) with a collapsible terminal drawer showing live sanitized `sandbox-mcp` output.
  3. **Finding & Patch Review Drawer:** Displays taint dataflow trace, reproducible PoC script + exit status before/after, side-by-side syntax-highlighted diff, regression risk badge, and one-click **Approve & Commit to Memory** or **Reject** actions.
  4. **Observability & Benchmark Lab:** Embedded Recharts comparisons of ablation runs (Single-Agent vs. Multi-Agent, Cold vs. Warm Memory, Free-Text vs. Constrained Decoding) with deep links directly to the corresponding LangFuse waterfall trace.

---

## 3. Cross-Cutting Concerns & Non-Functional Requirements

### 3.1 Error Handling & Dynamic Recovery

* **Bounded Patch Retries:** Compiler errors, failed unit tests, or unblocked PoCs do not crash the job; the deterministic verification gate feeds truncated `stderr` back into **Patch Engineer** up to `max_attempts = 3`, after which the finding cleanly transitions to `NEEDS_HUMAN_REVIEW`.
* **Sandbox Timeouts & OOM:** `sandbox-mcp` enforces a hard 30-second wall-clock kill and returns a structured `{ "status": "TIMEOUT", "stderr_tail": "..." }` observation so agents can fix infinite loops in PoCs or patches rather than hanging workers.
* **Broker Resilience:** RabbitMQ uses durable quorum queues, persistent delivery mode (`delivery_mode=2`), and dead-letter queues (`verification.dlq`) for unparseable SARIF payloads.

### 3.2 Hybrid Memory & Context Optimization

* **Short-Term Memory:** Backed by Google ADK's `DatabaseSessionService` pointed at PostgreSQL 18 (`adk_sessions` table). A custom sliding-window callback retains full sandbox logs in PostgreSQL artifacts while keeping only the last 2–3 truncated `stderr` blocks ($\le 1{,}500$ chars each) inside active LLM prompts.
* **Long-Term Memory:** A custom `PgVectorMemoryService(BaseMemoryService)` indexes approved patches via HNSW cosine search (`accepted_patch_memory`) and stores confirmed false-positive signatures (`false_positive_fingerprints`). Returning scans automatically reuse repository-specific sanitization helpers and bypass previously vetted false positives at zero token cost.

### 3.3 Security, Sandboxing & Prompt-Injection Defense

Because untrusted source repositories are adversarial by nature, defense-in-depth is enforced at four boundaries:

* **Indirect Prompt-Injection Isolation:** An ADK `after_tool_callback` wraps all source snippets and sandbox outputs in `<untrusted_code>` / `<sandbox_output>` delimiters and strips control directives before re-entering model context.
* **Deterministic Policy Guardrails:** ADK's `before_tool_callback` inspects every `VerifiedPatchSubmission` and rejects modifications to protected paths (`tests/`, `.github/`, `Dockerfile`, lockfiles) or submissions where `poc_blocked_after_patch` or `unit_tests_passed` is `false`.
* **Immutable Test Suite Verification:** `sandbox-mcp` computes a SHA-256 Merkle hash over the repository's test directory before applying any patch and verifies hash equality afterward, neutralizing reward-hacking attempts where an agent deletes failing tests.
* **Hardened Execution Isolation:** Target containers run rootless with `--network=none`, `--read-only` root filesystem (writable `/tmp` tmpfs only), `--cap-drop=ALL`, strict CPU/memory/PID quotas, and zero mounted host secrets or API keys.

### 3.4 Observability & OpenTelemetry Tracing

* **Automatic ADK Instrumentation:** Workers initialize `GoogleADKInstrumentor().instrument()` (`openinference-instrumentation-google-adk`) exporting OTLP spans directly to self-hosted **LangFuse**.
* **End-to-End Distributed Trace Propagation:** FastAPI extracts/starts a W3C `traceparent` span on `POST /api/v1/runs`, injects it into RabbitMQ AMQP message headers, restores it in the ADK Worker, and propagates it inside MCP JSON-RPC `_meta` fields (`traceparent`, `tracestate`). Each run yields one unbroken waterfall trace spanning HTTP ingestion, queue wait time, LLM reasoning tokens, `pgvector` retrieval latency, and container execution duration.

---

## 4. Alternative Approaches Considered

| Decision Area | Alternatives Considered | Trade-Offs | Selected Approach |
| :--- | :--- | :--- | :--- |
| **Agent Orchestration** | Monolithic single ReAct agent vs. CrewAI vs. **Google ADK 2.x Graph Workflow** | Single agent conflates read/write privileges and wastes tokens on deterministic routing; ADK 2.x mixes zero-token Python gates with native MCP and `output_schema`. | **Google ADK 2.x Graph Workflow** |
| **Async Job Execution** | FastAPI `BackgroundTasks` vs. Celery/Redis vs. **RabbitMQ (`aio-pika` / `FastStream`)** | `BackgroundTasks` loses jobs on restart and blocks API pods; RabbitMQ provides durable quorum queues, DLQs, and topic pub/sub for WebSockets in one broker. | **RabbitMQ** |
| **Memory Storage** | Separate Postgres + Qdrant/Pinecone vs. **PostgreSQL 18 + `pgvector`** | Dual databases complicate transactional consistency and backups; PostgreSQL 18 delivers native `uuidv7()`, HNSW vector indexing, JSONB, and ADK session state in one engine. | **PostgreSQL 18 + `pgvector`** |
| **Sandbox Execution** | Python `exec()` / subprocess vs. **Rootless Docker/Podman via `sandbox-mcp`** | Subprocess execution exposes host filesystem, secrets, and network to malicious PoCs; `sandbox-mcp` guarantees kernel-level namespace and network isolation. | **Isolated `sandbox-mcp` Containers** |

---

## 5. Containerization, Deployment & Rollout Plan

### 5.1 Dockerfiles & Docker Compose Architecture

#### Backend Multi-Stage `Dockerfile` (`backend/Dockerfile`)

Shared image for both the FastAPI Gateway and the ADK Worker (differentiated by entrypoint command), using `uv` for deterministic lockfile builds and running as a non-root user:

```dockerfile
# Stage 1: Dependency builder
FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Stage 2: Runtime image
FROM python:3.12-slim AS runtime
RUN groupadd -r appuser && useradd -r -g appuser appuser
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY alembic.ini ./
COPY alembic ./alembic
COPY src ./src
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
USER appuser
EXPOSE 8000
CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

#### Frontend Multi-Stage `Dockerfile` (`frontend/Dockerfile`)

Compiles the Vite + Tailwind CSS + `shadcn/ui` bundle and serves static assets via hardened Nginx with WebSocket proxy support:

```dockerfile
# Stage 1: Build Vite bundle
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY . .
RUN pnpm run build

# Stage 2: Serve via Nginx
FROM nginx:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 80
```

#### Production-Ready `docker-compose.yml`

```yaml
services:
  postgres:
    image: pgvector/pgvector:pg18
    environment:
      POSTGRES_USER: ${POSTGRES_USER:-patchguard}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-changeme}
      POSTGRES_DB: ${POSTGRES_DB:-patchguard}
    volumes:
      - pg_data:/var/lib/postgresql
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-patchguard}"]
      interval: 5s
      timeout: 5s
      retries: 10
    networks: [internal]

  rabbitmq:
    image: rabbitmq:4.0-management-alpine
    environment:
      RABBITMQ_DEFAULT_USER: ${RABBITMQ_USER:-patchguard}
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASS:-changeme}
    ports:
      - "15672:15672" # Management UI (dev only)
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "-q", "ping"]
      interval: 10s
      timeout: 5s
      retries: 10
    networks: [internal]

  migrations:
    build: ./backend
    command: ["alembic", "upgrade", "head"]
    env_file: .env
    depends_on:
      postgres: { condition: service_healthy }
    networks: [internal]

  api:
    build: ./backend
    command: ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
    env_file: .env
    ports:
      - "8000:8000"
    depends_on:
      migrations: { condition: service_completed_successfully }
      rabbitmq: { condition: service_healthy }
    networks: [internal, edge]

  adk-worker:
    build: ./backend
    command: ["python", "-m", "src.worker.consumer"]
    env_file: .env
    depends_on:
      migrations: { condition: service_completed_successfully }
      rabbitmq: { condition: service_healthy }
      sandbox-mcp: { condition: service_started }
      sec-rag-mcp: { condition: service_started }
    networks: [internal]

  sec-rag-mcp:
    build: ./mcp-servers/sec-rag
    env_file: .env
    depends_on:
      postgres: { condition: service_healthy }
    networks: [internal]

  sandbox-mcp:
    build: ./mcp-servers/sandbox
    env_file: .env
    environment:
      SANDBOX_CONTAINER_NETWORK: "none"
      SANDBOX_TIMEOUT_SECONDS: "30"
    # Connects to a dedicated rootless Docker/Podman socket proxy rather than raw host Docker
    depends_on:
      docker-dind: { condition: service_started }
    networks: [internal, sandbox_ctrl]

  docker-dind:
    image: docker:27-dind-rootless
    privileged: true
    networks: [sandbox_ctrl]

  frontend:
    build: ./frontend
    ports:
      - "3000:80"
    depends_on:
      - api
    networks: [edge]

  # Self-hosted LangFuse v3 observability stack (simplified reference)
  langfuse-web:
    image: langfuse/langfuse:3
    ports:
      - "3001:3000"
    environment:
      DATABASE_URL: postgresql://${POSTGRES_USER:-patchguard}:${POSTGRES_PASSWORD:-changeme}@postgres:5432/langfuse
      NEXTAUTH_SECRET: ${LANGFUSE_NEXTAUTH_SECRET}
      SALT: ${LANGFUSE_SALT}
      ENCRYPTION_KEY: ${LANGFUSE_ENCRYPTION_KEY}
      CLICKHOUSE_URL: http://clickhouse:8123
      REDIS_HOST: langfuse-redis
    depends_on:
      postgres: { condition: service_healthy }
      clickhouse: { condition: service_started }
      langfuse-redis: { condition: service_started }
    networks: [internal, edge]

  clickhouse:
    image: clickhouse/clickhouse-server:24.8-alpine
    volumes: [ch_data:/var/lib/clickhouse]
    networks: [internal]

  langfuse-redis:
    image: redis:7-alpine
    networks: [internal]

volumes:
  pg_data:
  ch_data:

networks:
  edge:
  internal:
    internal: true
  sandbox_ctrl:
    internal: true
```

### 5.2 Testing & Benchmarking Strategy

* **Unit & Contract Tests (`pytest` + `pytest-asyncio`):** Validate Alembic migrations against ephemeral PostgreSQL 18 containers, verify Pydantic constrained-decoding rejection on malformed diffs, and test `before_tool_callback` blocks against protected test paths and prompt-injection payloads.
* **End-to-End Pipeline Evaluation (`adk eval`):** Run a curated benchmark suite of 50 labeled SAST findings drawn from intentionally vulnerable repositories (**OWASP WebGoat**, **OWASP Juice Shop**, and seeded Python/FastAPI CVEs mixed with 20 realistic false-positive traps).
* **Controlled Ablation Matrix (Logged in LangFuse):**

| Ablation Experiment | Metrics Captured | Target Acceptance Criteria |
| :--- | :--- | :--- |
| **1. Monolithic Single Agent vs. 4-Agent ADK Graph** | Verified Fix Rate, FP Filter F1, Token Cost, Latency | $\ge 15\%$ higher Verified Fix Rate and $\ge 0.85$ FP Filter F1 |
| **2. Cold vs. Warm `pgvector` Long-Term Memory** | Avg Patch Iterations, Repeat FP Latency (ms), Convention Match | $\ge 30\%$ fewer retry loops; `< 50 ms` on cached FP re-runs |
| **3. Free-Text vs. Constrained Decoding + Guardrails** | Diff Parse Failure Rate, Unauthorized Test Edit Attempts | `0%` schema parse failures and `0%` test-file tampering |

### 5.3 Phased Rollout Plan

1. **Phase 1 — Foundation & Persistence (Week 1):** Bootstrap PostgreSQL 18 (`uuidv7()`, `pgvector`), SQLAlchemy 2.0 models, Alembic migrations, FastAPI skeleton, and RabbitMQ work/event queues in Docker Compose.
2. **Phase 2 — MCP Servers & ADK Core (Week 2):** Implement `repo-mcp`, `sec-rag-mcp`, and hardened `sandbox-mcp` (`docker-dind-rootless`); wire the 4-agent Google ADK 2.x graph, constrained schemas, and LangFuse OpenTelemetry instrumentation.
3. **Phase 3 — Workbench UI & Real-Time Streaming (Week 3):** Build the Vite + Tailwind CSS + `shadcn/ui` frontend with WebSocket live DAG streaming, side-by-side diff approval, and Long-Term Memory feedback loop.
4. **Phase 4 — Evaluation, Red-Teaming & Benchmark Report (Week 4):** Execute the 50-case OWASP/CVE benchmark suite, run prompt-injection red-team tests, export LangFuse ablation tables, and finalize presentation demos.
