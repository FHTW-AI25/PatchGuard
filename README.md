# PatchGuard

Automated AppSec vulnerability verification and patching system.

PatchGuard takes static-analysis (SAST) alerts in SARIF format, checks whether each one is actually exploitable by running a proof-of-concept in an isolated sandbox, and generates a regression-tested patch for the real ones. Patches are never merged automatically; an analyst reviews and approves each one.

> **Status:** design phase. This repository currently contains the design document only — no implementation yet. See [docs/TDD.md](docs/TDD.md).

## Why

SAST scanners such as Semgrep, CodeQL, and Bandit report many false positives because they lack runtime context. Handing triage and patching to a single LLM adds its own risks: hallucinated verdicts, malformed diffs, deleted tests, and prompt injection from untrusted repository files. PatchGuard addresses both by proving exploitability before patching and by keeping every accept/reject decision in deterministic code.

## How it works

1. **Intake** — parse the SARIF finding and fingerprint it. Known false positives exit immediately at zero token cost.
2. **Discovery** — two agents run in parallel: one traces the taint path through the code, the other retrieves CWE guidance and previously accepted patches for the repository.
3. **Exploit verification** — an agent writes a proof-of-concept and runs it in the sandbox. Unexploitable findings are recorded as false positives.
4. **Patch synthesis** — an agent writes a minimal diff and tests it in the sandbox.
5. **Verification gate** — the patch is accepted only if the proof-of-concept is now blocked, existing tests pass, and the `tests/` directory is unchanged. Failures retry up to three times, then escalate to human review.

## Architecture

| Component | Technology |
| :--- | :--- |
| Agent orchestration | Google ADK 2.x graph workflow |
| Tools | Three least-privilege MCP servers: `repo-mcp` (read-only code access), `sec-rag-mcp` (CWE and patch retrieval), `sandbox-mcp` (isolated execution) |
| API | FastAPI (REST + WebSocket) |
| Job queue and events | RabbitMQ |
| Storage and memory | PostgreSQL 18 + `pgvector`, SQLAlchemy 2.0, Alembic |
| Sandbox | Rootless Docker-in-Docker, network-disabled ephemeral containers |
| Observability | OpenTelemetry → self-hosted LangFuse |
| Frontend | Vite, React 19, TypeScript, Tailwind CSS, `shadcn/ui` |
| Deployment | Docker Compose (single host) |

## Documentation

- [Technical Design Document](docs/TDD.md) — architecture, data model, API contracts, security model, and rollout plan.
- [Changelog](CHANGELOG.md) — release history. The project follows [Semantic Versioning](https://semver.org/).

## License

[MIT](LICENSE)
