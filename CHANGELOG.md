# Changelog

All notable changes to PatchGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The versioning policy is described in [docs/TDD.md §5.4](docs/TDD.md).

## [Unreleased]

## [0.2.0] - 2026-11-26

### Added

- Authentication design (TDD §3.5): Google OAuth 2.0 / OpenID Connect sign-in for production and a simple shared-credential login for development, both issuing the same session cookie.
- `users` table, `verification_runs.created_by`, and `security_findings.reviewed_by` in the data model.
- Auth endpoints (`/api/v1/auth/*`) and `GET /api/v1/version`.
- `ExploitVerdict` schema definition.
- Semantic Versioning and changelog policy (TDD §5.4) and this changelog.
- `CLAUDE.md` guidance file and an expanded `README.md`.

### Changed

- `INCONCLUSIVE` exploit verdicts now route to `NEEDS_HUMAN_REVIEW` instead of being recorded as false positives.
- The patch verification gate decides on the sandbox tool result rather than on fields reported by the model.
- The approve endpoint takes the reviewer from the authenticated session; the `reviewer` request field is removed.
- LangFuse reference deployment now includes the worker, blob storage, and a dedicated database.

### Fixed

- RabbitMQ event binding uses `run.<run_id>.#`; the previous `*` pattern did not match multi-word stage names.
- The ADK worker gains an outbound network so it can reach the LLM provider and clone repositories.
- The RabbitMQ management port is reachable in development (it was published from an internal-only network).
- Dead-letter queue description no longer claims to handle unparseable SARIF, which the API rejects before enqueueing.

## [0.1.0] - 2026-11-26

### Added

- Initial Technical Design Document (`docs/TDD.md`).
