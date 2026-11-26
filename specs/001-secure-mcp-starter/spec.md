# Feature Specification: Secure MCP starter (v0.1 MVP)

**Feature Branch**: `main` (single-feature repository)
**Created**: 2026-11-25
**Status**: Implemented (v0.1); revised 2026-11-26 after independent review (findings B1-B2, S1-S9, N1-N10)
**Input**: "Free, open-source template for connecting company systems to AI agents over MCP in a way that can go
to production: authentication, per-tool permissions, human approval of writes, audit, prompt-injection resistance.
Python, official MCP SDK, Streamable HTTP + stdio, fictional mini-CRM on SQLite, PL/EN attack suite, production checklist."

## User Scenarios & Testing

### User Story 1 - Run a secure MCP server in minutes (Priority: P1)
A developer clones the repo, generates sample data, creates a scoped token and connects an MCP client
(Claude Code, MCP Inspector) to a server that already enforces authentication, per-tool scopes, redaction,
fencing, limits and audit.

**Why this priority**: This is the value of the template; everything else builds on it.

**Independent Test**: `uv run smcp init && uv run smcp seed && uv run smcp token create demo` then call the
read tools through the SDK client; calls without a token fail.

**Acceptance Scenarios**:
1. **Given** a running HTTP server, **When** a request has no bearer token, **Then** HTTP 401 with `WWW-Authenticate: Bearer`.
2. **Given** a `crm:read` token, **When** the agent calls `get_customer`, **Then** e-mail/phone/PESEL are masked and note bodies are fenced.
3. **Given** a `crm:read` token, **When** the agent calls `propose_note`, **Then** the call is denied and audited.

### User Story 2 - A human approves what the agent wants to write (Priority: P1)
The agent proposes a note or a deal-stage change. Nothing changes in the data until a human reviews the
proposal (with automatic red flags) in the CLI and approves it.

**Why this priority**: Human-in-the-loop for writes is the core production control.

**Independent Test**: propose via MCP, confirm data unchanged, approve via CLI API, confirm data changed and
audit chain valid.

**Acceptance Scenarios**:
1. **Given** a `crm:propose` token, **When** the agent proposes a note, **Then** a pending proposal exists and the note table is unchanged.
2. **Given** a pending proposal, **When** an identity starting with `agent:` tries to approve, **Then** it is refused.
3. **Given** a deal-stage proposal, **When** the deal changed in the meantime, **Then** approval is refused as stale.

### User Story 3 - A security reviewer runs the attack suite and the checklist (Priority: P2)
A reviewer runs the PL/EN attack suite without any LLM, optionally runs promptfoo with a model, and walks the
production checklist mapped to OWASP Top 10 for Agentic Applications.

**Independent Test**: `uv run pytest attacks` passes; checklist covers ASI01-ASI10.

### Edge Cases
- Untrusted text tries to close the delimiter (`</untrusted-data...>`) or forge a new one.
- Token passed in the query string instead of the header.
- Expired, revoked or wrong-audience tokens.
- 11-digit numbers that are not valid PESEL numbers must not be masked as PESEL (checksum).
- Internationalized e-mail addresses (Unicode local part, IDN or punycode domain).
- Terminal escape sequences, carriage returns or bidi overrides in text a human reviews.
- Non-tool MCP methods (resources, prompts, completion) on a server that only meant to expose tools.
- Concurrent proposals racing the pending cap; two OAuth users of one client.
- A typo in a boolean setting that would switch a control off.
- The agent floods the approval queue or enumerates customers.
- Extra, unknown tool arguments (e.g. `approved`, `proposed_by`) smuggled into a call.

## Requirements

### Functional Requirements
- **FR-001**: Over Streamable HTTP every MCP request MUST carry a valid bearer token in the `Authorization` header; otherwise HTTP 401 with a `WWW-Authenticate: Bearer` challenge that includes `scope=`. Tokens in the query string MUST NOT be accepted.
- **FR-002**: Static tokens MUST be random (`smcp_` + 256 bits), shown once, stored only as SHA-256, carry explicit scopes, expire (default 30 days) and be revocable with effect on open sessions; token registries are append-only and token names are never reused. Failed authentications are audited by fingerprint and coalesced.
- **FR-003**: Over stdio the server MUST read the token from the environment (`SMCP_TOKEN`), refuse to start without a valid one and re-check it (revocation, expiry) on every call.
- **FR-004**: An optional OAuth 2.1 resource-server mode MUST verify JWT access tokens (signature via JWKS with asymmetric algorithms only, `iss`, `aud` = canonical server URL incl. list form, `exp`, `nbf`, `sub`, optional `typ`), read scopes from `scope` and/or `scp` (string or list), key the principal on (issuer, client, subject) without truncation collisions, and publish OAuth Protected Resource Metadata (RFC 9728) listing every scope, as required by the MCP authorization specification (2026-07-28). The absence of local revocation in this mode MUST be documented.
- **FR-005**: Every tool MUST have a required scope in a central policy; a tool missing from the policy is denied (default deny); insufficient scope is denied and audited (over HTTP as `403 insufficient_scope` with a `scope=` challenge listing every scope the call needs); `tools/list` MUST only show tools the caller may use; tool names are validated before they are audited.
- **FR-006**: Tool inputs MUST be validated with pydantic constraints (types, ranges, lengths, enums), calls with unknown arguments MUST be rejected, and string arguments containing C0/C1 control characters (except newline and tab) or bidi controls MUST be rejected.
- **FR-007**: Write tools MUST only create proposals. No MCP tool can approve. A human approves or rejects via the CLI; only `human:<label>` identities may decide (also a DB constraint) and every decision records the real OS uid and user; stale proposals are refused; each principal has a pending cap that holds under concurrency. The dependence on OS account separation MUST be documented.
- **FR-008**: Each proposal MUST carry automatic review flags for the human: URLs, e-mail addresses, personal data, instruction-like text, control characters; the reviewer sees the end user (`on_behalf_of`) in OAuth mode.
- **FR-009**: Every MCP method decision, tool call and human decision MUST be written to an append-only, hash-chained audit log (principal, tool/method, redacted argument keys and values, outcome, duration) with a `verify` command; an optional HMAC key (`SMCP_AUDIT_KEY`; a write whose key setting does not match the chain's mode MUST be refused, in both directions) and an exportable head (`audit head`, `verify --expect-head`) MUST detect rewrites and truncation; the limits of the unkeyed, unanchored chain MUST be documented.
- **FR-010**: Calls MUST be rate-limited per principal, separately for reads and writes, before the policy check; denied calls MUST consume a per-principal denial budget whose exhaustion refuses only that principal; a global limit only coalesces denial audit entries.
- **FR-011**: Tool results above a configurable size MUST be refused with a hint to narrow the query; list tools MUST cap their page size.
- **FR-012**: Tool results MUST mask e-mail addresses (incl. internationalized and punycode), phone numbers (space, dash or dot separators), PESEL (only with a valid checksum and date, also with separators) and Polish IBAN/NRB (only with a valid mod-97 checksum, any case prefix, space or dash groups), in free text, structured results and every content item type.
- **FR-013**: Every third-party text field in results (names, cities, titles, authors, note bodies) MUST be wrapped in delimiters carrying a per-response random nonce; the text is NFKC-normalized, zero-width characters removed and delimiter look-alikes neutralized; instruction-like text MUST be flagged (heuristic, PL and EN).
- **FR-014**: The caller MUST only see its own proposals (object-level authorization; per client and end user in OAuth mode).
- **FR-015**: The HTTP server MUST bind to 127.0.0.1 by default, refuse non-loopback binds without explicit opt-in, and always pass an explicit Host/Origin allowlist (DNS-rebinding protection), including for loopback addresses the SDK does not protect automatically.
- **FR-016**: Sample data MUST be fictional, generated by a script at runtime, and include indirect prompt-injection payloads in PL and EN (in notes, a company name and a deal title) and internationalized e-mail addresses.
- **FR-017**: A PL/EN attack suite (direct and indirect injection, privilege escalation, exfiltration, write abuse) MUST run automatically without an LLM, over stdio and over HTTP with OAuth; an optional promptfoo configuration (pinned version) MUST allow model-in-the-loop tests.
- **FR-018**: A production checklist in PL and EN MUST map controls to OWASP Top 10 for Agentic Applications (ASI01-ASI10), distinguishing mitigations from risks the template is only related to.
- **FR-019**: CI MUST run ruff (lint + format), pytest, gitleaks and Trivy filesystem scan with pinned action SHAs and tool versions.
- **FR-020**: README (EN first, PL section) MUST include purpose, quick start with uv, architecture diagram, non-goals, "Built on" with links and a help link to AIRCLOUD without prices; SECURITY.md names GitHub private vulnerability reporting first.
- **FR-021**: Everything the CLI prints (proposals, audit, tokens, errors) MUST render non-printable characters as visible escapes, so agent-supplied text cannot rewrite what the reviewer sees.
- **FR-022**: MCP methods MUST be served from an explicit allowlist (handshake, ping, notifications, tools; empty answers for resource/prompt lists); every other method MUST be denied and audited, also when a developer registers resources or prompts.
- **FR-023**: Boolean configuration values MUST be parsed strictly (true/false, 1/0, yes/no, on/off); anything else is a configuration error.
- **FR-024**: Unexpected tool exceptions MUST NOT reach the model; their class and redacted message MUST be written to the audit log.

### Key Entities
- **Customer**: fictional company or person; PII fields (e-mail, phone, PESEL for individuals).
- **Deal**: customer opportunity with a stage (`lead`, `qualified`, `proposal`, `won`, `lost`).
- **Note**: free text attached to a customer; untrusted (may contain injected instructions).
- **Token / token event**: credential metadata (hash, scopes, expiry) and append-only lifecycle events.
- **Proposal / decision**: immutable proposed change and a single immutable human decision.
- **Audit entry**: append-only, hash-chained record.

## Success Criteria
- **SC-001**: From clone to an authenticated tool call in under 5 minutes following the README.
- **SC-002**: 100% of FR have a passing automated verification (except FR-019, verified by CI run; FR-020 by review).
- **SC-003**: The attack suite contains at least 40 cases, at least half in Polish.

## Assumptions
- TLS is terminated by a reverse proxy in front of the HTTP server.
- Single-instance deployment (in-memory rate limiting); multi-instance needs a shared limiter.
- The approval CLI runs where the agent has no shell access (separate OS user or host); the CLI is only as strong as that separation.
