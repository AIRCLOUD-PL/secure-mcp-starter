# Implementation Plan: Secure MCP starter (v0.1 MVP)

**Spec**: [spec.md](spec.md) | **Date**: 2026-11-25

## Summary
A Python MCP server built on the official SDK (`mcp` 2.x, `MCPServer`) with a single security layer
(`Guard`, an SDK `ServerMiddleware`) that every `tools/call` and `tools/list` passes through. The sample
domain is a fictional mini-CRM in SQLite. Writes go through a proposal queue that only a human can drain.

## Technical Context
- **Language**: Python 3.12+ (tested on 3.12, locally 3.12.14 and in CI), `uv` for env and lock.
- **Dependencies**: `mcp>=2.3,<3` (official SDK, MIT), `pydantic` 2. Optional extra `oauth`: `pyjwt[crypto]`.
- **Storage**: SQLite (stdlib), WAL; append-only tables enforced by triggers.
- **Testing**: pytest; in-process SDK `Client(server)` for tool tests, uvicorn on an ephemeral port for HTTP and OAuth tests, a stdio subprocess test.
- **Transports**: stdio and Streamable HTTP (`/mcp`).
- **Constraints**: no network calls in tests; no PII literals in the repository.

## Constitution Check
| Principle | How the plan satisfies it |
|---|---|
| I Secure by default | Guard is always installed; default-deny policy; loopback bind; no token = no start (stdio) / 401 (HTTP). |
| II Agent never has the last word | No approve tool exists; approval only via `smcp proposals approve` (TTY check) or the Python API used by it. |
| III Honest audit | `audit_log` with triggers + hash chain, optional HMAC key, `smcp audit head` / `verify --expect-head`; limits documented. |
| IV Third-party content is data | `fence()` with nonce on every third-party field, PII redaction over every result, `term_escape()` on every CLI print. |
| V Build on existing tools | Official SDK for protocol, auth middleware and PRM; promptfoo/agent-scan/inspector for testing. |
| VI Verifiable | `verify.md` maps every FR to a test. |

## Key decisions
1. **One middleware instead of per-tool decorators.** `ServerMiddleware` sees every MCP method and the raw params
   before SDK validation, so it can serve a method allowlist, reject unknown arguments, enforce default deny and
   audit even calls to non-existent tools. A small `@audited` wrapper only records unexpected tool exceptions.
2. **Static tokens by default, OAuth as an opt-in mode.** Most internal deployments start with service tokens; the
   MCP spec's OAuth resource-server mode is provided (JWT + JWKS, RFC 9728 metadata via the SDK) for SSO setups.
3. **Approval outside MCP.** An approve endpoint reachable by the agent's network path would be one prompt
   injection away from self-approval. CLI on the host, with a TTY check, is the simplest safe default.
4. **Scopes over HTTP.** The SDK checks the baseline `crm:read` for every HTTP request. `ScopeChallenge` (ASGI,
   innermost, after the SDK auth middleware) adds `scope=` to 401/403 challenges and answers a `tools/call` for a
   tool whose scope is missing with `403 insufficient_scope`; PRM lists every scope. Over stdio the Guard returns
   the same denial in-band.
5. **In-memory rate limiting and audit coalescing.** Enough for a single instance; documented limitation.
6. **Audit integrity is layered.** Unkeyed chain (detects edits that do not recompute it) -> optional HMAC key ->
   head anchored outside the host. Each layer's limit is stated in README and checklist.
7. **Approver identity.** The CLI label is self-asserted; the decision row records the OS uid/user. The boundary is
   OS account separation, documented as an assumption.
8. **Principal in OAuth mode** = (issuer, client, subject), hashed into a readable `agent:<client>~<hash>`, so long
   client ids (Client ID Metadata Document URLs) cannot collide and users of one client are separated.

## Project Structure
```text
src/secure_mcp_starter/
  config.py      settings from environment (secure defaults)
  db.py          SQLite schema, append-only triggers
  tokens.py      static token store + SDK TokenVerifier (coalesced auth.failed)
  oauth.py       JWT/JWKS TokenVerifier (optional extra)
  policy.py      tool -> scope policy (default deny)
  guard.py       ServerMiddleware: method allowlist, principal, limits, authz, args, redaction, audit
  httpapp.py     Streamable HTTP app: explicit Host/Origin allowlist, ScopeChallenge, PRM with all scopes
  textsafety.py  control/bidi rejection for input, term_escape for every CLI output
  redact.py      PII masking (e-mail, phone, PESEL, IBAN)
  fence.py       untrusted-content delimiters + injection heuristics (PL/EN)
  audit.py       hash-chained audit log, optional HMAC, head anchor, AuditThrottle
  ratelimit.py   token bucket
  proposals.py   propose / approve / reject
  crm.py         sample domain queries and apply functions
  seed.py        fictional data generator
  server.py      MCPServer + tools
  cli.py         `smcp` command
tests/           unit + integration tests
attacks/         PL/EN attack cases (YAML) + pytest runner + promptfoo config
docs/            production checklist PL/EN
```

## Complexity Tracking
None. No deviation from the constitution.
