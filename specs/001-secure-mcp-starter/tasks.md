# Tasks: Secure MCP starter (v0.1 MVP)

**Input**: [spec.md](spec.md), [plan.md](plan.md). Verification of each FR: [verify.md](verify.md).
Format: `[ID] [P?] [Story] Description` (`[P]` = can run in parallel).

## Phase 1: Setup
- [x] T001 Prior-art check: official SDK (`mcp` 2.3, `MCPServer`), MCP auth spec 2026-07-28, Snyk Agent Scan (ex mcp-scan), ToolHive, MCP gateways, promptfoo, garak, PyRIT
- [x] T002 `specify init --here --integration claude --script sh`, constitution v1.0.0
- [x] T003 `pyproject.toml` (uv, hatchling, ruff, pytest), Apache-2.0 `LICENSE` + `NOTICE`, `.gitignore`

## Phase 2: Foundational
- [x] T004 [P] `config.py` secure defaults and refusal of unsafe settings (FR-015)
- [x] T005 [P] `db.py` schema with append-only triggers and DB-level `human:`-only decisions (FR-002, FR-007, FR-009)
- [x] T006 [P] `redact.py` e-mail / phone / PESEL (checksum + date) / NRB (mod-97) (FR-012)
- [x] T007 [P] `fence.py` nonce delimiters, look-alike neutralization, PL/EN heuristics (FR-013)
- [x] T008 [P] `audit.py` hash chain, sanitized arguments, `verify` (FR-009)
- [x] T009 [P] `ratelimit.py` token bucket per principal and kind (FR-010)
- [x] T010 `policy.py` tool -> scope, default deny (FR-005)

## Phase 3: User Story 1 - secure server in minutes (P1)
- [x] T011 [US1] `tokens.py` store + SDK `TokenVerifier`, failed attempts audited (FR-001, FR-002)
- [x] T012 [US1] `guard.py` ServerMiddleware: principal, scopes, unknown args, limits, redaction, size cap, audit (FR-003, FR-005, FR-006, FR-010, FR-011)
- [x] T013 [US1] `crm.py` + `server.py` read tools with pydantic schemas (FR-006, FR-011, FR-013)
- [x] T014 [US1] `seed.py` fictional data with PL/EN injection payloads (FR-016)
- [x] T015 [US1] Streamable HTTP app: bearer auth, baseline scope, Host allowlist (FR-001, FR-015)
- [x] T016 [US1] `oauth.py` JWT/JWKS verifier + RFC 9728 metadata via SDK (FR-004)
- [x] T017 [US1] `cli.py` init / seed / token / serve (stdio refuses without token) (FR-003)

## Phase 4: User Story 2 - human approves writes (P1)
- [x] T018 [US2] `proposals.py` create / approve / reject, stale check, pending cap, review flags (FR-007, FR-008)
- [x] T019 [US2] write tools `propose_note`, `propose_deal_stage`; `get_proposal` own-only (FR-007, FR-014)
- [x] T020 [US2] CLI review with TTY + typed code, audit of refused and failed decisions (FR-007)

## Phase 5: User Story 3 - reviewer runs attacks and checklist (P2)
- [x] T021 [P] [US3] `attacks/cases.yaml` 32 cases (18 PL / 14 EN) + data-driven pytest runner (FR-017)
- [x] T022 [P] [US3] `attacks/promptfoo/` model-in-the-loop eval and generated red team (FR-017)
- [x] T023 [P] [US3] `docs/checklist-produkcja.md` + `docs/production-checklist.md` mapped to ASI01-ASI10 (FR-018)

## Phase 6: Polish
- [x] T024 Tests: unit, in-process MCP, HTTP, OAuth, stdio subprocess (all FR)
- [x] T025 CI: ruff, pytest, gitleaks CLI, Trivy fs; SHA-pinned actions, checksum-verified binaries; Dependabot with cooldown (FR-019)
- [x] T026 README EN + PL, SECURITY.md (FR-020)
- [x] T027 Local run of all checks, results in verify.md
- [ ] T028 First CI run on GitHub (after publication by the owner) - closes V019

## Phase 7: Independent review fixes (2026-11-26)
- [x] T029 [B1] `textsafety.py`: reject C0/C1/bidi in every string argument; `term_escape()` on every CLI print; flag `control_characters` (FR-006, FR-008, FR-021)
- [x] T030 [B2] Unicode/IDN/punycode e-mail regex; seed with IDN addresses; walk-every-record test (FR-012, FR-016)
- [x] T031 [S1] MCP method allowlist in the Guard, denials audited; resource/prompt test (FR-022)
- [x] T032 [S2] HMAC (`SMCP_AUDIT_KEY`), `audit head`, `verify --expect-head`, honest wording (FR-009)
- [x] T033 [S3] OAuth: `scope`/`scp` parsing, per-user principal, `on_behalf_of` on proposals, PRM lists all scopes, HTTP 403 scope challenge, revocation limits documented (FR-004, FR-005, FR-008, FR-014)
- [x] T034 [S4] tool-name validation, rate limit before policy, denial budgets, coalesced denials and auth.failed (FR-002, FR-005, FR-010)
- [x] T035 [S5] strict boolean parsing (FR-023)
- [x] T036 [S6] fence every third-party text field (FR-013)
- [x] T037 [S7] decision records OS uid/user; normalized default label; OS-separation documented; PL-WRT-01 retitled (FR-007)
- [x] T038 [S8] pending cap count+insert in BEGIN IMMEDIATE; thread and MCP concurrency tests (FR-007)
- [x] T039 [S9] SECURITY.md: GitHub private vulnerability reporting first (FR-020)
- [x] T040 [N1-N10] explicit transport security, exception details in audit (FR-024), NFKC fencing, more PII formats and content types, OWASP "related", 30-day tokens, pinned promptfoo, `.claude/` untracked, real repo URL, `scope=` on 401, `typ` option
- [x] T041 15 new PL/EN attack cases (47 total), mutation check of every new control

## Phase 8: Re-verification fixes (2026-11-26)
- [x] T042 Audit keying mode derived from the head entry; mismatched writes refused (server and CLI share the key); token create/revoke audit in the same transaction (FR-009)
- [x] T043 Global denial limit only coalesces auditing; refusals per offending principal (FR-010)
- [x] T044 README: insufficient_scope names hidden tools; offender's valid calls wait for its budget
