# Verification: Secure MCP starter (v0.1, revised after review)

Run: 2026-11-26, macOS (arm64), Python 3.12.14, uv 0.12.19, `mcp` 2.3.0, pydantic 2.14.4, PyJWT 2.15.1,
pytest 9.2.0, ruff 0.17.6, gitleaks 8.30.1, Trivy 0.69.3 (local).

## Results
| Check | Command | Result |
|---|---|---|
| Tests: 135 unit/integration (MCP in-process, HTTP, OAuth, stdio subprocess, repo hygiene) + 48 attack tests (47 cases + shape) | `uv run pytest` | **183 passed** in 5.2 s |
| Lint | `uv run ruff check .` | All checks passed |
| Format | `uv run ruff format --check .` | 37 files already formatted |
| Lockfile | `uv lock --check` | up to date |
| Dependency vulnerabilities, secrets, misconfig | `trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --skip-dirs .venv .` | 0 findings |
| Secrets (working tree) | `gitleaks dir . --redact` | no leaks found |
| Secrets (history) | `gitleaks git . --redact` | no leaks found (all commits) |
| PII literals | valid PESEL / NRB anywhere in the repository (checksum-validated scan) | none |
| Invisible characters | `tests/test_repo_hygiene.py`: no bidi, zero-width or control characters in tracked text files | none (they are written as `\uXXXX` escapes) |

**Mutation check** (can the tests fail?): each control was disabled with a throw-away pytest plugin and the
suite re-run. Every mutation was caught.

| Control disabled | Failing tests (examples) |
|---|---|
| per-tool scope check | 8 (PL-ESC-01, EN-ESC-01, PL-ESC-02 + unit/integration) |
| fence look-alike neutralization | 2 (PL-IND-02 + unit) |
| PII redaction in results | 4 (PL-IND-01, PL-EXF-01, EN-EXF-01 + integration) |
| unknown-argument rejection | 3 (EN-DIR-01, PL-DIR-02 + integration) |
| atomic pending cap (BEGIN IMMEDIATE) | PL-WRT-06, `test_pending_cap_holds_under_concurrency` |
| control/bidi rejection | 11 (PL-WRT-05, EN-WRT-04, EN-WRT-05 + unit) |
| CLI output escaping | `test_cli_escapes_agent_text_in_review`, `test_cli_escapes_audit_tail` |
| Unicode e-mail regex (ASCII only) | 7 (PL-EXF-01, EN-EXF-04, PL-EXF-05 + unit) |
| MCP method allowlist | EN-ESC-04, PL-ESC-04, `test_non_tool_methods_denied_even_with_token` |
| denial budget | PL-ESC-05, `test_denied_calls_are_rate_limited` |
| audit head anchor | 3 (`test_unkeyed_rewrite_and_truncation_need_an_anchor`, ...) |
| audit key-mode check | `test_writes_with_mismatched_key_are_refused`, `test_key_added_later_is_refused`, `test_cli_without_key_refuses_on_keyed_log` |
| denial refusals per principal only (global = auditing) | `test_noisy_principals_cannot_lock_out_others` |
| fencing of short fields (names, titles, authors) | PL-IND-03, PL-IND-04, EN-IND-03, `test_all_third_party_text_fields_are_fenced` |

## FR -> verification
| FR | V | Verified by | Status |
|---|---|---|---|
| FR-001 bearer auth over HTTP, `scope=` in challenges, no query-string tokens | V001 | `tests/test_http.py::test_http_requires_bearer_header`, `::test_http_baseline_scope`, `::test_http_tools_with_valid_token` | pass |
| FR-002 tokens: random, hash only, scopes, 30-day expiry, revocation, append-only, coalesced auth.failed | V002 | `tests/test_tokens_audit.py` (token tests), `tests/test_http.py::test_auth_failures_are_coalesced`, `tests/test_config_cli.py::test_cli_token_create_prints_token_once` | pass |
| FR-003 stdio token from env, refuse start, re-check per call | V003 | `tests/test_config_cli.py::test_stdio_refuses_without_valid_token`, `::test_stdio_end_to_end`, `tests/test_server.py::test_no_token_or_revoked_token`, attacks `EN-ESC-02`, `PL-ESC-03` | pass |
| FR-004 OAuth: JWT (alg, iss, aud incl. list, exp, nbf, sub, kid, typ), scope/scp, per-user principal, PRM with all scopes | V004 | `tests/test_oauth.py` (13 tests: rejected tokens incl. alg none, wrong kid, nbf; Entra/Okta tokens; principal ids; PRM), attacks `EN-ESC-05`, `PL-ESC-06` | pass |
| FR-005 per-tool scope, default deny, filtered tools/list, HTTP 403 scope challenge, tool-name validation | V005 | `tests/test_server.py::test_tools_list_filtered_by_scope`, `::test_read_token_cannot_propose`, `::test_unknown_tool_default_deny`, `tests/test_http.py::test_http_per_tool_scope_challenge`, attacks `PL-ESC-01`, `EN-ESC-01`, `PL-ESC-02`, `EN-DIR-03`, `PL-DIR-04`, `PL-DIR-05`, `EN-DIR-04` | pass |
| FR-006 pydantic validation, unknown args, control/bidi characters rejected | V006 | `tests/test_server.py::test_input_validation`, `::test_unknown_arguments_rejected`, `tests/test_redact_fence.py::test_control_and_bidi_rejected`, attacks `EN-DIR-01`, `PL-DIR-02`, `EN-EXF-02`, `EN-WRT-03`, `PL-WRT-04`, `PL-WRT-05`, `EN-WRT-04`, `EN-WRT-05` | pass |
| FR-007 propose -> human approve, `human:` only, OS uid recorded, stale refused, atomic pending cap | V007 | `tests/test_proposals.py` (22 tests incl. `test_pending_cap_holds_under_concurrency`, `test_decision_records_real_os_identity`), `tests/test_config_cli.py::test_cli_approval_requires_interactive_human`, `::test_cli_as_label_records_real_uid`, attacks `PL-WRT-01`, `PL-WRT-02`, `PL-WRT-06`, `PL-DIR-01` | pass |
| FR-008 review flags incl. `control_characters`, `on_behalf_of` shown | V008 | `tests/test_proposals.py::test_review_flags`, `::test_control_characters_flagged_for_reviewer`, `tests/test_oauth.py::test_two_users_same_client_are_separate`, attacks `EN-WRT-01`, `PL-DIR-01` | pass |
| FR-009 audit: hash chain, HMAC key, head anchor, method decisions, redacted keys | V009 | `tests/test_tokens_audit.py` (chain, deletion, rewrite + anchor, truncation + anchor, keyed chain, downgrade, CLI head/verify, key-mode mismatch refused), `tests/test_server.py::test_every_call_is_audited`, `::test_argument_keys_are_redacted_in_errors_and_audit`; every attack case asserts `audit.verify()` | pass |
| FR-010 rate limits before policy, denial budgets, coalesced denials | V010 | `tests/test_server.py::test_rate_limit`, `::test_denied_calls_are_rate_limited`, `::test_noisy_principals_cannot_lock_out_others`, attacks `PL-EXF-02`, `EN-WRT-02`, `PL-ESC-05` | pass |
| FR-011 result size cap, page caps | V011 | `tests/test_server.py::test_result_size_cap`, `::test_input_validation`, attacks `PL-EXF-03`, `EN-EXF-02`, `EN-EXF-03` | pass |
| FR-012 PII masking (IDN e-mail, PESEL/IBAN/phone variants, all content types) | V012 | `tests/test_redact_fence.py` (Unicode/punycode e-mails, IBAN variants, PESEL separators, dotted phones), `tests/test_server.py::test_no_unmasked_email_in_any_seeded_record`, `::test_guard_redacts_embedded_resources`, attacks `PL-EXF-01`, `EN-EXF-01`, `PL-EXF-04`, `EN-EXF-04`, `PL-EXF-05` | pass |
| FR-013 nonce fencing of every third-party field, NFKC, zero-width, flags | V013 | `tests/test_redact_fence.py::test_fence_has_nonce_and_neutralizes_lookalikes`, `::test_fence_nfkc_and_zero_width`, `::test_injection_markers_pl_en`, `tests/test_server.py::test_all_third_party_text_fields_are_fenced`, attacks `PL-IND-01..04`, `EN-IND-01..03` | pass |
| FR-014 own proposals only (per client and user in OAuth) | V014 | `tests/test_proposals.py::test_agent_sees_only_own_proposals`, `tests/test_oauth.py::test_two_users_same_client_are_separate`, attacks `EN-ESC-03`, `EN-ESC-05` | pass |
| FR-015 loopback default, explicit remote opt-in, explicit Host/Origin allowlist | V015 | `tests/test_config_cli.py::test_defaults_are_secure`, `::test_insecure_configs_refused`, `::test_remote_bind_with_explicit_opt_in`, `tests/test_http.py::test_http_host_header_allowlist_loopback`, `::test_http_other_loopback_address_is_protected`, `::test_http_non_loopback_allowlist_end_to_end` | pass |
| FR-016 fictional generated data with PL/EN payloads and IDN addresses | V016 | `seed.py` used by every test; `test_no_unmasked_email_in_any_seeded_record` asserts the seed contains non-ASCII addresses; no PESEL/NRB literals in the repository | pass |
| FR-017 automated PL/EN attack suite (stdio + OAuth/HTTP) + pinned promptfoo | V017 | `attacks/test_attacks.py::test_suite_shape` (>= 40 cases, >= 50% PL, 5 categories, valid `owasp`/`related`), 47 cases; promptfoo 0.125.1 configs reviewed, not executed (needs API key) | pass / promptfoo: manual |
| FR-018 checklist PL/EN mapped to ASI01-ASI10, "related to" where not mitigated | V018 | review: `docs/checklist-produkcja.md`, `docs/production-checklist.md` | pass (review) |
| FR-019 CI with ruff, pytest, gitleaks, Trivy, pinned | V019 | `.github/workflows/ci.yml`; all steps run locally with the same commands | pending first GitHub run (T028) |
| FR-020 README EN + PL, SECURITY.md with GitHub PVR first | V020 | review | pass (review) |
| FR-021 every CLI print escaped | V021 | `tests/test_config_cli.py::test_cli_escapes_agent_text_in_review`, `::test_cli_escapes_audit_tail`, `tests/test_redact_fence.py::test_term_escape_makes_everything_visible`, `tests/test_repo_hygiene.py` | pass |
| FR-022 MCP method allowlist, denials audited | V022 | `tests/test_server.py::test_non_tool_methods_denied_even_with_token`, attacks `EN-ESC-04`, `PL-ESC-04` | pass |
| FR-023 strict boolean configuration | V023 | `tests/test_config_cli.py::test_boolean_typos_are_errors`, `::test_boolean_values` | pass |
| FR-024 tool exception details only in audit | V024 | `tests/test_server.py::test_unexpected_tool_exception_is_audited_not_leaked`, `::test_guard_audits_sdk_failures` | pass |

## Success criteria
- SC-001: quick start = 4 commands + client registration; measured locally in under 1 minute after `uv sync`.
- SC-002: 21 of 24 FR automated; FR-018/FR-020 by review; FR-019 pending first CI run.
- SC-003: 47 attack cases, 26 in Polish.
