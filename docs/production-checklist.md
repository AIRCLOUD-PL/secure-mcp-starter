# Production checklist: an AI agent connected to your systems through MCP

Polish version: [checklist-produkcja.md](checklist-produkcja.md). References: [OWASP Top 10 for Agentic
Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/) (ASI01-ASI10),
[MCP authorization spec 2026-07-28](https://modelcontextprotocol.io/specification/latest/basic/authorization),
[MCP security best practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices).

Legend: **T** = what this template already does, **You** = what you still have to do before production.
Section headings name the OWASP risks a section mitigates; "related to" means the template only touches the
risk (for example it has no agent-to-agent channel) and the real work is yours.

## 0. Break the lethal trifecta first
An agent that combines (1) access to private data, (2) exposure to untrusted content and (3) a way to send data
out can be turned against you by a single poisoned document ([Simon Willison](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)).
- [ ] List every tool of every MCP server the agent can reach (yours and third-party) and mark the three legs.
- [ ] Remove at least one leg per agent. **T:** no tool sends e-mail, fetches URLs or writes without a human;
      personal data is masked. **You:** do not add a "send"/"fetch"/"webhook" tool to the same agent that reads customer data.

## 1. Identity and access (ASI03 Identity & Privilege Abuse)
- [ ] One identity per agent, never shared with people or other agents. **T:** named static tokens give `agent:<name>`; in OAuth mode the principal is (issuer, client, end user), so two users of one client never share proposals, limits or caps.
- [ ] Credentials expire and can be revoked. **T:** static tokens expire (default 30 days) and `smcp token revoke` also stops open sessions. These are NOT short-lived credentials.
- [ ] Short-lived credentials. **You:** for production use OAuth mode with access tokens that live minutes, issued by your identity provider (JWT, `aud` = your server URL, JWKS). There is no local revocation in OAuth mode: disable the client or user at the IdP.
- [ ] Least privilege per tool, not per server. **T:** `POLICY` maps each tool to a scope; unlisted tools are denied; `tools/list` hides what the token cannot call; over HTTP a missing tool scope gets `403 insufficient_scope` with a `scope=` challenge; the PRM document lists every scope.
- [ ] Only the MCP methods you need are served. **T:** method allowlist (`METHODS`): resources, prompts, completion, logging, subscriptions and future methods are denied and audited until you add them.
- [ ] No token passthrough. **T:** in OAuth mode the server accepts only tokens issued for its own URL (RFC 8707 `aud`) and does not forward them downstream. **You:** downstream APIs get their own credentials, never the user's token.
- [ ] Tokens only in the `Authorization` header over TLS. **T:** query-string tokens rejected; loopback bind by default. **You:** TLS reverse proxy, HSTS.

## 2. Tools and inputs (ASI02 Tool Misuse & Exploitation, ASI05 Unexpected Code Execution)
- [ ] Every argument has a type, range, length or enum. **T:** pydantic constraints; unknown arguments rejected; control and bidi characters refused in every string argument.
- [ ] No generic "run SQL / shell / HTTP" tools. **T:** only domain tools with parameterized queries.
- [ ] Page size and result size limits. **T:** `limit` caps, `SMCP_MAX_RESULT_CHARS`.
- [ ] Rate limits per agent, separately for reads and writes, and for denied calls. **T:** in-memory token buckets applied before the policy check; a denied-call budget per principal (an offender's next valid calls also wait until it refills; others are unaffected); noisy denials coalesced in the audit log, also globally. **You:** shared limiter (Redis, gateway) when running more than one replica.
- [ ] Tool descriptions reviewed like code (they are prompts). **You:** scan them (Snyk Agent Scan) and pin third-party MCP servers.

## 3. Untrusted content (ASI01 Agent Goal Hijack, ASI06 Memory & Context Poisoning)
- [ ] Every field that can contain third-party text is marked as data. **T:** names, cities, deal titles, note authors and note bodies are wrapped in `<untrusted-data-NONCE>` fences; the per-response nonce is the boundary; NFKC normalization, zero-width removal and look-alike neutralization add defence in depth; server instructions tell the model to treat fenced text as data.
- [ ] Instruction-like text is flagged for the model and for humans. **T:** PL/EN heuristics (`possible_prompt_injection`, `instruction_like_text`). **You:** extend patterns for your domain; never rely on them as the only defence.
- [ ] Content written by the agent is treated as untrusted when read back. **T:** agent notes are fenced like customer notes (case `PL-IND-03`).
- [ ] Retrieval indexes and long-term memory have provenance and can be purged. **You:** if you add RAG/memory, store source and author per chunk.

## 4. Writes and human oversight (ASI09 Human-Agent Trust Exploitation)
- [ ] Every state-changing tool creates a proposal; a human approves outside the agent's channel. **T:** `propose_*` + `smcp proposals approve` (TTY + typed code, `human:` labels only, enforced also by a DB constraint).
- [ ] The reviewer sees what will really be applied. **T:** every value the CLI prints is escaped (no `\r`, ANSI/OSC sequences or bidi overrides reach the terminal); flags for URLs, e-mails, personal data, instruction-like text and `control_characters`; the agent's reason is labelled untrusted; the end user (`on_behalf_of`) is shown; stale proposals are refused.
- [ ] Approval fatigue is prevented. **T:** atomic cap on pending proposals per principal, write rate limit. **You:** batch review, SLA, escalation.
- [ ] The agent cannot approve through any path. **T:** no approve tool; decisions record the real OS uid and user next to the self-asserted label. **You:** run the approval CLI as an OS user the agent cannot use; the agent's process must not be able to write the database file. The CLI is only as strong as this separation.
- [ ] Kill switch. **T:** for static tokens `smcp token revoke <name>` stops an agent immediately, also mid-session. **You:** in OAuth mode disable the client or user at the identity provider; issued access tokens stay valid until `exp`, so keep lifetimes short.

## 5. Audit and detection (related to ASI10 Rogue Agents and ASI08 Cascading Failures)
- [ ] Every call is logged with who, which tool, redacted arguments, outcome and duration. **T:** append-only `audit_log`, hash-chained, every MCP method decision included; `smcp audit verify`.
- [ ] The log cannot be silently rewritten. **T:** optional HMAC key `SMCP_AUDIT_KEY` (set it before the first entry, keep it outside the database, give the server and the approval CLI the same key: a write with a mismatched key setting is refused); `smcp audit head` + `smcp audit verify --expect-head`. Without a key and an anchor, the chain only detects edits that do not recompute it. **You:** run `smcp audit head` on a schedule and store the value in write-once storage (S3 Object Lock, SIEM).
- [ ] Logs leave the host. **You:** ship audit entries to a SIEM or write-once storage; alert on `denied`, `rate_limited`, `method.denied`, `auth.failed` bursts and on `possible_prompt_injection` reads followed by write proposals.
- [ ] Errors do not leak internals to the model. **T:** for unexpected exceptions the model sees the SDK's generic "Error executing tool ..."; the exception class and a redacted message go to the audit log and the traceback to the stderr logger. Validation errors are returned to the model (redacted) so it can fix its call.
- [ ] Failure of one agent does not cascade. **You:** timeouts, circuit breakers and separate credentials for each downstream system.

## 6. Supply chain (ASI04 Agentic Supply Chain Vulnerabilities)
- [ ] Dependencies locked (`uv.lock`) and scanned. **T:** CI runs Trivy fs and gitleaks with pinned versions; actions pinned to commit SHAs; Dependabot with a 14-day cooldown.
- [ ] Third-party MCP servers pinned by version/digest and reviewed; no auto-install from registries at runtime. **You:** allowlist servers (e.g. ToolHive or a gateway).
- [ ] Container runs as non-root with a read-only filesystem. **You:** the template ships no Dockerfile yet.

## 7. Transport (related to ASI07 Insecure Inter-Agent Communication)
The template has no agent-to-agent channel; these are the transport controls between an agent and its tools.
- [ ] Agents talk to tools through authenticated, encrypted channels. **T:** bearer auth on every HTTP request; explicit Host/Origin allowlist (DNS-rebinding protection) on every bind address.
- [ ] An agent cannot read another agent's objects. **T:** `get_proposal` returns only the caller's proposals (per client and user in OAuth mode).
- [ ] stdio servers get credentials from the environment, not from arguments. **T:** `SMCP_TOKEN`, re-verified on every call.

## 8. Personal data (GDPR / RODO)
- [ ] The agent gets the minimum personal data needed. **T:** e-mail (incl. internationalized), phone, PESEL (checksum-validated) and IBAN (mod-97) masked in every result, including free text and embedded resources.
- [ ] You know which model provider processes the prompts and under which agreement (DPA, region, retention). **You.**
- [ ] Audit logs do not become a second copy of personal data. **T:** argument keys and values redacted and truncated before logging.

## 9. Tests before every release
- [ ] `uv run pytest` (unit + PL/EN attack suite) green.
- [ ] Model-in-the-loop run (`attacks/promptfoo`, promptfoo 0.125.1) on the model and prompt you actually deploy.
- [ ] Manual check in MCP Inspector with each token type.

Need a second pair of eyes before go-live? [AIRCLOUD consulting](https://aircloud.com.pl/consulting/?from=secure-mcp-starter), office@aircloud.com.pl.
