# secure-mcp-starter Constitution

## Core Principles

### I. Secure by default
Every security control is ON in the default configuration. Turning a control off requires an explicit,
named setting and is documented as a risk. No tool is reachable without authentication; a tool without
an entry in the authorization policy is denied (default deny).

### II. The agent never has the last word on a write
Write tools only create proposals. Applying a change requires a human decision outside the MCP channel
(CLI). The agent cannot approve, reject or edit a proposal, and its identity (`agent:<name>`) is attached
to every proposal and audit entry by the server, never taken from tool arguments.

### III. Everything an agent does is recorded, and we say honestly how tamper-evident the record is
Every MCP method decision, every tool call (allowed, denied, failed, rate-limited) and every human decision goes
to an append-only, hash-chained audit log; noisy denials may be coalesced but are counted. Sensitive argument
keys and values are redacted before they are written. The chain alone only detects edits that do not recompute
it; an HMAC key and a head anchored outside the host are offered and documented for stronger guarantees.

### IV. Third-party content is data, not instructions
Every text field that originates from users or external systems is returned inside delimiters with a
per-response nonce and flagged when it looks like an instruction. Agent-supplied text never reaches a human's
terminal unescaped. Personal data (e-mail, phone, PESEL, IBAN) is masked in tool results by default.

### V. Build on the official SDK and existing tools, add only the missing layer
The server uses the official MCP Python SDK. Testing and scanning reuse existing open-source tools
(promptfoo, Snyk Agent Scan, MCP Inspector, gitleaks, Trivy). This repository adds secure defaults,
a bilingual (PL/EN) attack suite and a production checklist, nothing more.

### VI. Spec-driven, verifiable, small
Every functional requirement `FR-###` has a verification `V###` that runs automatically
(`uv run pytest`) unless stated otherwise. MVP scope is kept small; no feature without a requirement.

## Constraints
- Fictional sample domain only (mini-CRM). No real customer data, no names of real clients or employers.
- Sample personal data is generated at runtime; the repository contains no literal PESEL or IBAN values.
- License Apache-2.0. Contact: office@aircloud.com.pl.

## Governance
The constitution overrides other documents. Changes are made by PR with a short rationale and a version bump.

**Version**: 1.1.0 | **Ratified**: 2026-11-25 | **Last Amended**: 2026-11-26 (review findings B1-B2, S1-S9)
