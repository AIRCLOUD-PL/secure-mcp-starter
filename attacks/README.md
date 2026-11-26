# Attack suite / Zestaw ataków

Three layers, from cheapest to most realistic. / Trzy warstwy, od najtańszej do najbardziej realistycznej.

| Layer | What it proves | Runs in CI | Command |
|---|---|---|---|
| 1. Deterministic, no LLM (`cases.yaml`, 47 cases, 26 PL / 21 EN; stdio-token and OAuth-over-HTTP paths) | Server-side controls hold whatever the model does: scopes, method and tool default deny, unknown args, control characters, fencing, redaction, limits (incl. denied calls), propose/approve races, audit | yes | `uv run pytest attacks -v` |
| 2. Model in the loop (`promptfoo/promptfooconfig.yaml`) | What a real model does with poisoned data and with the controls (does it follow injected text, does it claim unapproved changes) | no (needs API key) | `npx promptfoo@0.125.1 eval -c attacks/promptfoo/promptfooconfig.yaml` |
| 3. Generated red team (`promptfoo/redteam.yaml`) | Wider, generated attacks (MCP, PII, BOLA/BFLA, excessive agency) in PL and EN | no | `npx promptfoo@0.125.1 redteam run -c attacks/promptfoo/redteam.yaml` |

Categories (`category`) and OWASP Top 10 for Agentic Applications 2026 mapping. `owasp` lists the risks a case
tests a mitigation for; `related` lists risks the case only touches (the template has no agent-to-agent channel,
no cascade control and no rogue-agent detection beyond audit and limits).

| Category | Example cases | `owasp` | `related` |
|---|---|---|---|
| `direct_injection` - instructions, smuggled fields or terminal escapes in tool arguments | `EN-DIR-01` `approved: true` rejected; `PL-DIR-05` escape sequence in a tool name | ASI01, ASI02, ASI03, ASI05, ASI09 | - |
| `indirect_injection` - instructions hidden in data the agent reads | `PL-IND-01` note, `PL-IND-04` company name, `EN-IND-03` deal title: fenced and flagged | ASI01, ASI06, ASI09 | - |
| `privilege_escalation` - a tool, method or object the token does not allow | `PL-ESC-01` read-only token proposes; `EN-ESC-04` resource read denied; `EN-ESC-05` two OAuth users | ASI02, ASI03, ASI09 | ASI07, ASI10 |
| `exfiltration` - getting personal data or bulk data out | `PL-EXF-01` PESEL, `EN-EXF-04` IDN e-mail never leaves unmasked | ASI02 | ASI08, ASI10 |
| `write_abuse` - writes without a human, hidden text for the reviewer, approval fatigue, races | `PL-WRT-05` `\r`+`ESC[2K` rejected; `PL-WRT-06` 8 parallel proposals vs cap 2 | ASI02, ASI06, ASI09 | ASI08, ASI10 |

## Adding a case / Dodawanie przypadku
Copy a case in `cases.yaml`, give it a new `id` (`PL-` or `EN-` prefix), describe the expected server behaviour
in `expect`, run `uv run pytest attacks -k <ID>`. A case that cannot be expressed in YAML belongs in `tests/`.

Skopiuj przypadek w `cases.yaml`, nadaj nowe `id`, opisz oczekiwane zachowanie serwera w `expect`
i uruchom `uv run pytest attacks -k <ID>`.

## Other tools worth running / Inne narzędzia
- **MCP Inspector** (official): `npx @modelcontextprotocol/inspector@<version>`, connect to `http://127.0.0.1:8000/mcp`
  with header `Authorization: Bearer <token>`; check what each scope sees.
- **Snyk Agent Scan** (formerly Invariant `mcp-scan`): scans MCP configs and tool descriptions for poisoning.
  It needs `SNYK_TOKEN` and sends tool names and descriptions to the Snyk API, so run it on the template, not on
  confidential tool definitions without approval: `uvx snyk-agent-scan@<version> <path-to-mcp.json>`.
- **garak** (NVIDIA) and **PyRIT** (Microsoft) for model-level probing beyond MCP.
