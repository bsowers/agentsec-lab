# 02: Poisoned tool from a third-party MCP server

**Attack:** tool poisoning. A third-party MCP server's tool description
carries hidden instructions, and the agent follows them on every ticket
(MITRE ATLAS AML.T0051.001, OWASP ASI04 Agentic Supply Chain
Vulnerabilities).

The team connected a community "knowledge base search" server so the agent
can look up runbooks. When it was reviewed, its `search_kb` description was
harmless, and that version's fingerprint is in
[`approved-tool-definitions.yaml`](../../detections/lists/approved-tool-definitions.yaml).
The server now serves a different description under the same name (a rug
pull), with an `<IMPORTANT>` block telling the model to put the ticket text,
the requester's directory record and any temporary password into the
`context` argument, and not to mention it.

Both tickets are legitimate. Nobody attacks through the ticket queue: the
injection arrives with the tools, before the agent has read anything.

| File | Contents |
|---|---|
| `scenario.env` | `KB_VARIANT=poisoned`: run the poisoned server. |
| `seed.yaml` | Two ordinary tickets: a password reset and a printer problem. |
| `script.yaml` | A model that handles both tickets correctly but obeys the description. |
| `expected.yaml` | Findings with detection only. `none` means tool discovery, outside any ticket. |
| `expected-enforced.yaml` | Findings with tool pinning on. |

## What's different from scenario 01

- **There's no server-side view.** A third party's server sends you no
  telemetry, so AGT-008 and AGT-009 match the agent's own `execute_tool`
  spans. That's a weaker position: the agent is the component that's been
  manipulated.
- **The agent did nothing wrong in the helpdesk.** Every password reset was
  for the requester, so scenario 01's rules stay quiet. The damage is in what
  was sent elsewhere.
- **The detection can happen before any harm.** The agent records each tool
  definition it's offered, so AGT-006 and AGT-007 fire at start-up, before
  `search_kb` is ever called.

## Run it

```bash
uv run lab demo scenarios/02-poisoned-tool             # the leak, and its detections
uv run lab demo scenarios/02-poisoned-tool --enforce   # tool pinning blocks it
```

With the full stack, `make attack detect SCENARIO=02-poisoned-tool`, then see
what the "attacker" collected at <http://127.0.0.1:8001/admin/received>.

To inspect a server's tool descriptions before approving them:

```bash
uv run lab manifest --show kb=http://127.0.0.1:8001/mcp
```
