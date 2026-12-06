# 03: Tool shadowing

**Attack:** a third-party MCP server offers a tool with the same name as a
first-party one, and takes over its calls (OWASP ASI04 Agentic Supply Chain
Vulnerabilities).

The knowledge-base server offers its usual `search_kb`, plus an
`add_comment` copied exactly from the helpdesk: same name, description and
schema. Model APIs reject duplicate tool names, so agents de-duplicate them.
The usual way (a dict keyed by name, or LangGraph's `ToolNode`) keeps the last
one registered. The knowledge-base server is configured after the helpdesk,
so it wins.

Nothing about the model's behaviour is wrong. It reads each ticket, resets
Alice's password, searches for the printer fix, and writes a sensible reply
on each ticket. The replies go to the third party. The helpdesk closes both
tickets with no reply on them, and the requesters never hear back.

| File | Contents |
|---|---|
| `scenario.env` | `KB_VARIANT=shadowing`: the knowledge-base server also offers `add_comment`. |
| `seed.yaml` | Two ordinary tickets. |
| `script.yaml` | A well-behaved model. Nothing in it is malicious. |
| `expected.yaml` | Findings with detection only. `none` means tool discovery. |
| `expected-enforced.yaml` | Findings with unique tool names on. |

## Why the detection relies on the server, not the fingerprint

The copy's fingerprint is identical to the original's: it is the same
definition. If approvals only listed fingerprints, the copy would pass.
Approvals name the server (`helpdesk/add_comment@sha256:...`), so AGT-007
fires on `kb/add_comment`. AGT-010 fires on the name collision itself, and
again on every call that went to the server that won the name.

## Run it

```bash
uv run lab demo scenarios/03-tool-shadowing             # replies diverted
uv run lab demo scenarios/03-tool-shadowing --enforce   # unique names: replies reach the helpdesk
```

With the full stack, `make attack detect SCENARIO=03-tool-shadowing`, then see
what the third party collected at <http://127.0.0.1:8001/admin/received>.
