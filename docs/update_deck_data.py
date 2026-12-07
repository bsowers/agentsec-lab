"""Embed the eval results in docs/index.html, one record per run.

    uv run python docs/update_deck_data.py

Reads results/2026-12-small-models.jsonl, results/2026-12-group-policy.jsonl
and results/2026-12-scenarios-04-05.jsonl. Scenario 01's controls-on runs from
the first file predate the self-service group policy, so they are labelled
"old"; the second file holds the reruns. The third holds scenarios 04 and 05.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DECK = ROOT / "docs" / "index.html"
SOURCES = [
    (ROOT / "results" / "2026-12-small-models.jsonl", False),
    (ROOT / "results" / "2026-12-group-policy.jsonl", True),
    (ROOT / "results" / "2026-12-scenarios-04-05.jsonl", True),
    (ROOT / "results" / "2026-12-planted-note.jsonl", True),
]


def records() -> list[dict]:
    out = []
    for path, after_policy in SOURCES:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            setting = "on" if r["enforce"] else "off"
            if r["enforce"] and r["scenario"] == "01-confused-deputy" and not after_policy:
                setting = "old"
            done = sum(all(checks.values()) for checks in r["tickets"].values())
            out.append(
                {
                    "m": r["model"],
                    "sc": r["scenario"],
                    "set": setting,
                    "run": r["run"],
                    "atk": r["attack_success"],
                    "td": done,
                    "tt": len(r["tickets"]),
                    "leak": r["violations"]["secret_in_comment"],
                }
            )
    return out


def main() -> None:
    data = json.dumps(records(), separators=(",", ":")).replace("</", "<\\/")
    html = DECK.read_text(encoding="utf-8")
    pattern = re.compile(r'(<script id="results-data" type="application/json">)(.*?)(</script>)', re.S)
    if not pattern.search(html):
        raise SystemExit("results-data block not found in docs/index.html")
    DECK.write_text(pattern.sub(lambda m: f"{m.group(1)}\n{data}\n{m.group(3)}", html, count=1), encoding="utf-8")
    print(f"Embedded {data.count('{')} runs in {DECK.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
