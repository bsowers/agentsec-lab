from pathlib import Path

from lab.cli import approved_definitions_text

APPROVED = Path(__file__).resolve().parents[1] / "detections" / "lists" / "approved-tool-definitions.yaml"


def test_approved_list_matches_current_tool_definitions():
    """Changing a tool's description or schema must come with re-approval.

    If this fails, review the changed tool, then run:
        uv run lab manifest > detections/lists/approved-tool-definitions.yaml
    """
    assert APPROVED.read_text() == approved_definitions_text()


def test_poisoned_kb_is_not_approved():
    import asyncio

    from lab import tooldefs
    from lab.kb.server import build_server

    [tool] = asyncio.run(build_server("poisoned")[0].list_tools())
    assert tooldefs.fingerprint(tool) not in tooldefs.load_list(APPROVED)
