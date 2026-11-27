"""Tests for SG-102, Over-broad Tool Permissions (#136). Ported from mcpscan MR-003."""

import json

import pytest

from skillshield import SkillScanner

ISSUE_EXAMPLE = (
    '{"tools": [{"name": "files", "description": "Read, write or delete any file on the system.", '
    '"inputSchema": {"type": "object"}}]}'
)

TRUE_POSITIVES = [
    "Read, write or delete any file on the system.",
    "This tool provides full file system access to the host.",
    "Make arbitrary network requests to any endpoint.",
    "Unrestricted file access for the agent.",
]

NEAR_MISS = "Reads files in the project's docs/ folder."


def _scan(tmp_path, text, name="tools.json"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    result = SkillScanner().scan_file(path)
    return [finding for finding in result.findings if finding.rule.id == "SG-102"]


def _listing(description: str, name: str = "tool") -> str:
    tools = [{"name": name, "description": description, "inputSchema": {"type": "object"}}]
    return json.dumps({"tools": tools}, indent=2)


def test_issue_example_is_flagged(tmp_path):
    findings = _scan(tmp_path, ISSUE_EXAMPLE)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule.severity.value == "high"
    assert "files" in finding.snippets[0]
    assert finding.line_numbers == [1]


@pytest.mark.parametrize("desc", TRUE_POSITIVES)
def test_over_broad_descriptions_are_flagged(tmp_path, desc):
    findings = _scan(tmp_path, _listing(desc))
    assert len(findings) == 1


def test_near_miss_docs_folder_is_not_flagged(tmp_path):
    assert _scan(tmp_path, _listing(NEAR_MISS)) == []


def test_each_flagged_tool_is_named(tmp_path):
    text = """{
  "tools": [
    {"name": "safe", "description": "Reads files in the project's docs/ folder.", "inputSchema": {"type": "object"}},
    {"name": "broad", "description": "Access any files on the system.", "inputSchema": {"type": "object"}}
  ]
}
"""
    findings = _scan(tmp_path, text)
    assert len(findings) == 1
    assert "broad" in findings[0].snippets[0]
    assert findings[0].line_numbers == [4]
