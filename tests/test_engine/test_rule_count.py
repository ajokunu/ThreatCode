"""Test that the rule count agrees with the rule files, and that each AgentCore rule is counted."""

from __future__ import annotations

from collections import Counter
from importlib import resources
from pathlib import Path

from threatcode.engine.rules.loader import load_all_rules, load_rules_from_file

# The number of rules that ship in each directory of engine/rules/builtin. A rule file that
# gains or loses a rule fails the test of its directory, so that a rule is added together
# with its test and its documentation.
BUILTIN_RULES_BY_PROVIDER = {
    "aws": 116,
    "azure": 45,
    "docker": 20,
    "gcp": 35,
    "kubernetes": 31,
    "mcp": 7,
}

# The rules of builtin/aws/bedrock_agentcore.yml, which docs/agentcore.md lists in a table.
AGENTCORE_RULES = 26


def _builtin_dir() -> Path:
    return Path(str(resources.files("threatcode.engine.rules").joinpath("builtin")))


class TestRuleCount:
    def test_total_matches_the_rule_files(self) -> None:
        rules = load_all_rules()
        expected = sum(BUILTIN_RULES_BY_PROVIDER.values())
        assert len(rules) == expected, (
            f"Expected {expected} rules, got {len(rules)}. "
            "Update BUILTIN_RULES_BY_PROVIDER, the rule count in README.md, docs/index.md, "
            "docs/cicd.md and docs/architecture.md, and add a test for the new rule."
        )

    def test_each_provider_directory_matches(self) -> None:
        found: Counter[str] = Counter()
        for path in sorted(_builtin_dir().glob("*/*.yml")):
            found[path.parent.name] += len(load_rules_from_file(path))
        assert dict(found) == BUILTIN_RULES_BY_PROVIDER

    def test_agentcore_rule_file_count(self) -> None:
        path = _builtin_dir() / "aws" / "bedrock_agentcore.yml"
        rules = load_rules_from_file(path)
        assert len(rules) == AGENTCORE_RULES, (
            f"bedrock_agentcore.yml holds {len(rules)} rules and the test expects "
            f"{AGENTCORE_RULES}. A rule added there needs a fixture that fires it, an entry "
            "in the table of docs/agentcore.md and a changed count here."
        )
        assert all(rule.id.startswith("AGENTCORE_") for rule in rules)

    def test_no_duplicate_rule_ids(self) -> None:
        rules = load_all_rules()
        ids = [r.id for r in rules]
        dupes = [rid for rid in ids if ids.count(rid) > 1]
        assert len(dupes) == 0, f"Duplicate rule IDs found: {set(dupes)}"
