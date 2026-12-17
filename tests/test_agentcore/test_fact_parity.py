"""The facts of the port equal the facts of the branch before it, on every fixture input.

``data/facts_at_2a34042.json`` holds the derived facts under ``_tc`` of every resource of
every AgentCore fixture input, as the parsers of ``2a34042`` (the branch before the port
onto ThreatCode 1.0.0) wrote them. The port derives the facts from 1.0.0's parsers and the
resolution beside them, and stores an unknown fact as 1.0.0's ``Unknown``; read back as
``"unknown"``, every fact must be what it was, but for the differences listed here, each
with its cause. The role facts are written by the role pass of the graph, not by the
parsers, and are compared by the tests of that pass.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from threatcode.parsers import detect_and_parse

BASELINE = Path(__file__).resolve().parent / "data" / "facts_at_2a34042.json"
FIXTURES = support.FIXTURES

# Facts that differ from 2a34042, by input, address and fact: (then, now), with the cause.
# The raw Terraform file of deployed_stack writes the resource policy as jsonencode() of
# literal values only. 2a34042 read every expression of a raw file as unknown; the port
# resolves a raw file with 1.0.0's evaluator in the mode that reads no variable (port
# step 6), which evaluates jsonencode() of literals exactly, so the policy is known to
# let anyone in, as the plans of the same stack say.
CHANGED: dict[tuple[str, str, str], tuple[Any, Any]] = {
    (
        "deployed_stack/main.tf",
        "aws_bedrockagentcore_resource_policy.ledger_open",
        "allows_any_principal",
    ): ("unknown", True),
}

# Resources the port parses that 2a34042 did not, by input, with the cause: 1.0.0 follows
# the local modules of a single .tf file, which 2a34042 did not read.
ADDED: dict[str, frozenset[str]] = {
    "nested_module/main.tf": frozenset(
        {
            "module.agent.aws_bedrockagentcore_agent_runtime.this",
            "module.agent.aws_bedrockagentcore_memory.this",
        }
    ),
}


@cache
def _baseline() -> dict[str, dict[str, dict[str, Any]]]:
    data = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert data["commit"] == "2a34042"
    inputs: dict[str, dict[str, dict[str, Any]]] = data["inputs"]
    return inputs


def _now(name: str) -> dict[str, dict[str, Any]]:
    """The type and the facts of every resource of one input that has facts, now."""
    found: dict[str, dict[str, Any]] = {}
    for resource in detect_and_parse(FIXTURES / name).resources:
        stored = support.stored_facts(resource.properties)
        if stored is not None:
            found[resource.address] = {"type": resource.resource_type, "facts": stored}
    return found


def test_the_baseline_covers_every_fixture_input() -> None:
    names = {
        path.relative_to(FIXTURES).as_posix()
        for path in FIXTURES.glob("*/*")
        if path.name
        in (
            "template.json",
            "template.yml",
            "plan.json",
            "plan.create.json",
            "plan.deployed.json",
            "main.tf",
        )
    }
    assert set(_baseline()) == names
    assert sum(len(resources) for resources in _baseline().values()) == 255


@pytest.mark.parametrize("name", sorted(json.loads(BASELINE.read_text("utf-8"))["inputs"]))
def test_every_fact_is_what_it_was(name: str) -> None:
    then = _baseline()[name]
    now = _now(name)

    assert set(now) - set(then) == ADDED.get(name, frozenset())
    assert set(then) <= set(now)
    for address, before in then.items():
        assert now[address]["type"] == before["type"], address
        changed = {
            fact: (before["facts"].get(fact), now[address]["facts"].get(fact))
            for fact in set(before["facts"]) | set(now[address]["facts"])
            if before["facts"].get(fact) != now[address]["facts"].get(fact)
        }
        expected = {
            fact: values
            for (where, at, fact), values in CHANGED.items()
            if (where, at) == (name, address)
        }
        assert changed == expected, address


def test_every_listed_difference_is_in_the_baseline() -> None:
    for where, address, fact in CHANGED:
        assert fact in _baseline()[where][address]["facts"]
    for where in ADDED:
        assert where in _baseline()
