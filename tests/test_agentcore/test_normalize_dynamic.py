"""Blocks that only a ``dynamic`` block makes: never "not set", never "empty".

A ``dynamic "name"`` block of a raw ``.tf`` file generates ``name`` blocks from an
expression that the file does not evaluate: none, one or many. The HCL parser hands such
a property over as an open list with no items (``ListValue((), rest)``), and the
normalizer must read that as "the input does not show what is there". Review A found
that nothing held the guard that makes it so (finding F1): with the guard gone, a
gateway with ``authorizer_type = "CUSTOM_JWT"`` and a ``dynamic
"authorizer_configuration"`` block was reported as checking the issuer only.

The tests here write real ``.tf`` text and scan it with the real parser and engine. For
every reading of the fact table in Terraform, and for every step of its path, the step
is made by a ``dynamic`` block only, and three files are written beside it, in which
the block is expanded the ways the expression could expand it: to no block, to one
empty block, and to one block that holds what the reading looks for. What must hold:

- the fact of the reading is unknown;
- every fact that is definite is the fact of every expansion;
- every rule that fires fires on every expansion.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore import model
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import TC_KEY, UNKNOWN, Dialect, derivation_plan
from threatcode.agentcore.tc_facts import DerivedFact, Reading
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import BUILTIN_RULES_DIR, load_rules_from_file
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

SUBJECT = "subject"
# The single-resource rules of AgentCore: the ones that read the facts of one resource
RULE_IDS = frozenset(
    rule.id for rule in load_rules_from_file(BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml")
)
ENGINE = HybridEngine()
ROLE_ARN = "arn:aws:iam::123456789012:role/agent"

# Arguments that make a resource of each kind one a rule could fire on, and that make a
# repeated block matter: a gateway that authenticates callers by JWT reads its
# authorizer block
CONTEXT: dict[Kind, dict[str, Any]] = {
    Kind.RUNTIME: {"agent_runtime_name": "agent", "role_arn": ROLE_ARN},
    Kind.RUNTIME_ENDPOINT: {"name": "live", "agent_runtime_id": "agent-0123456789"},
    Kind.HARNESS: {"harness_name": "harness", "execution_role_arn": ROLE_ARN},
    Kind.GATEWAY: {
        "name": "gateway",
        "protocol_type": "MCP",
        "authorizer_type": "CUSTOM_JWT",
        "role_arn": ROLE_ARN,
    },
    Kind.GATEWAY_TARGET: {"name": "target", "gateway_identifier": "gateway-0123456789"},
    Kind.CODE_INTERPRETER: {"name": "interpreter"},
    Kind.BROWSER: {"name": "browser"},
    Kind.MEMORY: {"name": "memory", "event_expiry_duration": 30},
    Kind.POLICY_ENGINE: {"name": "engine"},
    Kind.POLICY: {"name": "policy", "policy_engine_id": "engine-0123456789"},
    Kind.RESOURCE_POLICY: {
        "resource_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent-0123456789",
        "policy": "{}",
    },
}

# The last steps of the table that are attributes, by the HCL value they hold; every
# other last step without named values is a block
_LISTS = frozenset({"allowed_audience", "allowed_clients", "allowed_scopes"})
_MAPS = frozenset({"environment_variables"})
_TEXT = frozenset(
    {"arn", "gateway_identifier", "agent_runtime_id", "policy_engine_id", "statement", "policy"}
)


def _is_attribute(step: str, reading: Reading) -> bool:
    return bool(reading.values) or step in _LISTS | _MAPS | _TEXT or step.endswith("_arn")


def _attribute(step: str, reading: Reading) -> str:
    """The HCL of an attribute that sets what the reading looks for."""
    if reading.values:
        return f"{step} = {json.dumps(reading.values[0][0])}"
    if step in _LISTS:
        return f'{step} = ["agents"]'
    if step in _MAPS:
        return f'{step} = {{ LOG_LEVEL = "info" }}'
    if step == "statement":
        return f'{step} = "permit(principal, action, resource);"'
    if step == "policy":
        return f"{step} = {json.dumps(json.dumps({'Statement': []}))}"
    if step.endswith("_arn") or step == "arn":
        return f'{step} = "arn:aws:kms:us-east-1:123456789012:key/0123"'
    return f'{step} = "value-0123456789"'


def _nested(steps: tuple[str, ...], reading: Reading) -> str:
    """Static blocks down the steps, with the reading's value at the end."""
    head, rest = steps[0], steps[1:]
    if not rest:
        return _attribute(head, reading) if _is_attribute(head, reading) else f"{head} {{}}"
    return f"{head} {{\n{_nested(rest, reading)}\n}}"


@dataclass(frozen=True)
class Case:
    """One step of one reading, made by a dynamic block, with its expansions."""

    kind: Kind
    fact: DerivedFact
    reading: Reading
    level: int

    @property
    def steps(self) -> tuple[str, ...]:
        return tuple(self.reading.path.split("."))

    @property
    def id(self) -> str:
        return f"{self.kind.value}-{self.fact.name}-{self.reading.path}-at-{self.level}"

    def _body(self, made: str) -> str:
        """The resource, with the step at ``level`` written as ``made``."""
        steps = self.steps
        context = "\n".join(
            f"{key} = {json.dumps(value)}"
            for key, value in CONTEXT[self.kind].items()
            if key != steps[0]
        )
        inner = made
        for step in reversed(steps[: self.level]):
            inner = f"{step} {{\n{inner}\n}}"
        type_name = model.resource_type(self.kind).terraform
        return f'resource "{type_name}" "{SUBJECT}" {{\n{context}\n{inner}\n}}\n'

    @property
    def below(self) -> tuple[str, ...]:
        return self.steps[self.level + 1 :]

    @property
    def step(self) -> str:
        return self.steps[self.level]

    def content(self) -> str:
        """What one generated block holds: what the reading looks for below the step."""
        return _nested(self.below, self.reading) if self.below else ""

    def dynamic(self) -> str:
        return self._body(
            f'dynamic "{self.step}" {{\nfor_each = var.items\ncontent {{\n{self.content()}\n}}\n}}'
        )

    def expansions(self) -> dict[str, str]:
        """The files the dynamic block could stand for."""
        leaf = not self.below and _is_attribute(self.step, self.reading)
        if leaf:
            return {"none": self._body(""), "one": self._body(_attribute(self.step, self.reading))}
        return {
            "none": self._body(""),
            "one empty": self._body(f"{self.step} {{}}"),
            "one": self._body(f"{self.step} {{\n{self.content()}\n}}"),
        }


def _cases() -> Iterator[Case]:
    for kind in Kind:
        if kind is Kind.OTHER:
            continue
        for fact, reading in derivation_plan(Dialect.TERRAFORM, kind):
            for level in range(len(reading.path.split("."))):
                yield Case(kind, fact, reading, level)


CASES = tuple(_cases())


@dataclass(frozen=True)
class Scanned:
    facts: dict[str, Any]
    rules: frozenset[str]


def scan(text: str, directory: Path, name: str) -> Scanned:
    """The facts and the AgentCore rules of the subject, by the real parser and engine."""
    path = directory / f"{name.replace(' ', '_')}.tf"
    path.write_text(text, encoding="utf-8")
    parsed = detect_and_parse(path)
    assert parsed.format_type == "terraform_hcl", text
    (subject,) = (r for r in parsed.resources if r.name == SUBJECT)
    facts = dict(subject.properties[TC_KEY])
    report = ENGINE.analyze(InfraGraph.from_parsed(parsed))
    rules = frozenset(
        threat.rule_id
        for threat in report.threats
        if threat.resource_address == subject.address and threat.rule_id in RULE_IDS
    )
    return Scanned(facts, rules)


def test_every_reading_of_a_block_is_covered() -> None:
    """Every Terraform reading whose path runs through a block has a case for each block."""
    for kind in Kind:
        if kind is Kind.OTHER:
            continue
        for fact, reading in derivation_plan(Dialect.TERRAFORM, kind):
            levels = {case.level for case in CASES if (case.fact, case.reading) == (fact, reading)}
            assert levels == set(range(len(reading.path.split(".")))), reading.path
    assert len(CASES) > 100


@pytest.mark.parametrize("case", CASES, ids=[case.id for case in CASES])
def test_a_block_that_only_a_dynamic_block_makes_is_unknown(case: Case, tmp_path: Path) -> None:
    generated = scan(case.dynamic(), tmp_path, "dynamic")
    expanded = {name: scan(text, tmp_path, name) for name, text in case.expansions().items()}

    assert generated.facts[case.fact.name] == UNKNOWN, case.dynamic()
    for name, value in generated.facts.items():
        if value == UNKNOWN:
            continue
        for expansion, scanned in expanded.items():
            # A definite fact holds however the block expands
            assert scanned.facts.get(name) == value, (name, expansion, case.dynamic())
    for expansion, scanned in expanded.items():
        assert generated.rules <= scanned.rules, (expansion, case.dynamic())


def test_the_expansions_above_differ_where_the_block_matters(tmp_path: Path) -> None:
    """The control: the expansions do lead to different facts, so the test above has a
    fact to get wrong."""
    differ = 0
    for case in CASES:
        facts = {
            str(scan(text, tmp_path, name).facts.get(case.fact.name))
            for name, text in case.expansions().items()
        }
        differ += len(facts) > 1
    assert differ >= len(CASES) // 2


# -- The two cases a wrong answer would turn into a finding --------------------------------

JWT_GATEWAY = """
resource "aws_iam_role" "r" {
  name               = "r"
  assume_role_policy = "{}"
}

resource "aws_bedrockagentcore_gateway" "subject" {
  name            = "g"
  protocol_type   = "MCP"
  authorizer_type = "CUSTOM_JWT"
  role_arn        = aws_iam_role.r.arn

  dynamic "authorizer_configuration" {
    for_each = [1]
    content {
      custom_jwt_authorizer {
        discovery_url    = "https://login.example.com/.well-known/openid-configuration"
        allowed_audience = ["a"]
      }
    }
  }
}
"""


def test_a_dynamic_authorizer_is_not_an_issuer_only_jwt(tmp_path: Path) -> None:
    """Review A, F1, the reviewer's input."""
    scanned = scan(JWT_GATEWAY, tmp_path, "jwt")

    assert scanned.facts["inbound_auth"] == "custom_jwt"
    assert scanned.facts["jwt_issuer_only"] == UNKNOWN
    assert "AGENTCORE_JWT_ISSUER_ONLY" not in scanned.rules


def test_a_dynamic_policy_engine_block_is_not_a_gateway_without_one(tmp_path: Path) -> None:
    text = JWT_GATEWAY.replace(
        '  dynamic "authorizer_configuration" {',
        '  dynamic "policy_engine_configuration" {\n'
        "    for_each = var.engines\n"
        "    content {\n"
        '      arn  = "arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/e"\n'
        '      mode = "ENFORCE"\n'
        "    }\n"
        "  }\n"
        '  dynamic "authorizer_configuration" {',
    )
    scanned = scan(text, tmp_path, "engine")

    assert scanned.facts["policy_engine_mode"] == UNKNOWN
    assert scanned.facts["policy_engine"] == UNKNOWN
    assert "AGENTCORE_GATEWAY_NO_POLICY_ENGINE" not in scanned.rules
