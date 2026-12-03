"""The reserved key of the derived facts, and how the parsers drop it from an input.

``_tc`` holds the facts the normalizer and the role pass derive, and an input never states
one: the parsers drop the key, and every key that starts with ``_tc.``, from the
properties of every resource of every input they read, AgentCore or not
(``drop_planted_facts``). This is the part of the normalizer every scan of a template or of
Terraform runs, and it loads nothing else of the AgentCore package (amendment A29 C1 of
plans/port-1.0.0.md); ``threatcode.agentcore.normalize`` and ``model`` hold the same names.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol

RESERVED_KEY = "_tc"
"""The properties key that holds the derived facts of a resource. It is written by the
normalizer and the role pass only, and a key of this name in the input is dropped."""


class _Carrier(Protocol):
    """A parsed resource, as far as its properties go."""

    properties: dict[str, Any]


def is_reserved(key: object) -> bool:
    """Whether a top-level property name is the reserved key or a fact's name in it.

    ``_tc`` and every name that starts with ``_tc.``: a rule addresses a fact as
    ``_tc.<fact>``, and 1.0.0's matcher tries that whole text as a literal key before it
    descends into ``_tc`` (``threatcode.engine.rules.matcher.resolve_path``). No provider
    argument and no CloudFormation property has such a name, so dropping one from the
    input drops nothing a resource deploys.
    """
    return isinstance(key, str) and (key == RESERVED_KEY or key.startswith(f"{RESERVED_KEY}."))


def without_facts(properties: dict[str, Any]) -> dict[str, Any]:
    """``properties`` without a reserved key that came from the input (``is_reserved``).

    The mapping itself when it has no such key, otherwise a copy without it. Call it on
    the properties of the input, before any fact is written; never on properties that
    already carry facts.
    """
    if not any(is_reserved(key) for key in properties):
        return properties
    return {key: value for key, value in properties.items() if not is_reserved(key)}


def drop_planted_facts(resources: Iterable[_Carrier]) -> None:
    """Drop a reserved key of the input from every resource of an input that is not resolved.

    The CloudFormation, plan and raw Terraform parsers call it, so that ``_tc`` is
    reserved in every input they read, AgentCore or not, and no input can state a fact, of
    an IAM role for one, that a rule would read; ``normalize_unit`` does the same for a
    resolved input. 1.0.0's references of the resource are left as they are. No other
    parser of 1.0.0 takes the properties of an AWS resource from its input as they are.
    """
    for resource in resources:
        resource.properties = without_facts(resource.properties)
