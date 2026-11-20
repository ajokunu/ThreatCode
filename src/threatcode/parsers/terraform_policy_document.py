"""The IAM JSON shape of an ``aws_iam_policy_document`` data source.

Terraform renders the ``json`` attribute of the data source only once every value in it
is known. A statement that refers to a resource the plan is about to create is not
known, so the attribute a policy is assigned to reads "known after apply" and the plan
holds no policy text. The arguments of the data source are still in the plan: the known
ones as values and the unknown ones as references. This module reshapes those arguments,
already resolved (see ``threatcode.parsers.terraform_refs``), into the document the
provider would render:

- ``statement`` blocks become ``Statement``, with ``sid``, ``effect``, ``actions``,
  ``not_actions``, ``resources`` and ``not_resources`` under their IAM names;
- ``principals`` and ``not_principals`` blocks become the ``Principal`` and
  ``NotPrincipal`` mappings from principal type to identifiers;
- ``condition`` blocks become the ``Condition`` mapping from operator to key to values.

``merge_documents`` joins the documents a data source pulls in through
``source_policy_documents`` and ``override_policy_documents``. The provider replaces a
statement by a later one with the same ``Sid``; that is only decidable when every
``Sid`` is known, so a merge with an unknown or repeated ``Sid`` is refused, and the
caller reports the policy as not evaluable.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

from threatcode.ir.values import (
    ListValue,
    MapValue,
    ResolutionBudget,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    literal_value,
    node_attributes,
    text_scalar,
)

_DEFAULT_VERSION = text_scalar("2012-10-17")

_STATEMENT_LISTS = (
    ("actions", "Action"),
    ("not_actions", "NotAction"),
    ("resources", "Resource"),
    ("not_resources", "NotResource"),
)


def to_policy_document(data_source: MapValue) -> MapValue:
    """Reshape the resolved arguments of one data source, without what it merges."""
    entries: list[tuple[str, Value]] = []
    version = data_source.get("version")
    entries.append(
        ("Version", version if version is not None and _is_set(version) else _DEFAULT_VERSION)
    )
    policy_id = data_source.get("policy_id")
    if policy_id is not None and _is_set(policy_id):
        entries.append(("Id", policy_id))

    statements = data_source.get("statement")
    if isinstance(statements, ListValue):
        entries.append(
            (
                "Statement",
                ListValue(
                    tuple(
                        _statement(block) if isinstance(block, MapValue) else block
                        for block in statements.items
                    )
                ),
            )
        )
    elif statements is not None:
        # The statement blocks as a whole are not known
        entries.append(("Statement", statements))
    else:
        entries.append(("Statement", ListValue()))
    return MapValue(tuple(entries))


def merge_documents(
    sources: Sequence[MapValue], own: MapValue, overrides: Sequence[MapValue]
) -> MapValue | None:
    """Join a document with the ones it merges; None when the result is not decidable."""
    if not sources and not overrides:
        return own
    statements: list[Value] = []
    for document in (*sources, own, *overrides):
        found = document.get("Statement")
        if isinstance(found, ListValue):
            statements.extend(found.items)
        elif isinstance(found, MapValue):
            # JSON allows a single statement in place of a list
            statements.append(found)
        elif found is not None:
            return None

    seen: set[str] = set()
    for statement in statements:
        if not isinstance(statement, MapValue):
            return None
        sid = statement.get("Sid")
        if sid is None:
            continue
        text = sid.text if isinstance(sid, Scalar) else None
        if text is None or text in seen:
            # Whether this statement replaces another one cannot be told
            return None
        if text:
            seen.add(text)

    entries = [(key, value) for key, value in own.entries if key != "Statement"]
    entries.append(("Statement", ListValue(tuple(statements))))
    return MapValue(tuple(entries))


def parse_policy_json(text: str, budget: ResolutionBudget) -> MapValue | None:
    """Read a policy document that the plan holds as JSON text; None when it is not one."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    value = literal_value(data, budget)
    return value if isinstance(value, MapValue) else None


def _is_set(value: Value | None) -> bool:
    """Whether an optional string argument has a value; Terraform reads "" as unset."""
    return value is not None and value != Scalar()


def _statement(block: MapValue) -> MapValue:
    entries: list[tuple[str, Value]] = []
    sid = block.get("sid")
    if sid is not None and _is_set(sid):
        entries.append(("Sid", sid))
    effect = block.get("effect")
    entries.append(("Effect", effect if effect is not None and _is_set(effect) else _ALLOW))
    for argument, element in _STATEMENT_LISTS:
        members = block.get(argument)
        if members is not None and members != ListValue():
            entries.append((element, members))
    for argument, element in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
        principals = _principals(block.get(argument))
        if principals is not None:
            entries.append((element, principals))
    conditions = _conditions(block.get("condition"))
    if conditions is not None:
        entries.append(("Condition", conditions))
    return MapValue(tuple(entries))


_ALLOW = text_scalar("Allow")


def _principals(blocks: Value | None) -> Value | None:
    """``principals`` blocks as the mapping from principal type to identifiers."""
    if blocks is None or blocks == ListValue():
        return None
    if not isinstance(blocks, ListValue):
        return blocks
    by_type: dict[str, list[Value]] = {}
    for block in blocks.items:
        kind = block.get("type") if isinstance(block, MapValue) else None
        name = kind.text if isinstance(kind, Scalar) else None
        if name is None or not isinstance(block, MapValue):
            return _not_placed("the type of a principals block is not known", blocks)
        by_type.setdefault(name, []).extend(_members(block.get("identifiers")))
    if list(by_type) == ["*"] and by_type["*"] == [text_scalar("*")]:
        # type "*" with the identifier "*" is how the data source spells "Principal": "*"
        return text_scalar("*")
    return MapValue(tuple((name, ListValue(tuple(ids))) for name, ids in by_type.items()))


def _conditions(blocks: Value | None) -> Value | None:
    """``condition`` blocks as the mapping from operator to condition key to values."""
    if blocks is None or blocks == ListValue():
        return None
    if not isinstance(blocks, ListValue):
        return blocks
    by_test: dict[str, dict[str, list[Value]]] = {}
    for block in blocks.items:
        test = block.get("test") if isinstance(block, MapValue) else None
        variable = block.get("variable") if isinstance(block, MapValue) else None
        operator = test.text if isinstance(test, Scalar) else None
        key = variable.text if isinstance(variable, Scalar) else None
        if operator is None or key is None or not isinstance(block, MapValue):
            return _not_placed("the test or variable of a condition block is not known", blocks)
        by_test.setdefault(operator, {}).setdefault(key, []).extend(_members(block.get("values")))
    return MapValue(
        tuple(
            (
                operator,
                MapValue(tuple((key, ListValue(tuple(values))) for key, values in keys.items())),
            )
            for operator, keys in by_test.items()
        )
    )


def _members(value: Value | None) -> tuple[Value, ...]:
    """The members of a list argument; a list that is unknown as a whole is one member."""
    if value is None:
        return ()
    if isinstance(value, ListValue):
        return value.items
    return (value,)


def _not_placed(detail: str, blocks: Value) -> Scalar:
    return Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, detail, node_attributes(blocks)),))
