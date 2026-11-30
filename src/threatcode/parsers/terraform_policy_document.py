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
``source_policy_documents`` and ``override_policy_documents``, by the rules of the
provider (hashicorp/aws 6.73.0, ``IAMPolicyDoc.Merge`` in
internal/service/iam/policy_model.go, and what it renders for the fixture
tests/fixtures/terraform_refs/policy_twins): the documents are merged in the order
sources, own document, overrides; each one hands on its ``Id`` if it has one, raises
the ``Version`` if its own is higher, and adds its statements, where a statement with
a ``Sid`` takes the place of the earlier statement with that ``Sid``. Which statement
replaces which is only decidable when every ``Sid`` is known, so a merge with an
unknown ``Sid`` is refused, and the caller reports the policy as not evaluable. An
``Id`` or a ``Version`` that cannot be told is unknown in the result, never left out
and never taken from the wrong document.

The result is what the data source renders, not what the attribute it is assigned to
holds: the caller marks it as assumed (``threatcode.ir.policy_documents``).
"""

from __future__ import annotations

from collections.abc import Sequence

from threatcode.ir._build import (
    Complete,
    Proof,
    Unknowns,
    absent,
    closed_list,
    closed_map,
    known,
    known_scalar,
    open_list,
    parse_policy_json,
)
from threatcode.ir.resolved import (
    ListValue,
    Literal,
    MapValue,
    Scalar,
    UnknownReason,
    Value,
    reads_of,
)

__all__ = ["merge_documents", "parse_policy_json", "to_policy_document"]

# What the provider writes when the argument is not set: the defaults of its schema
_DEFAULT_VERSION = known_scalar("2012-10-17", Proof.RENDERED)
_ALLOW = known_scalar("Allow", Proof.RENDERED)
_EVERYONE = known_scalar("*", Proof.RENDERED)

# The list arguments of a statement, their IAM names, and whether the provider renders
# policy variables in them (see _policy_variables)
_STATEMENT_LISTS = (
    ("actions", "Action", False),
    ("not_actions", "NotAction", False),
    ("resources", "Resource", True),
    ("not_resources", "NotResource", True),
)

# How the data source writes an IAM policy variable, and how the provider renders it
_VARIABLE_WRITTEN = "&{"
_VARIABLE_RENDERED = "${"


def to_policy_document(data_source: MapValue, unknowns: Unknowns) -> MapValue:
    """Reshape the resolved arguments of one data source, without what it merges.

    The provider writes ``Version`` always (the argument has a default), ``Id`` when
    ``policy_id`` is set, and ``Statement`` when there is a statement.
    """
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
        if statements.items or statements.rest is not None:
            entries.append(
                (
                    "Statement",
                    _like(
                        statements,
                        [
                            _statement(block, unknowns) if isinstance(block, MapValue) else block
                            for block in statements.items
                        ],
                    ),
                )
            )
    elif statements is not None:
        # The statement blocks as a whole are not known
        entries.append(("Statement", statements))
    return closed_map(entries, Complete.BUILT)


def merge_documents(
    sources: Sequence[MapValue], own: MapValue, overrides: Sequence[MapValue], unknowns: Unknowns
) -> MapValue | None:
    """Join a document with the ones it merges; None when the result is not decidable.

    See the module docstring for the rules, which are the provider's.
    """
    if not sources and not overrides:
        return own
    version: Value | None = None
    policy_id: Value | None = None
    statements: list[MapValue] = []
    # Where the statement with a Sid stands, to replace it in place
    by_sid: dict[str, int] = {}
    for document in (*sources, own, *overrides):
        version = _higher_version(version, document.get("Version"), unknowns)
        policy_id = _adopted_id(policy_id, document.get("Id"), unknowns)
        for statement in _statements(document):
            if statement is None:
                return None
            sid = statement.get("Sid")
            text = sid.text if isinstance(sid, Scalar) else None
            if sid is not None and text is None:
                # Whether this statement replaces another one cannot be told
                return None
            if not text:
                statements.append(statement)
            elif text in by_sid:
                statements[by_sid[text]] = statement
            else:
                by_sid[text] = len(statements)
                statements.append(statement)

    entries: list[tuple[str, Value]] = []
    if version is not None:
        entries.append(("Version", version))
    if policy_id is not None:
        entries.append(("Id", policy_id))
    if statements:
        entries.append(("Statement", closed_list(statements, Complete.BUILT)))
    return closed_map(entries, Complete.BUILT)


def _statements(document: MapValue) -> Sequence[MapValue | None]:
    """The statements of a document; None stands for what is not one readable statement."""
    found = document.get("Statement")
    if found is None:
        return ()
    if isinstance(found, MapValue):
        # JSON allows a single statement in place of a list
        return (found,)
    if isinstance(found, ListValue) and found.rest is None:
        return tuple(item if isinstance(item, MapValue) else None for item in found.items)
    return (None,)


def _higher_version(
    merged: Value | None, version: Value | None, unknowns: Unknowns
) -> Value | None:
    """The version after a document with ``version`` is merged: the higher of the two.

    The provider compares the two as text and keeps the greater. With a version that
    is not known the greater one cannot be told, so the result is unknown.
    """
    if version is None or _is_empty_text(version):
        return merged
    if merged is None:
        return version
    old = merged.text if isinstance(merged, Scalar) else None
    new = version.text if isinstance(version, Scalar) else None
    if old is None or new is None:
        return _not_placed(
            "the higher Version of merged documents, one of which is not known",
            (merged, version),
            unknowns,
        )
    return version if new > old else merged


def _adopted_id(merged: Value | None, policy_id: Value | None, unknowns: Unknowns) -> Value | None:
    """The Id after a document with ``policy_id`` is merged: its own if it has one.

    An Id that is not known may be empty, in which case the earlier one stays, so the
    result is then unknown: it is either of the two.
    """
    if policy_id is None or _is_empty_text(policy_id):
        return merged
    if isinstance(policy_id, Scalar) and policy_id.text is not None:
        return policy_id
    if merged is None:
        return policy_id
    return _not_placed(
        "the Id of merged documents, the last of which is not known",
        (merged, policy_id),
        unknowns,
    )


def _policy_variables(value: Value) -> Value:
    """Render the IAM policy variables in the known text of a value as the provider does.

    The documentation of the data source (hashicorp/aws 6.73.0,
    website/docs/d/iam_policy_document.html.markdown) says: "In order to use AWS policy
    variables with this data source, use ``&{...}`` notation for interpolations that
    should be processed by AWS rather than by Terraform." The provider
    (internal/service/iam/policy_document_data_source.go) replaces every ``&{`` by
    ``${``, and nothing else, in ``resources``, ``not_resources``, the ``identifiers``
    of ``principals`` and ``not_principals`` and the ``values`` of ``condition``. It
    leaves ``actions``, ``not_actions``, ``sid``, the ``test`` and ``variable`` of a
    condition and the ``type`` of a principal as written, and it refuses ``&{`` in a
    document of version 2008-10-17, which therefore never reaches a plan.

    Only literal text is rewritten: a part that is unknown keeps its place, and what it
    will hold is rendered by the provider at apply.
    """
    if isinstance(value, Scalar):
        if not any(
            isinstance(segment, Literal) and _VARIABLE_WRITTEN in segment.text
            for segment in value.segments
        ):
            return value
        return Scalar(
            tuple(
                known(segment.text.replace(_VARIABLE_WRITTEN, _VARIABLE_RENDERED), Proof.RENDERED)
                if isinstance(segment, Literal)
                else segment
                for segment in value.segments
            )
        )
    if isinstance(value, ListValue):
        return _like(value, [_policy_variables(item) for item in value.items])
    return value


def _like(shape: ListValue, items: Sequence[Value]) -> ListValue:
    """A list of ``items`` that is closed or open as ``shape`` is."""
    if shape.rest is None:
        return closed_list(items, Complete.BUILT)
    return open_list(items, shape.rest)


def _is_empty_text(value: Value | None) -> bool:
    """Whether a value is the empty string, which Terraform reads as "not set"."""
    return isinstance(value, Scalar) and not value.segments


def _is_empty_list(value: Value | None) -> bool:
    return isinstance(value, ListValue) and not value.items and value.rest is None


def _is_set(value: Value | None) -> bool:
    """Whether an optional string argument has a value; Terraform reads "" as unset."""
    return value is not None and not _is_empty_text(value)


def _statement(block: MapValue, unknowns: Unknowns) -> MapValue:
    entries: list[tuple[str, Value]] = []
    sid = block.get("sid")
    if sid is not None and _is_set(sid):
        entries.append(("Sid", sid))
    effect = block.get("effect")
    entries.append(("Effect", effect if effect is not None and _is_set(effect) else _ALLOW))
    for argument, element, renders_variables in _STATEMENT_LISTS:
        members = block.get(argument)
        if members is not None and not _is_empty_list(members):
            entries.append((element, _policy_variables(members) if renders_variables else members))
    for argument, element in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
        principals = _principals(block.get(argument), unknowns)
        if principals is not None:
            entries.append((element, principals))
    conditions = _conditions(block.get("condition"), unknowns)
    if conditions is not None:
        entries.append(("Condition", conditions))
    return closed_map(entries, Complete.BUILT)


def _principals(blocks: Value | None, unknowns: Unknowns) -> Value | None:
    """``principals`` blocks as the mapping from principal type to identifiers."""
    if blocks is None or _is_empty_list(blocks):
        # No such block: the provider writes no such element
        return absent(Complete.BUILT)
    if not isinstance(blocks, ListValue):
        return blocks
    if blocks.rest is not None:
        return _not_placed("principals blocks that were not resolved", (blocks,), unknowns)
    by_type: dict[str, list[Value]] = {}
    for block in blocks.items:
        kind = block.get("type") if isinstance(block, MapValue) else None
        name = kind.text if isinstance(kind, Scalar) else None
        if name is None or not isinstance(block, MapValue):
            return _not_placed("the type of a principals block is not known", (blocks,), unknowns)
        by_type.setdefault(name, []).extend(
            _policy_variables(member) for member in _members(block.get("identifiers"))
        )
    if list(by_type) == ["*"] and [_text(member) for member in by_type["*"]] == ["*"]:
        # type "*" with the identifier "*" is how the data source spells "Principal": "*"
        return _EVERYONE
    return closed_map(
        ((name, closed_list(ids, Complete.BUILT)) for name, ids in by_type.items()),
        Complete.BUILT,
    )


def _text(value: Value) -> str | None:
    return value.text if isinstance(value, Scalar) else None


def _conditions(blocks: Value | None, unknowns: Unknowns) -> Value | None:
    """``condition`` blocks as the mapping from operator to condition key to values."""
    if blocks is None or _is_empty_list(blocks):
        return absent(Complete.BUILT)
    if not isinstance(blocks, ListValue):
        return blocks
    if blocks.rest is not None:
        return _not_placed("condition blocks that were not resolved", (blocks,), unknowns)
    by_test: dict[str, dict[str, list[Value]]] = {}
    for block in blocks.items:
        test = block.get("test") if isinstance(block, MapValue) else None
        variable = block.get("variable") if isinstance(block, MapValue) else None
        operator = test.text if isinstance(test, Scalar) else None
        key = variable.text if isinstance(variable, Scalar) else None
        if operator is None or key is None or not isinstance(block, MapValue):
            return _not_placed(
                "the test or variable of a condition block is not known", (blocks,), unknowns
            )
        by_test.setdefault(operator, {}).setdefault(key, []).extend(
            _policy_variables(member) for member in _members(block.get("values"))
        )
    return closed_map(
        (
            (
                operator,
                closed_map(
                    ((key, closed_list(values, Complete.BUILT)) for key, values in keys.items()),
                    Complete.BUILT,
                ),
            )
            for operator, keys in by_test.items()
        ),
        Complete.BUILT,
    )


def _members(value: Value | None) -> tuple[Value, ...]:
    """The members of a list argument; a list that is unknown as a whole is one member."""
    if value is None:
        return ()
    if isinstance(value, ListValue):
        return value.items if value.rest is None else (*value.items, value.rest)
    return (value,)


def _not_placed(detail: str, values: Sequence[Value], unknowns: Unknowns) -> Scalar:
    """An unknown part of a document that reads what ``values`` read."""
    reads = dict.fromkeys(read for value in values for read in reads_of(value))
    return unknowns.scalar(UnknownReason.EXPRESSION_NOT_IN_PLAN, detail, reads)
