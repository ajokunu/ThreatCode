"""The Cedar reading of ``permits_everything``: forbids under a clause, and the scope grammar.

Review G found that a forbid of every call under a clause was ignored, so the fact was
true where the clause decides it, and that text that is no Cedar scope
(``principalis User``, a template slot) was read as a scope. The scope grammar is the
one of https://docs.cedarpolicy.com/policies/syntax-grammar.html; a template slot is
"used in a policy template", and a template is no policy.
"""

from __future__ import annotations

import itertools
import random
import re

import pytest

from threatcode.agentcore import tc_facts
from threatcode.agentcore.normalize import UNKNOWN, cedar_permits_everything

# -- A forbid under a clause ----------------------------------------------------------------

PERMIT_RESOURCES = ("resource", 'resource == R::"a"')
PRINCIPALS = ("principal", 'principal == U::"x"', "principal is U", 'principal in G::"g"')
ACTIONS = ("action", 'action == Action::"x"', 'action in [Action::"x", Action::"y"]')
CLAUSES = ("", " when { true }", " unless { false }", " when { context.night }")


def _forbid_resources(permitted: str) -> tuple[str, ...]:
    return ("resource", permitted, 'resource == R::"b"')


GRID = [
    (permitted, permit_clause, principal, action, forbidden, forbid_clause)
    for permitted in PERMIT_RESOURCES
    for permit_clause in CLAUSES[:2]
    for principal in PRINCIPALS
    for action in ACTIONS
    for forbidden in dict.fromkeys(_forbid_resources(permitted))
    for forbid_clause in CLAUSES
]


def _expected(
    permitted: str, permit_clause: str, principal: str, action: str, forbidden: str, clause: str
) -> str:
    """The orchestrator's decision, for one permit that opens everything and one forbid."""
    covers = (
        principal == "principal" and action == "action" and forbidden in ("resource", permitted)
    )
    if covers and not clause:
        return tc_facts.FALSE
    if covers or permit_clause:
        # The clause of the forbid or of the permit decides, and it is not evaluated
        return UNKNOWN
    return tc_facts.TRUE


@pytest.mark.parametrize(
    ("permitted", "permit_clause", "principal", "action", "forbidden", "forbid_clause"), GRID
)
@pytest.mark.parametrize("forbid_first", [False, True], ids=["permit-first", "forbid-first"])
def test_a_forbid_with_or_without_a_clause_against_a_permit_of_everything(
    permitted: str,
    permit_clause: str,
    principal: str,
    action: str,
    forbidden: str,
    forbid_clause: str,
    forbid_first: bool,
) -> None:
    permit = f"permit(principal, action, {permitted}){permit_clause};"
    forbid = f"forbid({principal}, {action}, {forbidden}){forbid_clause};"
    text = f"{forbid}\n{permit}" if forbid_first else f"{permit}\n{forbid}"

    expected = _expected(permitted, permit_clause, principal, action, forbidden, forbid_clause)
    assert cedar_permits_everything(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Review G: the clause decides whether the forbid takes everything back
        (
            "permit(principal, action, resource); forbid(principal, action, resource) "
            "when { true };",
            UNKNOWN,
        ),
        (
            "permit(principal, action, resource); forbid(principal, action, resource) "
            "unless { false };",
            UNKNOWN,
        ),
        # One permit that only a forbid under a clause may take back, and one that is
        # taken back by none: everything is permitted
        (
            'permit(principal, action, resource); permit(principal, action, resource == R::"a"); '
            'forbid(principal, action, resource == R::"a") when { context.night };',
            tc_facts.TRUE,
        ),
        # Both may be taken back
        (
            'permit(principal, action, resource == R::"a"); permit(principal, action, resource);'
            " forbid(principal, action, resource) when { context.night };",
            UNKNOWN,
        ),
        # A forbid with no clause wins over one with a clause
        (
            "permit(principal, action, resource); forbid(principal, action, resource) when "
            "{ context.night }; forbid(principal, action, resource);",
            tc_facts.FALSE,
        ),
        # A permit under a clause and a forbid of it under a clause
        (
            "permit(principal, action, resource) when { context.day }; forbid(principal, action,"
            " resource) when { context.night };",
            UNKNOWN,
        ),
    ],
)
def test_forbids_under_a_clause_beside_more_policies(text: str, expected: str) -> None:
    assert cedar_permits_everything(text) == expected


# -- The scope grammar ----------------------------------------------------------------------

# The forms of each part of a scope that the grammar allows, besides the word alone
ENTITY_FORMS = ('U::"a"', 'A::B::"a b"', 'U :: "a"', 'U::""', 'U::"\\n\\t\\\\\\"\\0\\u{1F600}"')
PRINCIPAL_FORMS = (
    *(f"principal == {entity}" for entity in ENTITY_FORMS),
    *(f"principal in {entity}" for entity in ENTITY_FORMS),
    "principal is U",
    "principal is A::B",
    'principal is U in G::"g"',
    'principal\nis\tA :: B\nin\nG::"g"',
)
ACTION_FORMS = (
    'action == Action::"read"',
    'action in Action::"read"',
    'action in [Action::"read"]',
    'action in [Action::"read", A::B::"list"]',
    'action in[Action::"read",Action::"x"]',
)


@pytest.mark.parametrize("principal", PRINCIPAL_FORMS)
def test_every_principal_the_grammar_allows_is_read(principal: str) -> None:
    assert cedar_permits_everything(f"permit({principal}, action, resource);") == tc_facts.FALSE
    assert cedar_permits_everything(f"forbid({principal}, action, resource);") == tc_facts.FALSE


@pytest.mark.parametrize("action", ACTION_FORMS)
def test_every_action_the_grammar_allows_is_read(action: str) -> None:
    assert cedar_permits_everything(f"permit(principal, {action}, resource);") == tc_facts.FALSE


@pytest.mark.parametrize(
    "resource", [form.replace("principal", "resource") for form in PRINCIPAL_FORMS]
)
def test_every_resource_the_grammar_allows_is_read(resource: str) -> None:
    assert cedar_permits_everything(f"permit(principal, action, {resource});") == tc_facts.TRUE


# Parts that are no part of a scope, written for the principal; each is also tried as the
# resource. Every one of them makes the statement unknown.
MALFORMED_PARTS = (
    # Review G: one identifier, not the word and an operator
    "principalis User",
    'principalin G::"g"',
    'principal==U::"a"x',
    # Review G: template slots; a template is no policy
    "principal==?principal",
    "principal == ?principal",
    "principal in ?principal",
    "principal is U in ?principal",
    "principal == ?resource",
    # Operators without what they take, or with what they do not take
    "principal ==",
    "principal in",
    "principal is",
    'principal is in G::"g"',
    "principal is U in",
    "principal is U ==",
    'principal is U::"a"',
    "principal == U",
    'principal == "a"',
    "principal == U::a",
    'principal == U::"a"::B',
    'principal == ::"a"',
    'principal == U:"a"',
    'principal == U::"a" == U::"b"',
    'principal == U::"a" in G::"g"',
    'principal in [U::"a"]',
    'principal in U::"a", U::"b"',
    'principal like "*"',
    "principal has name",
    'principal != U::"a"',
    'principal = U::"a"',
    "principal U",
    "principal principal",
    # Reserved words are no identifiers
    "principal is if",
    "principal is in",
    'principal == true::"a"',
    'principal == is::"a"',
    'principal == A::in::"a"',
    'principal == __cedar::"a"',
    "principal is __cedar::U",
    # Strings: only the escapes Cedar knows, and only Unicode scalar values
    'principal == U::"\\q"',
    'principal == U::"\\x41"',
    'principal == U::"\\u{110000}"',
    'principal == U::"\\u{D800}"',
    'principal == U::"\\u{}"',
    'principal == U::"\\u{1234567}"',
    "principal == U::'a'",
    # Not the word
    "Principal",
    "principals",
    "?principal",
    "",
)
MALFORMED_ACTIONS = (
    "action is Action",
    'action is Action in Action::"x"',
    "action in []",
    'action in [Action::"x",]',
    'action in [,Action::"x"]',
    'action in [Action::"x" Action::"y"]',
    'action in [Action::"x"',
    'action == [Action::"x"]',
    "action in Action",
    "action == ?action",
    "actionin []",
    'action in [[Action::"x"]]',
)


@pytest.mark.parametrize("part", MALFORMED_PARTS)
@pytest.mark.parametrize("effect", ["permit", "forbid"])
def test_a_principal_or_resource_that_is_no_scope_part_is_unknown(effect: str, part: str) -> None:
    resource = re.sub(r"principal", "resource", part)
    for text in (
        f"{effect}({part}, action, resource);",
        f"{effect}(principal, action, {resource});",
        # Beside a policy that is read: the text may be more than Cedar
        f"permit(principal, action, resource); {effect}({part}, action, resource);",
        f"forbid(principal, action, resource); {effect}(principal, action, {resource});",
    ):
        assert cedar_permits_everything(text) == UNKNOWN, text


@pytest.mark.parametrize("action", MALFORMED_ACTIONS)
def test_an_action_that_is_no_scope_part_is_unknown(action: str) -> None:
    assert cedar_permits_everything(f"permit(principal, {action}, resource);") == UNKNOWN
    assert cedar_permits_everything(f"forbid(principal, {action}, resource);") == UNKNOWN


@pytest.mark.parametrize(
    "scope",
    [
        "principal, action",
        "principal, action, resource,",
        ", principal, action, resource",
        "principal,, action, resource",
        "principal action, resource",
        "principal, action, resource, context",
        "resource, action, principal",
        "principal, resource, action",
    ],
)
def test_a_scope_that_is_not_three_parts_in_order_is_unknown(scope: str) -> None:
    assert cedar_permits_everything(f"permit({scope});") == UNKNOWN


@pytest.mark.parametrize("clause", ["when {}", "when {   }", "unless {\n}", "when { // none\n}"])
def test_a_clause_with_nothing_in_it_is_unknown(clause: str) -> None:
    assert cedar_permits_everything(f"permit(principal, action, resource) {clause};") == UNKNOWN
    forbid = f'forbid(principal == U::"x", action, resource) {clause};'
    assert cedar_permits_everything(f"permit(principal, action, resource); {forbid}") == UNKNOWN


@pytest.mark.parametrize("space", ["\u00a0", "\u3000", "\u2028", "\x1c"])
def test_white_space_other_than_ascii_is_not_read(space: str) -> None:
    """Cedar may read some of it as white space; not reading it is the safe side."""
    for text in (
        f'permit(principal,{space}action, resource == U::"a");',
        f"permit{space}(principal, action, resource);",
        f"permit(principal, action, resource){space};",
        f"{space}permit(principal, action, resource);",
        f'@id("x"){space}permit(principal, action, resource);',
        f"permit(principal, action, resource);{space}",
        f'permit(principal, action, resource); forbid(principal == U::"x", action, resource)'
        f"{space}when {{ true }};",
    ):
        assert cedar_permits_everything(text) == UNKNOWN, repr(text)


def test_ascii_white_space_is_read_everywhere() -> None:
    text = '\v@id("x")\f\tpermit\r(\nprincipal ,\taction,resource\v)\f;\n'
    assert cedar_permits_everything(text) == tc_facts.TRUE


# -- Fuzzing against an independent reading of the grammar ---------------------------------

# The grammar of a scope as one regular expression: the oracle the reader is held to
_RESERVED = r"(?:true|false|if|then|else|in|like|has|is|__cedar)"
_IDENT = rf"(?!{_RESERVED}(?![A-Za-z0-9_]))[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_])"
_PATH = rf"{_IDENT}(?:\s*::\s*{_IDENT})*"
_STR = r'"(?:[^"\\]|\\(?:[nrt0\\\'"]|u\{[0-9A-Fa-f]{1,6}\}))*"'
_ENTITY = rf"{_PATH}\s*::\s*{_STR}"
_KEY = r"(?![A-Za-z0-9_])"


def _part(word: str) -> str:
    if word == "action":
        tail = rf"==\s*{_ENTITY}|in{_KEY}\s*(?:\[\s*{_ENTITY}(?:\s*,\s*{_ENTITY})*\s*\]|{_ENTITY})"
    else:
        tail = (
            rf"==\s*{_ENTITY}|in{_KEY}\s*{_ENTITY}|is{_KEY}\s*{_PATH}(?:\s*in{_KEY}\s*{_ENTITY})?"
        )
    return rf"(?P<{word}>{word}{_KEY}(?:\s*(?:{tail}))?)"


_SCOPE = re.compile(
    rf"\s*{_part('principal')}\s*,\s*{_part('action')}\s*,\s*{_part('resource')}\s*",
    re.ASCII,
)
_ESCAPE = re.compile(r"\\(?:u\{([0-9A-Fa-f]+)\}|.)", re.DOTALL)


def oracle(scope: str) -> re.Match[str] | None:
    """The scope as the grammar reads it; None when the grammar has no such scope."""
    match = _SCOPE.fullmatch(scope)
    if match is None:
        return None
    for escape in _ESCAPE.finditer(scope):
        if escape.group(1) is not None:
            code = int(escape.group(1), 16)
            if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                return None
    return match


FRAGMENTS = (
    "principal",
    "action",
    "resource",
    "==",
    "in",
    "is",
    "::",
    ",",
    "[",
    "]",
    "U",
    "Action",
    "A::B",
    '"a"',
    '"a b"',
    '"\\q"',
    '"\\u{61}"',
    '"\\""',
    "?principal",
    "?resource",
    "if",
    "true",
    "__cedar",
    "like",
    "has",
    "x",
    "@",
    ":",
    "=",
    "!=",
    "U::",
    '::"a"',
    "(",
    ")",
)
PARTS = {
    "principal": ("principal", *PRINCIPAL_FORMS, *MALFORMED_PARTS[:20]),
    "action": ("action", *ACTION_FORMS, *MALFORMED_ACTIONS),
    "resource": (
        "resource",
        *(form.replace("principal", "resource") for form in PRINCIPAL_FORMS),
        *(form.replace("principal", "resource") for form in MALFORMED_PARTS[:20]),
    ),
}


def _random_scope(chance: random.Random) -> str:
    joints = ("", " ", " ", "\n", "\t")
    if chance.random() < 0.5:
        fragments = [chance.choice(FRAGMENTS) for _ in range(chance.randint(1, 14))]
        return "".join(f"{fragment}{chance.choice(joints)}" for fragment in fragments)
    parts = [chance.choice(PARTS[word]) for word in ("principal", "action", "resource")]
    scope = ", ".join(parts)
    if chance.random() < 0.5:
        # One edit: drop, add or double a fragment somewhere
        position = chance.randrange(len(scope) + 1)
        edit = chance.choice(("drop", "add", "space"))
        if edit == "drop":
            scope = scope[:position] + scope[position + 1 :]
        elif edit == "add":
            scope = scope[:position] + chance.choice(FRAGMENTS) + scope[position:]
        else:
            scope = scope[:position] + chance.choice(joints) + scope[position:]
    return scope


def test_no_malformed_scope_gives_a_definite_answer() -> None:
    chance = random.Random(20261122)
    seen = {"definite": 0, "unknown": 0}
    for _ in range(30_000):
        scope = _random_scope(chance)
        for effect in ("permit", "forbid"):
            answer = cedar_permits_everything(f"{effect}({scope});")
            match = oracle(scope)
            if match is None:
                assert answer == UNKNOWN, scope
                seen["unknown"] += 1
                continue
            wide = match["principal"] == "principal" and match["action"] == "action"
            expected = tc_facts.TRUE if effect == "permit" and wide else tc_facts.FALSE
            assert answer == expected, scope
            seen["definite"] += 1
    # The fuzzing reaches both sides of the grammar
    assert min(seen.values()) > 1000, seen


def test_the_oracle_agrees_with_the_listed_forms() -> None:
    """The oracle itself reads what the lists say: every form, and no malformed part."""
    for principal, action in itertools.product(
        ("principal", *PRINCIPAL_FORMS), ("action", *ACTION_FORMS)
    ):
        assert oracle(f"{principal}, {action}, resource"), (principal, action)
    for part in MALFORMED_PARTS:
        assert not oracle(f"{part}, action, resource"), part
    for action in MALFORMED_ACTIONS:
        assert not oracle(f"principal, {action}, resource"), action
