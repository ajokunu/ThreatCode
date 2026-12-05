#!/usr/bin/env python3
"""The checks behind scripts/regen_terraform_fixtures.sh.

Usage, as the shell script calls it:

    terraform_fixture_checks.py sources DIR
    terraform_fixture_checks.py lock LOCKFILE VERSION
    terraform_fixture_checks.py provider-pin PLAN VERSION
    terraform_fixture_checks.py offline PLAN
    terraform_fixture_checks.py same-plan COMMITTED GENERATED
    terraform_fixture_checks.py provenance PLAN OUT SOURCE VERSION DATE

Every command exits 0 when its check holds and 1 when it does not, with the reasons on
stderr. Only the standard library is used, and the syntax is that of Python 3.9, so
that whatever ``python3`` is on PATH can run it.

``sources`` decides whether Terraform may read a fixture at all. It does not match
lines of text: it reads the files as HCL reads them, into blocks with their labels, so
that ``data "external" "x" {}``, ``data external x {}`` and ``data  "external""x"{}``
are the same block to it. What is not on a list here is refused:

- top-level blocks: only the ones in ``ALLOWED_BLOCKS``;
- data sources: only the types in ``ALLOWED_DATA_SOURCES``, which are computed locally;
- resources: only types of the ``aws`` provider, with no provisioner;
- providers: exactly one ``provider "aws"`` block, in the root ``main.tf``, with every
  ``skip_*`` switch set to true and nothing but the arguments of
  ``ALLOWED_PROVIDER_ARGUMENTS`` (no credentials, no proxy, no endpoint, no nested
  block); ``required_providers`` may name ``aws`` from ``hashicorp/aws`` and nothing
  else, written in the one form ``aws = { source = "hashicorp/aws", version = "..." }``;
  a ``provider`` meta-argument may only say ``aws``, and a module takes no
  ``providers`` argument;
- modules: only local directories below the fixture (``./name``, with no ``..`` in it);
- functions: only the ones in ``ALLOWED_FUNCTIONS``, which compute a value from their
  arguments and nothing else. A fixture is committed, so a function that reads a file
  (``file``, ``templatefile``, ``fileset``), a path of this machine (``abspath``,
  ``pathexpand``), the clock or a random source would put what it reads into the
  repository. They are looked for in every argument of every block, also inside the
  ``${...}`` and ``%{...}`` of a string;
- names of the run: ``path.module``, ``path.root``, ``path.cwd`` and
  ``terraform.workspace`` are refused for the same reason;
- no backend and no cloud block.

The reader here is not Terraform's, so the check is only as good as their agreement on
where a string or a comment ends and on what a string says: where the two disagree, a
block that Terraform sees can lie inside what this reader takes for text, and a name
that is compared here can be another name to Terraform. (A heredoc whose marker holds a
dash, ``<<A-B``, was once read here with the marker ``A``, so it ran on past its end
and over a ``data "external"`` block that followed. The module source
``"./a\\u002f..\\u002f..\\u002fm"`` was once read here as a directory below the
fixture, while Terraform decodes the escapes and leaves the fixture.) The sources may
therefore only use the part of the syntax on which there is nothing to disagree about,
and the rest is refused:

- only printable ASCII characters, tabs and line feeds;
- only ``#`` comments;
- no heredocs: text is written as a quoted string or with ``jsonencode``;
- a quoted string ends on the line it starts on, with every ``${...}`` in it, and a
  ``${...}`` holds no comment;
- in a quoted string only the escapes of ``ESCAPES``, which are decoded here as HCL
  decodes them; ``\\uNNNN`` and ``\\UNNNNNNNN`` spell a character without writing it;
- brackets match, every block is closed, and no ``terraform``, ``provider``,
  ``resource``, ``data`` or ``module`` block stands inside another block;
- an entry of ``required_providers`` has the one form above: HCL also lets an object
  be written with ``:`` for ``=`` and with a key that is an expression
  (``("source")``), and a search for ``source =`` does not find those.

With these rules no line starts inside a string or a comment, for this reader and for
Terraform alike, the two agree on where each block ends, and every name that is
compared here is the name Terraform reads.

``lock`` is the second line of defence, and it is Terraform's own reading. The lock
file that ``terraform init`` leaves names every provider the configuration needs, also
one that a block this reader missed pulls in. ``init`` downloads providers and runs
nothing of the configuration; a lock file that names anything but the pinned provider
stops the run before ``validate`` and ``plan``, and ``plan`` is where a data source
would run.

``same-plan`` compares two plans without what differs between two runs over the same
sources (``VARIES_BETWEEN_RUNS``), and nothing else.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The data source types a fixture may use: they are computed locally and call no API
ALLOWED_DATA_SOURCES = frozenset({"aws_iam_policy_document"})

# The blocks a fixture may have at the top level of a file
ALLOWED_BLOCKS = frozenset(
    {"terraform", "provider", "variable", "locals", "output", "resource", "data", "module"}
)

# Blocks that Terraform only knows at the top level of a file. One of them inside
# another block means that this reader and Terraform do not agree on where a block ends.
TOP_LEVEL_ONLY = frozenset({"terraform", "provider", "resource", "data", "module"})

# The one provider, and the prefix of its resource types
PROVIDER = "aws"
PROVIDER_SOURCE = "hashicorp/aws"
PROVIDER_FULL_NAME = "registry.terraform.io/hashicorp/aws"

# The provider switches that keep a plan from calling AWS
SKIPS = (
    "skip_credentials_validation",
    "skip_requesting_account_id",
    "skip_metadata_api_check",
    "skip_region_validation",
)

# Provider arguments and blocks that configure credentials, by the start of their name
CREDENTIALS = ("profile", "access_key", "secret_key", "token", "assume_role", "shared_")

# Everything a provider block may hold: the region and the switches above. A proxy, a
# CA bundle or an endpoint would decide where the provider connects to; nothing else is
# needed to plan offline, so nothing else is allowed.
ALLOWED_PROVIDER_ARGUMENTS = frozenset(("region",) + SKIPS)

# The functions a fixture may call. Each computes its result from its arguments alone:
# none reads a file, a directory, the environment, the clock or a random source.
ALLOWED_FUNCTIONS = frozenset(
    {
        "coalesce",
        "compact",
        "concat",
        "contains",
        "distinct",
        "element",
        "flatten",
        "format",
        "join",
        "jsondecode",
        "jsonencode",
        "keys",
        "length",
        "lookup",
        "lower",
        "merge",
        "range",
        "replace",
        "split",
        "substr",
        "tolist",
        "tomap",
        "toset",
        "tostring",
        "upper",
        "values",
        "zipmap",
    }
)

# What is written like a call in a type constraint: list(string), object({...})
TYPE_CONSTRUCTORS = frozenset({"list", "map", "object", "optional", "set", "tuple"})

# Names that stand for the machine or the run a plan is made on, and not for anything
# the sources state: path.module, path.root, path.cwd, terraform.workspace
RUN_NAMES = frozenset({"path", "terraform"})

# The parts of ``terraform show -json`` that differ between two runs over the same
# sources, and how. Two plans are the same fixture if they are equal without these.
VARIES_BETWEEN_RUNS = {
    "timestamp": "the time the plan was made",
    "relevant_attributes": "the order of its entries; the entries themselves are the same",
}

_OPENING = "{[("
_CLOSING = "}])"

# The backslash escapes a quoted string may hold, and the character each one stands
# for in HCL. The two that HCL knows besides, \uNNNN and \UNNNNNNNN, are refused: they
# spell a character that the file does not show.
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}

# The keys an entry of required_providers may have
REQUIREMENT_KEYS = frozenset({"source", "version"})

# What Terraform accepts as the name of a block, a resource type or a data source type
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


# -- Reading HCL -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    """One token of an HCL file.

    ``kind`` is "ident", "string", "newline" or "punct". ``text`` is the identifier, the
    content of the string, or the character. A string that holds a template (``${...}``)
    has no content that can be compared: its ``literal`` is False.
    """

    kind: str
    text: str
    line: int
    literal: bool = True
    # For a string: the tokens of the expressions inside its ``${...}`` and ``%{...}``
    inner: tuple[Token, ...] = ()


@dataclass
class Attribute:
    """``name = value`` in a body."""

    name: str
    value: list[Token]
    line: int


@dataclass
class Block:
    """``kind label label { body }``; a label that is not a plain name is None."""

    kind: str
    labels: list[str | None]
    line: int
    body: list[Attribute | Block] = field(default_factory=list)


def scan(text: str) -> tuple[list[Token], list[str]]:
    """Split an HCL file into tokens; also return what it holds that is refused.

    What is refused is still stepped over, so that one run reports every problem of a
    file. A file with a problem is never accepted, whatever its tokens say.
    """
    tokens: list[Token] = []
    problems: list[str] = [
        f"line {number}: a character that is not printable ASCII, a tab or a line feed"
        for number, content in enumerate(text.split("\n"), start=1)
        if not all(char == "\t" or " " <= char <= "~" for char in content)
    ]
    position = 0
    line = 1
    length = len(text)
    while position < length:
        char = text[position]
        if char == "\n":
            tokens.append(Token("newline", "\n", line))
            line += 1
            position += 1
        elif char in " \t":
            position += 1
        elif char == "#":
            position = _line_end(text, position)
        elif text.startswith("//", position) or text.startswith("/*", position):
            problems.append(f"line {line}: only '#' comments are allowed")
            if text.startswith("/*", position):
                end = text.find("*/", position)
                end = length if end < 0 else end + 2
            else:
                end = _line_end(text, position)
            line += text.count("\n", position, end)
            position = end
        elif char == '"':
            end, content, decoded, spans = _string(text, position)
            if not decoded:
                problems.append(
                    f'line {line}: only the escapes \\n, \\r, \\t, \\" and \\\\ are allowed in '
                    "a string"
                )
            if end < 0:
                problems.append(f"line {line}: a string that does not end on its line")
                end = _line_end(text, position)
            inner: list[Token] = []
            for first, last in spans:
                # What stands inside a template sequence is an expression of its own
                found, refused = scan(text[first:last])
                inner.extend(Token(t.kind, t.text, line, t.literal, t.inner) for t in found)
                problems.extend(f"line {line}:{problem.split(':', 1)[1]}" for problem in refused)
            tokens.append(Token("string", content or "", line, content is not None, tuple(inner)))
            position = end
        elif text.startswith("<<", position):
            problems.append(
                f"line {line}: heredocs are not allowed (write the text as a quoted string "
                "or with jsonencode)"
            )
            position += 2
        elif char.isalpha() or char == "_":
            end = position + 1
            while end < length and (text[end].isalnum() or text[end] in "_-"):
                end += 1
            tokens.append(Token("ident", text[position:end], line))
            position = end
        else:
            tokens.append(Token("punct", char, line))
            position += 1
    return tokens, problems


def read_exactly(path: Path) -> str:
    """The text of a file as its bytes spell it: no line end is turned into another.

    Bytes that are not UTF-8 become a character that ``scan`` refuses.
    """
    return path.read_bytes().decode("utf-8", errors="replace")


def _line_end(text: str, position: int) -> int:
    end = text.find("\n", position)
    return len(text) if end < 0 else end


def _string(text: str, start: int) -> tuple[int, str | None, bool, list[tuple[int, int]]]:
    """Read a quoted string that opens at ``start``.

    Return the position after its closing quote, or -1 if it does not end on the line
    it starts on; its content, or None if it holds a template sequence; whether
    every backslash escape in it, and in the strings of its template sequences, is one
    of ``ESCAPES``; and where the inside of each of its template sequences starts and
    ends. Only with every escape known is the content the text that HCL reads: any
    other escape is stepped over as the character after the backslash, and the caller
    refuses it.
    """
    position = start + 1
    length = len(text)
    content: list[str] = []
    literal = True
    decoded = True
    spans: list[tuple[int, int]] = []
    while position < length:
        char = text[position]
        if char == "\n":
            return -1, None, decoded, spans
        if char == '"':
            return position + 1, "".join(content) if literal else None, decoded, spans
        if char == "\\" and position + 1 < length and text[position + 1] != "\n":
            escaped = text[position + 1]
            if escaped not in ESCAPES:
                decoded = False
            content.append(ESCAPES.get(escaped, escaped))
            position += 2
        elif char in "$%" and text.startswith(char + char + "{", position):
            # "$${" and "%%{" are the escaped forms: literal text
            content.append(char + "{")
            position += 3
        elif char in "$%" and text.startswith("{", position + 1):
            literal = False
            inside = position + 2
            position, inner_decoded = _template(text, inside)
            decoded = decoded and inner_decoded
            if position < 0:
                return -1, None, decoded, spans
            spans.append((inside, position - 1))
        else:
            content.append(char)
            position += 1
    return -1, None, decoded, spans


def _template(text: str, position: int) -> tuple[int, bool]:
    """Skip a template sequence whose opening brace was read; -1 if its line ends first.

    A comment or a heredoc inside the sequence would end it elsewhere for Terraform
    than for the braces counted here, so the first character of one ends it as not
    closed. The second part of the result says whether every escape in the strings of
    the sequence is one of ``ESCAPES``; see ``_string``.
    """
    depth = 1
    length = len(text)
    decoded = True
    while position < length:
        char = text[position]
        if char in "\n#" or text.startswith(("//", "/*", "<<"), position):
            return -1, decoded
        if char == '"':
            position, _, inner_decoded, _ = _string(text, position)
            decoded = decoded and inner_decoded
            if position < 0:
                return -1, decoded
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return position + 1, decoded
        position += 1
    return -1, decoded


def parse(tokens: list[Token], problems: list[str]) -> list[Attribute | Block]:
    """Group the tokens of a file into its attributes and blocks."""
    body, position = _body(tokens, 0, problems, None)
    if position < len(tokens):
        problems.append(f"line {tokens[position - 1].line}: a closing brace without a block")
    return body


def _body(
    tokens: list[Token], position: int, problems: list[str], opened: Token | None
) -> tuple[list[Attribute | Block], int]:
    """Read statements until the brace that closes the body; return them and where it ends.

    ``opened`` is the first token of the block the body belongs to; None for a file.
    """
    statements: list[Attribute | Block] = []
    count = len(tokens)
    while position < count:
        token = tokens[position]
        if token.kind == "newline":
            position += 1
            continue
        if token.kind == "punct" and token.text == "}":
            return statements, position + 1
        following = tokens[position + 1] if position + 1 < count else None
        named = token.kind in ("ident", "string")
        if named and following is not None and (following.kind, following.text) == ("punct", "="):
            value, position = _value(tokens, position + 2, problems)
            statements.append(Attribute(token.text if token.literal else "", value, token.line))
            continue
        cursor = position + 1
        labels: list[str | None] = []
        while cursor < count and tokens[cursor].kind in ("ident", "string"):
            labels.append(tokens[cursor].text if tokens[cursor].literal else None)
            cursor += 1
        opens = cursor < count and (tokens[cursor].kind, tokens[cursor].text) == ("punct", "{")
        if token.kind == "ident" and opens:
            block = Block(token.text, labels, token.line)
            block.body, position = _body(tokens, cursor + 1, problems, token)
            statements.append(block)
            continue
        problems.append(f"line {token.line}: cannot read the statement at {token.text!r}")
        while position < count and tokens[position].kind != "newline":
            position += 1
    if opened is not None:
        # The file ends inside the block: what this reader took for its body may be
        # blocks of their own to Terraform
        problems.append(f"line {opened.line}: a {opened.text} block that is not closed")
    return statements, position


def _value(tokens: list[Token], position: int, problems: list[str]) -> tuple[list[Token], int]:
    """The tokens of an attribute value: up to the end of its line, brackets balanced.

    A value runs over lines while a bracket is open. A bracket that is closed by one of
    another kind, or that is not opened, is refused: counting it either way could take
    the brace that closes a block for a part of the value, or the reverse.
    """
    value: list[Token] = []
    closers: list[str] = []
    while position < len(tokens):
        token = tokens[position]
        if token.kind == "punct" and token.text in _OPENING:
            closers.append(_CLOSING[_OPENING.index(token.text)])
        elif token.kind == "punct" and token.text in _CLOSING:
            if not closers and token.text == "}":
                # The brace that closes a body written on one line
                break
            if not closers or closers.pop() != token.text:
                problems.append(f"line {token.line}: brackets that do not match")
        elif token.kind == "newline" and not closers:
            break
        value.append(token)
        position += 1
    if closers:
        line = value[0].line if value else tokens[-1].line
        problems.append(f"line {line}: a value whose brackets are not closed")
    return value, position


# -- The sources of a fixture ----------------------------------------------------------------


def check_sources(root: Path) -> list[str]:
    """Say why the .tf files below ``root`` are not safe to plan; nothing if they are."""
    problems: list[str] = []
    providers = 0
    for path in sorted(root.rglob("*.tf")):
        name = path.relative_to(root).as_posix()
        found: list[str] = []
        tokens, refused = scan(read_exactly(path))
        found.extend(refused)
        try:
            statements = parse(tokens, found)
        except RecursionError:
            found.append("blocks nested too deeply to read")
            statements = []
        for statement in statements:
            if isinstance(statement, Attribute):
                found.append(f"line {statement.line}: an argument outside of a block")
                continue
            if statement.kind == "provider":
                providers += 1
            found.extend(_check_block(statement, name))
            found.extend(_check_expressions(statement))
            found.extend(_check_provider_choice(statement))
            found.extend(
                f"line {inner.line}: a {inner.kind} block inside a {statement.kind} block"
                for inner in _blocks_below(statement)
                if inner.kind in TOP_LEVEL_ONLY
            )
        problems.extend(f"{name}: {problem}" for problem in dict.fromkeys(found))
    if providers != 1:
        problems.append(f"expected exactly one provider block, found {providers}")
    return problems


def _check_block(block: Block, file_name: str) -> list[str]:
    kind = block.kind
    label = block.labels[0] if block.labels else None
    if label is not None and _NAME.fullmatch(label) is None:
        # Text with a tab or a line end in it (an escape wrote it) is no type name
        label = None
    shown = label if label is not None else "(not a plain name)"
    if kind not in ALLOWED_BLOCKS:
        return [f"{kind} blocks are not allowed"]
    if kind == "data":
        if label not in ALLOWED_DATA_SOURCES:
            return [f"data source {shown} is not allowed (it may call an API)"]
    elif kind == "resource":
        problems = []
        if label is None or not label.startswith(f"{PROVIDER}_"):
            problems.append(f"resource type {shown} is not allowed (only {PROVIDER}_ types are)")
        if any(inner.kind in ("provisioner", "connection") for inner in _blocks_below(block)):
            problems.append("a provisioner or connection block is not allowed")
        return problems
    elif kind == "module":
        return _check_module(block)
    elif kind == "terraform":
        return _check_settings(block)
    elif kind == "provider":
        return _check_provider(block, shown, file_name)
    return []


def _check_expressions(block: Block) -> list[str]:
    """Say what the arguments of a block, at any depth, call or name that is not allowed."""
    problems: list[str] = []
    pending = [block]
    while pending:
        current = pending.pop()
        for statement in current.body:
            if isinstance(statement, Block):
                pending.append(statement)
            else:
                problems.extend(_check_expression(statement.value))
    return problems


def _check_expression(tokens: list[Token] | tuple[Token, ...]) -> list[str]:
    """The functions and names of one expression that are on no list.

    A call is a name followed by an opening parenthesis. The expressions inside the
    template sequences of a string are read the same way.
    """
    problems: list[str] = []
    count = len(tokens)
    for index, token in enumerate(tokens):
        if token.kind == "string" and token.inner:
            problems.extend(_check_expression(token.inner))
        if token.kind != "ident":
            continue
        before = tokens[index - 1] if index else None
        after = tokens[index + 1] if index + 1 < count else None
        follows_dot = before is not None and (before.kind, before.text) == ("punct", ".")
        if after is not None and (after.kind, after.text) == ("punct", "("):
            if token.text not in ALLOWED_FUNCTIONS and token.text not in TYPE_CONSTRUCTORS:
                problems.append(
                    f"line {token.line}: the function {token.text} is not allowed (only "
                    "functions that compute from their arguments are; one that reads a "
                    "file, a path, the environment or the clock is not)"
                )
        elif (
            token.text in RUN_NAMES
            and not follows_dot
            and after is not None
            and (after.kind, after.text) == ("punct", ".")
        ):
            problems.append(
                f"line {token.line}: {token.text}.* names the machine or the run a plan "
                "is made on and is not allowed"
            )
    return problems


def _check_provider_choice(block: Block) -> list[str]:
    """A ``provider`` meta-argument may only say ``aws``; a module takes no ``providers``."""
    problems: list[str] = []
    for statement in block.body:
        if not isinstance(statement, Attribute):
            continue
        if statement.name == "providers" and block.kind == "module":
            problems.append(
                f"line {statement.line}: a providers argument on a module is not allowed"
            )
        elif statement.name == "provider" and block.kind in ("resource", "data"):
            if [(token.kind, token.text) for token in statement.value] != [("ident", PROVIDER)]:
                problems.append(
                    f"line {statement.line}: the provider argument of a {block.kind} may only "
                    f"be {PROVIDER}"
                )
    return problems


def _blocks_below(block: Block) -> list[Block]:
    found: list[Block] = []
    pending = [block]
    while pending:
        current = pending.pop()
        for statement in current.body:
            if isinstance(statement, Block):
                found.append(statement)
                pending.append(statement)
    return found


def _check_module(block: Block) -> list[str]:
    sources = [s for s in block.body if isinstance(s, Attribute) and s.name == "source"]
    if len(sources) != 1:
        return ["a module block must have one source"]
    source = _literal(sources[0].value)
    # A path below the fixture: "./a/../../b" starts with "./" and leaves it all the same
    if source is None or not source.startswith("./") or ".." in source.split("/"):
        return [f"module or provider source {source or '(an expression)'} is not local"]
    return []


def _check_settings(block: Block) -> list[str]:
    """The ``terraform`` block: no backend, no cloud, and no provider but the pinned one."""
    problems: list[str] = []
    for statement in block.body:
        if not isinstance(statement, Block):
            continue
        if statement.kind in ("backend", "cloud"):
            problems.append("a backend or cloud block is not allowed")
        elif statement.kind == "required_providers":
            named: list[str] = []
            for entry in statement.body:
                if isinstance(entry, Block):
                    problems.append("required_providers must hold arguments only")
                    continue
                named.append(entry.name)
                if entry.name != PROVIDER:
                    problems.append(f"provider {entry.name or '(not a plain name)'} is not allowed")
                    continue
                requirement = _requirement(entry.value)
                if requirement is None or "source" not in requirement:
                    problems.append(
                        f"line {entry.line}: a required_providers entry must be written as "
                        f'{PROVIDER} = {{ source = "{PROVIDER_SOURCE}", version = "..." }}'
                    )
                elif requirement["source"] != PROVIDER_SOURCE:
                    problems.append(
                        f"module or provider source {requirement['source']} is not local"
                    )
            if len(named) != len(set(named)):
                problems.append("required_providers names a provider twice")
    return problems


def _requirement(value: list[Token]) -> dict[str, str] | None:
    """The keys of a ``required_providers`` entry; None unless it has the one plain form.

    The form is an object of ``key = "text"`` pairs, one per line or separated by
    commas, with each key of ``REQUIREMENT_KEYS`` at most once, written as a bare name
    or as a plain string. HCL accepts more than that (``:`` for ``=``, a key in
    parentheses or with a template in it, which Terraform evaluates), so anything else
    is refused, not searched for the key that matters.
    """
    # Kind and text of each token; a string with a template in it has no text
    tokens = [
        (token.kind, token.text if token.literal else None)
        for token in value
        if token.kind != "newline"
    ]
    if len(tokens) < 2 or tokens[0] != ("punct", "{") or tokens[-1] != ("punct", "}"):
        return None
    found: dict[str, str] = {}
    position = 1
    last = len(tokens) - 1
    while position < last:
        if position + 3 > last:
            return None
        (_, key), equals, (text_kind, text) = tokens[position : position + 3]
        # A key that is punctuation (an expression in parentheses) or has no text is
        # on no list
        if key is None or key not in REQUIREMENT_KEYS or key in found:
            return None
        if equals != ("punct", "=") or text_kind != "string" or text is None:
            return None
        found[key] = text
        position += 3
        if position < last and tokens[position] == ("punct", ","):
            position += 1
    return found


def _check_provider(block: Block, shown: str, file_name: str) -> list[str]:
    problems: list[str] = []
    if block.labels != [PROVIDER]:
        problems.append(f"provider {shown} is not allowed")
    if file_name != "main.tf":
        problems.append("the provider block belongs in the root main.tf")
    arguments = {s.name: s.value for s in block.body if isinstance(s, Attribute)}
    for skip in SKIPS:
        value = arguments.get(skip, [])
        if [(token.kind, token.text) for token in value] != [("ident", "true")]:
            problems.append(f"the provider block must set {skip} = true")
    names = [s.name if isinstance(s, Attribute) else s.kind for s in block.body]
    if any(name.startswith(CREDENTIALS) for name in names):
        problems.append("the provider block must not configure credentials")
    for statement in block.body:
        name = statement.name if isinstance(statement, Attribute) else statement.kind
        if isinstance(statement, Block) or name not in ALLOWED_PROVIDER_ARGUMENTS:
            if not name.startswith(CREDENTIALS):
                problems.append(
                    f"line {statement.line}: the provider block may only set region and the "
                    f"skip switches, not {name or '(not a plain name)'}"
                )
    return problems


def _literal(value: list[Token]) -> str | None:
    """The text of a value that is one plain string; None for anything else."""
    if len(value) == 1 and value[0].kind == "string" and value[0].literal:
        return value[0].text
    return None


# -- The lock file that "terraform init" leaves ------------------------------------------------


def check_lock(path: Path, version: str) -> list[str]:
    """Say why a lock file is not that of the pinned provider alone; nothing if it is.

    The lock file names every provider the configuration needs, as Terraform read it.
    """
    if not path.is_file():
        return ["terraform init left no lock file"]
    tokens, problems = scan(read_exactly(path))
    try:
        statements = parse(tokens, problems)
    except RecursionError:
        return [*problems, "blocks nested too deeply to read"]
    providers: list[Block] = []
    for statement in statements:
        if isinstance(statement, Block) and statement.kind == "provider":
            providers.append(statement)
        else:
            problems.append(f"line {statement.line}: only provider blocks are expected")
    names = [block.labels[0] if len(block.labels) == 1 else None for block in providers]
    if names != [PROVIDER_FULL_NAME]:
        shown = ", ".join(name or "(not a plain name)" for name in names) or "none"
        problems.append(
            f"the configuration needs the providers {shown}; only {PROVIDER_FULL_NAME} is allowed"
        )
        return problems
    pinned = [
        _literal(statement.value)
        for statement in providers[0].body
        if isinstance(statement, Attribute) and statement.name == "version"
    ]
    if pinned != [version]:
        shown = ", ".join(found or "(an expression)" for found in pinned) or "no version"
        problems.append(f"the lock file pins {PROVIDER_FULL_NAME} to {shown}, not to {version}")
    return problems


# -- A generated plan ------------------------------------------------------------------------


def load(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    if not isinstance(plan, dict):
        raise ValueError(f"{path} is not a JSON object")
    return plan


def pins_provider(plan: dict[str, Any], version: str) -> bool:
    """Whether the root module pins the AWS provider to ``version`` and nothing else."""
    providers = plan["configuration"]["provider_config"]
    pinned = {
        name: config.get("version_constraint")
        for name, config in providers.items()
        if config.get("full_name") == PROVIDER_FULL_NAME and "module_address" not in config
    }
    return bool(pinned) and set(pinned.values()) == {version}


def is_offline(plan: dict[str, Any]) -> bool:
    """Whether the plan shows what ``check_sources`` read from the text.

    One provider, with every ``skip_*`` switch a constant true, and no data source but
    the allowed ones.
    """
    config = plan["configuration"]
    providers = config["provider_config"]
    if list(providers) != [PROVIDER]:
        return False
    expressions = providers[PROVIDER].get("expressions", {})
    if any(expressions.get(skip) != {"constant_value": True} for skip in SKIPS):
        return False
    return set(_data_sources(config["root_module"])) <= ALLOWED_DATA_SOURCES


def _data_sources(module: dict[str, Any]) -> list[str]:
    found: list[str] = []
    pending = [module]
    while pending:
        current = pending.pop()
        for resource in current.get("resources", []):
            if resource.get("mode") == "data":
                found.append(str(resource.get("type")))
        for call in current.get("module_calls", {}).values():
            pending.append(call.get("module", {}))
    return found


def without_what_varies(plan: dict[str, Any]) -> dict[str, Any]:
    """A plan without the parts that differ between two runs over the same sources.

    Exactly the parts ``VARIES_BETWEEN_RUNS`` names: the timestamp is left out, and the
    entries of ``relevant_attributes`` are put in one order.
    """
    stable = {key: value for key, value in plan.items() if key != "timestamp"}
    relevant = stable.get("relevant_attributes")
    if isinstance(relevant, list):
        stable["relevant_attributes"] = sorted(
            relevant, key=lambda entry: json.dumps(entry, sort_keys=True)
        )
    return stable


def same_plan(committed: dict[str, Any], generated: dict[str, Any]) -> bool:
    """Whether two plans are the same fixture: equal but for what varies between runs."""
    return without_what_varies(committed) == without_what_varies(generated)


def provenance(plan: dict[str, Any], source: str, version: str, date: str) -> dict[str, Any]:
    """What is recorded beside a fixture about how it was made."""
    return {
        "generated_by": "scripts/regen_terraform_fixtures.sh",
        "date": date,
        "terraform_version": plan["terraform_version"],
        "provider": {"source": PROVIDER_FULL_NAME, "version": version},
        "source": source,
        "commands": [
            "terraform init -input=false",
            "terraform validate",
            "terraform plan -refresh=false -input=false -lock=false -out=tfplan",
            "terraform show -json tfplan",
            "python3 -m json.tool --indent 2 --no-ensure-ascii",
        ],
        "varies_between_runs": dict(VARIES_BETWEEN_RUNS),
        "note": (
            "Real Terraform output, reformatted only by indentation. Planned offline with mock "
            "credentials and never applied, so every provider-computed attribute is unknown. "
            "Generating it again gives the same plan but for the fields under "
            "varies_between_runs; the script keeps the committed file when nothing else differs."
        ),
    }


def write_provenance(plan_path: str, out_path: str, source: str, version: str, date: str) -> None:
    """Write the provenance of a fixture, keeping its date when nothing else changed."""
    record = provenance(load(plan_path), source, version, date)
    out = Path(out_path)
    if out.exists():
        try:
            existing = json.loads(out.read_text(encoding="utf-8"))
        except ValueError:
            existing = None
        if isinstance(existing, dict) and {**existing, "date": date} == record:
            return
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")


# -- Command line ----------------------------------------------------------------------------


def main(arguments: list[str]) -> int:
    command, rest = (arguments[0], arguments[1:]) if arguments else ("", [])
    if command == "sources" and len(rest) == 1:
        problems = check_sources(Path(rest[0]))
        for problem in problems:
            print(f"regen_terraform_fixtures: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if command == "lock" and len(rest) == 2:
        problems = check_lock(Path(rest[0]), rest[1])
        for problem in problems:
            print(f"regen_terraform_fixtures: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if command == "provider-pin" and len(rest) == 2:
        return 0 if pins_provider(load(rest[0]), rest[1]) else 1
    if command == "offline" and len(rest) == 1:
        return 0 if is_offline(load(rest[0])) else 1
    if command == "same-plan" and len(rest) == 2:
        return 0 if same_plan(load(rest[0]), load(rest[1])) else 1
    if command == "provenance" and len(rest) == 5:
        write_provenance(*rest)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
