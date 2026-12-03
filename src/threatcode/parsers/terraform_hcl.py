"""Terraform HCL parser: a directory of .tf, .tofu and .tf.json files is one module.

``parse_directory`` reads every Terraform file directly inside a directory as one module, so a
reference from ``main.tf`` to a subnet in ``network.tf`` resolves.
``parse_file`` and ``parse_text`` read one file with only that file's variables and locals.

What the parser does with a module

- Variables come from ``terraform.tfvars`` and ``*.auto.tfvars`` first, then the variable's
  default, then (inside a followed module) the input the calling ``module`` block passes.
  A variable with none of these is unknown, never absent, and never a guess.
- Locals, simple interpolations and ternaries are evaluated when everything they use is known;
  see ``_hcl_eval`` for what evaluates.
  Every value that cannot be known is a :class:`~threatcode.values.Unknown`, including every
  attribute of another resource, so a rule never reads ``${var.x}`` as text.
- References become ``ParsedResource.references`` (attribute path to reference strings) and
  ``depends_on`` becomes ``dependencies``.
  Indexes and splats are dropped so a reference names every instance of a counted resource.
- ``count``, ``for_each``, ``depends_on``, ``lifecycle`` and ``provider`` move to
  ``ParsedResource.meta`` and are never rule-visible properties.
  A ``count`` of 0 (or an empty ``for_each``) creates nothing and the resource is dropped,
  whether it comes from a literal, a local, ``tfvars`` or a variable default; a ``count`` that
  is not known keeps one node flagged in ``meta``.
  A default only counts as a value when nothing outside the repository can override it: in a
  followed module the caller is in the repository, so a default is what the module gets;
  in the module that is scanned itself a default may be replaced by ``-var``, ``-var-file`` or
  ``TF_VAR_*``, so the drop is reported as one ``hcl.default_disabled`` warning naming what was
  left out.
- A ``dynamic`` block becomes the repeated block it generates.
- ``module`` blocks with a local source (``./`` or ``../``) are followed with their inputs, and
  their resources are addressed ``module.<name>.<type>.<name>``.
  A remote module is not read: it is reported as ``hcl.module_call_skipped`` and the output is
  marked ``metadata["incomplete"]``, so an unanalysed root never reads as clean.
- ``data`` blocks become ``mode="data"`` nodes. A ``data.aws_iam_policy_document`` with literal
  statements renders to policy JSON for the references to its ``.json``.
- One unparseable file in a directory is a ``parse.failed`` error diagnostic and the other files
  still parse. A single file that cannot be parsed raises ``ParseError``.
- Limits keep an untrusted file cheap: values that evaluation builds are limited in size (see
  ``_hcl_eval``), locals, module inputs and outputs and policy documents may refer to each other
  ``MAX_NESTED_RESOLUTIONS`` levels deep, and each of them is worked out once. A value past a
  limit is ``Unknown`` and one ``hcl.evaluation_limit`` warning says so.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from threatcode.agentcore.kinds import TERRAFORM_PREFIX
from threatcode.agentcore.reserved import drop_planted_facts
from threatcode.constants import is_terraform_json_name, is_terraform_name
from threatcode.diagnostics import Diagnostic, Level, register_code
from threatcode.exceptions import ParseError
from threatcode.ir._build import (
    MAX_VALUE_DEPTH,
    Complete,
    Proof,
    ResolutionBudget,
    Unknowns,
    absent,
    budget_for,
    closed_list,
    closed_map,
    collect_references,
    known_scalar,
    open_list,
    open_map,
)
from threatcode.ir.addressing import strip_attribute_suffix
from threatcode.ir.attributes import Resolution, StandIn, UnitResolution
from threatcode.ir.iam import ROLE as IAM_ROLE
from threatcode.ir.resolved import (
    Certainty,
    Gap,
    GapReason,
    ListValue,
    MapValue,
    Scalar,
    UnknownReason,
    Value,
)
from threatcode.parsers import _hcl_adapter
from threatcode.parsers._hcl_adapter import HclBlock, HclDocument
from threatcode.parsers._hcl_eval import (
    MAX_COLLECTION_SIZE,
    MAX_EVALUATION_WORK,
    MAX_VALUE_LENGTH,
    NOT_BOUND,
    Context,
    IteratorContext,
    evaluate_value,
    has_unknown,
    string_references,
)
from threatcode.parsers._hcl_values import canonical_json
from threatcode.parsers._text import decode_input
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.loading import refuse_lone_surrogates
from threatcode.values import Unknown, is_unknown

logger = logging.getLogger(__name__)

register_code(
    "hcl.evaluation_limit",
    "A Terraform value was treated as unknown because evaluating it reached a size or depth limit",
)
register_code(
    "hcl.default_disabled",
    "Terraform resources were left out because a variable default sets their count to 0",
)
register_code(
    "hcl.key_not_a_name",
    "A value in a Terraform resource is treated as unknown because an object in it has a key "
    "that the parsed file may show for an expression",
)

# Followed modules: nesting depth and the total number of module instances read
MAX_MODULE_DEPTH = 8
MAX_MODULE_INSTANCES = 200
# A dynamic block with a known collection is expanded up to this many blocks
MAX_DYNAMIC_EXPANSION = 32
# All the blocks that the dynamic blocks of one resource expand to, nested ones included. Without
# a total, `dynamic` blocks nested N deep over 30 elements each build 30**N blocks.
MAX_DYNAMIC_BLOCKS = 256
# Keys of a known for_each recorded in resource meta
MAX_RECORDED_KEYS = 50
# Resolutions that may be open at once: a local, a module output, a data document or a module
# input being worked out, or the references inside one. A chain of locals that each name the
# previous one nests this deep, and every level costs about a dozen Python frames, so a longer
# chain is cut with Unknown instead of overflowing the stack.
MAX_NESTED_RESOLUTIONS = 24

_META_ARGUMENTS = ("count", "for_each", "depends_on", "lifecycle", "provider")
_MISSING = object()
_POLICY_DOCUMENT = "aws_iam_policy_document"
_POLICY_VERSION = "2012-10-17"
_TFVARS_NAMES = ("terraform.tfvars", "terraform.tfvars.json")
_AUTO_TFVARS_SUFFIXES = (".auto.tfvars", ".auto.tfvars.json")


# --- per-run state -----------------------------------------------------------------------


@dataclass
class _Miss:
    """A variable or local that had no value while an attribute was evaluated."""

    scope: str
    kind: str  # "var" or "local"
    name: str
    status: str  # "no_value" (declared, nothing supplied) or "undeclared"


@dataclass
class _Disabled:
    """A resource left out because the default of a variable of the scanned module disables it."""

    address: str
    variables: tuple[str, ...]
    file: str
    line: int | None


@dataclass
class _Session:
    """What one parse run shares: diagnostics, the module budget and evaluation counters."""

    diagnostics: list[Diagnostic] = field(default_factory=list)
    skipped_modules: list[dict[str, str]] = field(default_factory=list)
    followed_modules: list[str] = field(default_factory=list)
    instances: int = 0
    documents: dict[str, list[tuple[str, HclDocument]]] = field(default_factory=dict)
    # Counters reset around each attribute by begin() and read back by end()
    misses: list[_Miss] = field(default_factory=list)
    defaults: set[str] = field(default_factory=set)
    lookups: int = 0
    # Limits: resolutions open right now, how many were cut short by the nesting limit so far
    # (see _Scope._memoized), the work left for size checks, and the limits that were reached
    nesting: int = 0
    cut: int = 0
    work_left: int = field(default_factory=lambda: MAX_EVALUATION_WORK)
    limits: dict[str, int] = field(default_factory=dict)
    # Resources dropped because a variable default of the scanned module sets their count to 0
    disabled: list[_Disabled] = field(default_factory=list)
    # The mode of the resolution pass (``_resolve_unit``): only what a block states itself
    # is evaluated. No ``var.*`` is resolved, neither from tfvars nor from a default nor
    # from a module call, because a deployment can set every one of them; and no
    # ``local.*``, module output or data source either, because their text is written
    # elsewhere, where the checks of the pass (a heredoc, an escape, an expression that
    # python-hcl2 shows as text) do not look
    no_variables: bool = False

    def begin(self) -> None:
        self.misses = []
        self.defaults = set()
        self.lookups = 0

    def diagnose(
        self, level: Level, code: str, message: str, file: str = "", line: int | None = None
    ) -> None:
        self.diagnostics.append(Diagnostic(level, code, message, file, line))


@dataclass
class _Memo:
    """A resolved value with the misses and defaults it was worked out from."""

    value: Any
    misses: list[_Miss]
    defaults: set[str]
    # The nesting depth a limit cut this value short at; None when nothing was cut. A cut value
    # is worked out again when it is asked for from a shallower depth, which has more room.
    cut_at: int | None = None


@dataclass
class _Variable:
    default: Any = None
    has_default: bool = False


class _Scope(Context):
    """One module: its variables, locals, resources and the way values are looked up in it."""

    def __init__(
        self,
        session: _Session,
        path: str = "",
        directory: Path | None = None,
        parent: _Scope | None = None,
        inputs: dict[str, Any] | None = None,
        tfvars: dict[str, Any] | None = None,
        directory_mode: bool = False,
    ) -> None:
        self.session = session
        self.path = path
        self.directory = directory
        self.parent = parent
        self.inputs: dict[str, Any] = inputs or {}
        self.tfvars: dict[str, Any] = tfvars or {}
        self.directory_mode = directory_mode
        self.variables: dict[str, _Variable] = {}
        self.locals_raw: dict[str, Any] = {}
        self.outputs: dict[str, Any] = {}
        self.blocks: list[tuple[str, HclBlock]] = []  # resources and data, with their file
        self.calls: list[tuple[str, HclBlock]] = []
        self.children: dict[str, _Scope] = {}
        self.declared: set[tuple[str, str]] = set()
        self.data_blocks: dict[tuple[str, str], HclBlock] = {}
        # The resources a JSON-syntax file states with a body that is not an object
        self.unreadable: list[tuple[str, str]] = []
        self.module_instances_unknown = False
        # Whether the count or for_each of the module call that made this scope is not
        # known, so that the call may create no instance of the module
        self.call_instances_unknown = False
        self._variable_cache: dict[str, tuple[Any, str, list[_Miss], set[str]]] = {}
        # Everything resolved through _memoized: locals, module inputs, outputs, data
        # documents and the references inside them, keyed by kind and name
        self._memos: dict[tuple[str, str], _Memo] = {}
        self._active: set[tuple[str, str]] = set()

    # -- building -------------------------------------------------------------------------

    def add_document(self, label: str, document: HclDocument) -> None:
        self.unreadable.extend(document.unreadable_resources)
        for block in document.blocks:
            if block.kind in ("resource", "data"):
                self.blocks.append((label, block))
                if block.kind == "resource":
                    self.declared.add((block.labels[0], block.labels[1]))
                else:
                    self.data_blocks[(block.labels[0], block.labels[1])] = block
            elif block.kind == "module":
                self.calls.append((label, block))
            elif block.kind == "variable":
                body = block.body
                self.variables[block.labels[0]] = _Variable(body.get("default"), "default" in body)
            elif block.kind == "locals":
                self.locals_raw.update(block.body)
            elif block.kind == "output" and "value" in block.body:
                self.outputs[block.labels[0]] = block.body["value"]

    # -- Context --------------------------------------------------------------------------

    def reference(self, chain: str) -> str:
        return f"{self.path}.{chain}" if self.path else chain

    def declares(self, root: str, name: str) -> bool:
        return (root, name) in self.declared

    def declares_data(self, kind: str, name: str) -> bool:
        return (kind, name) in self.data_blocks

    def isolated(self, compute: Callable[[], Any]) -> tuple[Any, list[_Miss], set[str]]:
        """Run ``compute`` and return its value with the misses and defaults it used.

        The counters of the attribute being evaluated are put back afterwards, so a cached
        value can report what it depended on every time it is used, not only the first time.
        """
        session = self.session
        outer = (session.misses, session.defaults)
        session.misses, session.defaults = [], set()
        try:
            return compute(), session.misses, session.defaults
        finally:
            session.misses, session.defaults = outer

    def replay(self, misses: list[_Miss], defaults: set[str]) -> None:
        self.session.misses.extend(misses)
        self.session.defaults.update(defaults)

    def charge(self, units: int) -> bool:
        session = self.session
        session.work_left -= units
        return session.work_left >= 0

    def exceeded(self, limit: str) -> None:
        limits = self.session.limits
        limits[limit] = limits.get(limit, 0) + 1

    def _memoized(self, key: tuple[str, str], compute: Callable[[], Any], refused: Any) -> Any:
        """Work out ``key`` once, keeping nesting bounded and the answer stable.

        A resolution that is already open for ``key`` is a cycle, and one more level than
        ``MAX_NESTED_RESOLUTIONS`` is a chain too long to follow; both give ``refused``.
        So does a Python ``RecursionError`` from the deepest levels, because a few frames
        per level add up when each level is itself a deeply nested expression.
        The answer is kept, so a value used many times is worked out once; a value that a
        limit cut short is worked out again when it is asked for from a shallower depth,
        so what it comes to does not depend on which attribute asked for it first.
        """
        session = self.session
        depth = session.nesting
        memo = self._memos.get(key)
        if memo is not None and (memo.cut_at is None or depth >= memo.cut_at):
            if memo.cut_at is not None:
                session.cut += 1
            self.replay(memo.misses, memo.defaults)
            return memo.value
        if key in self._active:
            return refused
        if depth >= MAX_NESTED_RESOLUTIONS:
            session.cut += 1
            self.exceeded("nesting")
            return refused
        before = session.cut
        self._active.add(key)
        session.nesting += 1
        try:
            value, misses, defaults = self.isolated(compute)
        except RecursionError:
            session.cut += 1
            self.exceeded("recursion")
            value, misses, defaults = refused, [], set()
        finally:
            session.nesting -= 1
            self._active.discard(key)
        cut_at = depth if session.cut != before else None
        self._memos[key] = _Memo(value, misses, defaults, cut_at)
        self.replay(misses, defaults)
        return value

    def variable(self, name: str) -> Any:
        self.session.lookups += 1
        if self.session.no_variables:
            return Unknown(f"var.{name}")
        if self.parent is not None and name in self.inputs:
            parent = self.parent
            raw = self.inputs[name]
            return self._memoized(
                ("input", name), lambda: evaluate_value(raw, parent), Unknown(f"var.{name}")
            )
        cached = self._variable_cache.get(name)
        if cached is None:
            cached = self._resolve_variable(name)
            self._variable_cache[name] = cached
        value, status, misses, defaults = cached
        self.replay(misses, defaults)
        if status == "default" and self.parent is None:
            # Only the module that is scanned itself can have its default replaced from outside
            # the repository; in a followed module the caller is in the repository and did not
            # pass the variable, so the default is the value
            self.session.defaults.add(name)
        elif status in ("no_value", "undeclared"):
            self.session.misses.append(_Miss(self.path, "var", name, status))
        return value

    def _resolve_variable(self, name: str) -> tuple[Any, str, list[_Miss], set[str]]:
        declared = self.variables.get(name)
        if self.parent is None and name in self.tfvars:
            return evaluate_value(self.tfvars[name]), "supplied", [], set()
        if declared is not None and declared.has_default:
            return evaluate_value(declared.default), "default", [], set()
        status = "no_value" if declared is not None else "undeclared"
        return Unknown(f"var.{name}"), status, [], set()

    def local(self, name: str) -> Any:
        self.session.lookups += 1
        if self.session.no_variables:
            return Unknown(f"local.{name}")
        if name not in self.locals_raw:
            self.session.misses.append(_Miss(self.path, "local", name, "undeclared"))
            return Unknown(f"local.{name}")
        raw = self.locals_raw[name]
        return self._memoized(
            ("local", name), lambda: evaluate_value(raw, self), Unknown(f"local.{name}")
        )

    def module_output(self, module: str, output: str) -> Any:
        child = self.children.get(module)
        unknown = Unknown(f"module.{module}.{output}")
        if child is None or output not in child.outputs or self.session.no_variables:
            return unknown
        raw = child.outputs[output]
        return self._memoized(
            ("output", f"{module}.{output}"), lambda: evaluate_value(raw, child), unknown
        )

    def data_value(self, kind: str, name: str, attribute: str) -> Any:
        if kind != _POLICY_DOCUMENT or attribute != "json" or self.session.no_variables:
            return NOT_BOUND
        block = self.data_blocks.get((kind, name))
        if block is None:
            return NOT_BOUND
        rendered = self._memoized(
            ("data", f"{kind}.{name}"), lambda: _render_policy_document(block.body, self), None
        )
        return NOT_BOUND if rendered is None else rendered

    def variable_references(self, name: str) -> list[str]:
        if self.parent is None or name not in self.inputs:
            return []
        return self._references(("varref", name), self.inputs[name], self.parent)

    def local_references(self, name: str) -> list[str]:
        if name not in self.locals_raw:
            return []
        return self._references(("localref", name), self.locals_raw[name], self)

    def module_references(self, module: str, output: str) -> list[str]:
        child = self.children.get(module)
        if child is None or output not in child.outputs:
            return []
        return self._references(("outref", f"{module}.{output}"), child.outputs[output], child)

    def _references(self, key: tuple[str, str], raw: Any, scope: Context) -> list[str]:
        """What ``raw`` refers to, worked out once: a local used twice must not be read twice."""
        found: list[str] = self._memoized(key, lambda: raw_references(raw, scope), [])
        return list(found)


def raw_references(raw: Any, scope: Context, depth: int = 0) -> list[str]:
    """Every reference in a raw value, in order and without repeats."""
    found: list[str] = []
    if depth > 64:
        return found
    if isinstance(raw, str):
        found.extend(string_references(raw, scope))
    elif isinstance(raw, dict):
        for value in raw.values():
            found.extend(raw_references(value, scope, depth + 1))
    elif isinstance(raw, list):
        for item in raw:
            found.extend(raw_references(item, scope, depth + 1))
    return list(dict.fromkeys(found))


def _collect_references(
    raw: Any, path: str, scope: Context, out: dict[str, list[str]], depth: int = 0
) -> None:
    """Record references by attribute path: ``.`` for nesting, ``[]`` for a list of blocks."""
    if depth > 64:
        return
    if isinstance(raw, str):
        refs = string_references(raw, scope)
        if refs:
            known = out.setdefault(path, [])
            known.extend(r for r in refs if r not in known)
    elif isinstance(raw, dict):
        for key, value in raw.items():
            _collect_references(value, f"{path}.{key}" if path else str(key), scope, out, depth + 1)
    elif isinstance(raw, list):
        child = f"{path}[]" if any(isinstance(item, dict) for item in raw) else path
        for item in raw:
            _collect_references(item, child, scope, out, depth + 1)


# --- policy documents --------------------------------------------------------------------


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _one_or_many(values: list[Any]) -> Any:
    return values[0] if len(values) == 1 else values


def _blocks(body: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [b for b in _as_list(body.get(name)) if isinstance(b, dict)]


def _principals(blocks: list[dict[str, Any]]) -> Any:
    grouped: dict[str, list[Any]] = {}
    for block in blocks:
        kind = block.get("type")
        if not isinstance(kind, str) or is_unknown(kind):
            return None
        grouped.setdefault(kind, []).extend(_as_list(block.get("identifiers")))
    if grouped == {"*": ["*"]}:
        return "*"
    return {kind: _one_or_many(ids) for kind, ids in grouped.items()}


def _render_policy_document(body: dict[str, Any], scope: Context) -> Any:
    """The JSON a ``data.aws_iam_policy_document`` produces, or None when it cannot be known.

    A ``dynamic`` statement, ``source_policy_documents`` and ``override_policy_documents`` make
    the document unknowable. Otherwise it is canonical JSON text, except that a value which is
    exactly one unresolved expression (``resources = [aws_s3_bucket.b.arn]``) keeps the document
    a structure with an ``Unknown`` at that leaf, as ``jsonencode`` does.
    """
    if any(
        key in body for key in ("dynamic", "source_policy_documents", "override_policy_documents")
    ):
        return None
    evaluated = evaluate_value(body, scope, lenient=True)
    if not isinstance(evaluated, dict):
        return None
    statements: list[dict[str, Any]] = []
    for statement in _blocks(evaluated, "statement"):
        item: dict[str, Any] = {}
        sid = statement.get("sid")
        if isinstance(sid, str) and sid:
            item["Sid"] = sid
        item["Effect"] = statement.get("effect") or "Allow"
        for key, rendered in (
            ("actions", "Action"),
            ("not_actions", "NotAction"),
            ("resources", "Resource"),
            ("not_resources", "NotResource"),
        ):
            values = _as_list(statement.get(key))
            if values:
                item[rendered] = _one_or_many(values)
        for key, rendered in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            blocks = _blocks(statement, key)
            if blocks:
                principal = _principals(blocks)
                if principal is None:
                    return None
                item[rendered] = principal
        conditions: dict[str, dict[str, Any]] = {}
        for condition in _blocks(statement, "condition"):
            test, variable = condition.get("test"), condition.get("variable")
            if not isinstance(test, str) or not isinstance(variable, str):
                return None
            conditions.setdefault(test, {})[variable] = _one_or_many(
                _as_list(condition.get("values"))
            )
        if conditions:
            item["Condition"] = conditions
        statements.append(item)
    document: dict[str, Any] = {"Version": evaluated.get("version") or _POLICY_VERSION}
    if isinstance(evaluated.get("policy_id"), str) and evaluated["policy_id"]:
        document["Id"] = evaluated["policy_id"]
    document["Statement"] = statements
    return document if has_unknown(document) else canonical_json(document)


# --- the parser --------------------------------------------------------------------------


# Every property the parser synthesizes, by resource type, for the provenance gate
# (tests/test_engine/test_rule_property_provenance.py).
# None: each property of a resource is an attribute of the configuration under the provider's
# own name.
PRODUCED: Mapping[str, frozenset[str]] = MappingProxyType({})


class TerraformHCLParser(BaseParser):
    """Parse raw Terraform files via python-hcl2 (fallback when plan JSON is unavailable).

    A single file is one unit and a directory is one module: every ``.tf``, ``.tofu`` and
    ``.tf.json`` file directly inside it is read once and the resources are concatenated.
    See the module docstring for how variables, references and modules are handled.
    """

    def __init__(self, budget_limit: int | None = None, resolve: bool | None = None) -> None:
        """``resolve`` True resolves every unit and False none; by default a unit is
        resolved when it holds an AgentCore resource (see ``_resolve_unit``), or an
        AgentCore execution role without one (``access_scope.resolved_for_its_roles``).
        ``budget_limit`` replaces the resolution budget sized by the unit."""
        self._budget_limit = budget_limit
        self._resolve = resolve

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        """Parse a dictionary read from Terraform's JSON syntax."""
        if not isinstance(data, dict):
            raise ParseError("HCL parse result must be a dict")
        document = _hcl_adapter.load_json_syntax(data, None, Path(source_path).name or "<input>")
        # Terraform's JSON syntax has no heredoc
        return self._parse_single(document, source_path, "")

    def parse_text(self, text: str, source_path: str = "") -> ParsedOutput:
        """Parse text that was already decoded, so the file is read from disk once."""
        name = Path(source_path).name or "<input>"
        document = self._load_text(text, name)
        heredocs_possible = "" if is_terraform_json_name(name) else text
        return self._parse_single(document, source_path, heredocs_possible)

    def parse_file(self, path: Path) -> ParsedOutput:
        return self.parse_text(decode_input(path), str(path))

    def parse_directory(self, path: Path) -> ParsedOutput:
        """Parse the Terraform files directly inside ``path`` as one module.

        Files are read in name order. Symlinks are skipped and empty files are ignored,
        because an empty ``outputs.tf`` is normal in a module. ``terraform.tfvars`` and
        ``*.auto.tfvars`` supply variable values. A file that cannot be parsed is reported
        as a ``parse.failed`` error and the others are still read; when none can be parsed
        the error is raised.
        """
        session = _Session()
        files = _terraform_files(path)
        if not files:
            raise ParseError(f"No Terraform files (.tf, .tofu, .tf.json) in {path.name}")
        documents, failures = _read_documents(files, session)
        if failures and not documents:
            name, message = failures[0]
            raise ParseError(message, file=name)
        tfvars, tfvars_files = _read_tfvars(path, session)
        scope = _Scope(session, "", path, None, None, tfvars, directory_mode=True)
        output = self._finish(
            scope,
            documents,
            session,
            str(path),
            {"files": [Path(label).name for label, _ in documents]},
            tfvars_files,
        )
        return self._resolved(output, scope, documents, {})

    def _resolved(
        self,
        output: ParsedOutput,
        scope: _Scope,
        documents: list[tuple[str, HclDocument]],
        texts: dict[str, str],
    ) -> ParsedOutput:
        """``output`` with a resolution, when the unit is to be resolved; see ``__init__``.

        Whether the unit holds an AgentCore resource is decided on the strict reading
        (``_strict_scope``) as well as on 1.0.0's, so that a variable default that leaves a
        module or a resource out never decides that the unit holds no agent.

        A file that fails to parse in a module only the strict reading opens is, on a
        resolved unit, a ``parse.failed`` error of the unit as it is in a module 1.0.0
        opens, because an agent in it would otherwise be absent without a word. On a unit
        that is not resolved the scan stays what 1.0.0 makes of it.
        """
        if self._resolve is False:
            drop_planted_facts(output.resources)
            return output
        strict = _strict_scope(scope, documents)

        def attach(target: ParsedOutput) -> None:
            target.resolution = _resolve_unit(
                target.resources, strict, _SourceTexts(texts), self._budget_limit
            )
            target.diagnostics.extend(
                diagnostic
                for diagnostic in strict.session.diagnostics
                if (diagnostic.level == "error" and diagnostic.code == "parse.failed")
                or diagnostic.code == _KEY_NOT_A_NAME
            )

        if self._resolve or _holds_agentcore(scope) or _holds_agentcore(strict):
            attach(output)
            return output
        if _holds_iam_role(scope) or _holds_iam_role(strict):
            from threatcode.agentcore import access_scope  # it imports the parsers

            types, roles = _role_resolutions(
                output.resources, strict, _SourceTexts(texts), self._budget_limit
            )
            if access_scope.may_hold_execution_role(output.format_type, types, roles):
                resolved = access_scope.resolved_for_its_roles(output, attach)
                if resolved is not None:
                    return resolved
        drop_planted_facts(output.resources)
        return output

    # -- internals ------------------------------------------------------------------------

    @staticmethod
    def _load_text(text: str, name: str) -> HclDocument:
        if is_terraform_json_name(name):
            return _hcl_adapter.load_json_syntax(_load_json_syntax(text, name), text, name)
        return _hcl_adapter.load(text, name)

    def _parse_single(self, document: HclDocument, source_path: str, text: str) -> ParsedOutput:
        session = _Session()
        file_path = Path(source_path) if source_path else None
        directory = file_path.parent if file_path is not None and file_path.is_file() else None
        scope = _Scope(session, "", directory, None, None, None, directory_mode=False)
        label = source_path
        output = self._finish(scope, [(label, document)], session, source_path, {}, [])
        return self._resolved(output, scope, [(label, document)], {label: text})

    def _finish(
        self,
        scope: _Scope,
        documents: list[tuple[str, HclDocument]],
        session: _Session,
        source_path: str,
        metadata: dict[str, Any],
        tfvars_files: list[str],
    ) -> ParsedOutput:
        for label, document in documents:
            scope.add_document(label, document)
        _attach_modules(
            scope, session, [os.path.realpath(scope.directory)] if scope.directory else []
        )
        resources: list[ParsedResource] = []
        _emit(scope, resources, session)
        _drop_shadowed_references(resources, session)
        _report_limits(session)
        _report_disabled(session)
        if tfvars_files:
            metadata["tfvars"] = tfvars_files
        if session.followed_modules:
            metadata["modules"] = list(session.followed_modules)
        if session.skipped_modules:
            metadata["incomplete"] = True
            metadata["skipped_modules"] = list(session.skipped_modules)
        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_hcl",
            metadata=metadata,
            diagnostics=session.diagnostics,
        )


_LIMIT_REASONS = {
    "value size": (
        f"a value grew past {MAX_VALUE_LENGTH:,} characters or {MAX_COLLECTION_SIZE:,} elements, "
        "or the files used up the work allowed for size checks"
    ),
    "nesting": f"locals, module inputs or outputs refer to each other more than "
    f"{MAX_NESTED_RESOLUTIONS} levels deep",
    "recursion": "an expression was nested too deeply to evaluate",
    "dynamic blocks": (
        f"the dynamic blocks of a resource would generate more than {MAX_DYNAMIC_BLOCKS} blocks, "
        "so the ones past that are one block each with unknown iterator values"
    ),
}


def _report_limits(session: _Session) -> None:
    """One warning when evaluation gave up on a value, so an Unknown is never unexplained."""
    if not session.limits:
        return
    reasons = "; ".join(_LIMIT_REASONS.get(kind, kind) for kind in sorted(session.limits))
    session.diagnose(
        "warning",
        "hcl.evaluation_limit",
        f"some values are treated as unknown because evaluating them reached a limit: {reasons}",
    )


_DISABLED_LISTED = 5


def _report_disabled(session: _Session) -> None:
    """One warning for the resources a variable default of the scanned module left out.

    Terraform creates nothing with that configuration, so they are not modelled and a rule that
    looks for the absence of a companion can fire.
    A value from ``-var``, ``-var-file`` or ``TF_VAR_*`` can enable them, which is a part of the
    input that was not analysed, so it is a coverage gap and ``--strict`` fails on it.
    """
    if not session.disabled:
        return
    first = session.disabled[0]
    shown = ", ".join(item.address for item in session.disabled[:_DISABLED_LISTED])
    more = len(session.disabled) - _DISABLED_LISTED
    names = sorted({name for item in session.disabled for name in item.variables})
    plural = len(session.disabled) != 1
    noun = "resources are" if plural else "resource is"
    pronoun = "them" if plural else "it"
    session.diagnose(
        "warning",
        "hcl.default_disabled",
        f"{len(session.disabled)} {noun} not modelled because the default of "
        f"{', '.join(f'var.{n}' for n in names)} sets count to 0 or for_each to empty "
        f"({shown}{f', and {more} more' if more > 0 else ''}); a value from -var, -var-file or "
        f"TF_VAR_* may enable {pronoun}, so put the real values in terraform.tfvars or a "
        f"*.auto.tfvars file to have {pronoun} analysed",
        first.file,
        first.line,
    )


def _load_json_syntax(text: str, name: str) -> dict[str, Any]:
    """Load Terraform's JSON syntax (CDK for Terraform writes ``cdk.tf.json``)."""
    import json

    from threatcode.parsers.loading import json_too_deep

    if json_too_deep(text):
        raise ParseError(f"Invalid JSON in {name}: nested too deeply to read")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ParseError(f"Invalid JSON in {name}, line {e.lineno}: {e.msg}") from e
    except RecursionError as e:
        raise ParseError(f"Invalid JSON in {name}: nested too deeply to read") from e
    if not isinstance(data, dict):
        raise ParseError(f"{name}: a Terraform JSON file must hold an object")
    try:
        # A \u escape of a lone surrogate gives text that fails where it is encoded, so
        # the scan would end without a report; the file is refused like broken JSON
        refuse_lone_surrogates(data)
    except ParseError as e:
        raise ParseError(f"Invalid JSON in {name}: {e}") from e
    return data


def _terraform_files(path: Path) -> list[Path]:
    try:
        return sorted(
            (
                entry
                for entry in path.iterdir()
                if is_terraform_name(entry.name) and entry.is_file() and not entry.is_symlink()
            ),
            key=lambda entry: entry.name,
        )
    except OSError as exc:
        raise ParseError(f"Cannot read directory {path.name}: {exc.strerror or exc}") from exc


def _read_documents(
    files: list[Path], session: _Session
) -> tuple[list[tuple[str, HclDocument]], list[tuple[str, str]]]:
    """Parse each file; a failure is a diagnostic and the other files still load.

    The failures are ``(file name, message)`` pairs.
    """
    documents: list[tuple[str, HclDocument]] = []
    failures: list[tuple[str, str]] = []
    for file in files:
        label = str(file)
        try:
            text = decode_input(file, allow_empty=True)
            if not text.strip():
                continue
            documents.append((label, TerraformHCLParser._load_text(text, file.name)))
        except ParseError as exc:
            failures.append((file.name, str(exc)))
            session.diagnose("error", "parse.failed", str(exc), label)
    return documents, failures


def _read_tfvars(path: Path, session: _Session) -> tuple[dict[str, Any], list[str]]:
    """Variable values from terraform.tfvars and *.auto.tfvars, later files winning."""
    try:
        entries = [e for e in path.iterdir() if e.is_file() and not e.is_symlink()]
    except OSError:
        return {}, []
    chosen = [e for name in _TFVARS_NAMES for e in entries if e.name == name]
    chosen += sorted(
        (e for e in entries if e.name.endswith(_AUTO_TFVARS_SUFFIXES)), key=lambda e: e.name
    )
    values: dict[str, Any] = {}
    used: list[str] = []
    for file in chosen:
        try:
            text = decode_input(file, allow_empty=True)
            if not text.strip():
                continue
            if file.name.endswith(".json"):
                values.update(_load_json_syntax(text, file.name))
            else:
                values.update(_hcl_adapter.load_attributes(text, file.name))
            used.append(file.name)
        except ParseError as exc:
            session.diagnose("warning", "parse.failed", str(exc), str(file))
    return values, used


# --- modules -----------------------------------------------------------------------------


def _is_local_source(source: Any) -> bool:
    return isinstance(source, str) and (source.startswith(("./", "../")) or source in (".", ".."))


def _child_directory(base: Path, source: str) -> Path | None:
    """The directory a local ``source`` names, or None for a symlink or a missing path."""
    current = base
    for part in Path(source).parts:
        if part == "..":
            current = current.parent
        elif part != ".":
            current = current / part
            if current.is_symlink():
                return None
    target = Path(os.path.normpath(base / source))
    return target if target.is_dir() else None


def _module_source(raw: Any) -> Any:
    """The text of a module's ``source``; ``${path.module}`` is the module's own directory."""
    if isinstance(raw, str):
        raw = raw.replace("${path.module}", ".")
    return evaluate_value(raw)


def _attach_modules(scope: _Scope, session: _Session, stack: list[str]) -> None:
    """Follow the local module calls of ``scope`` and report the ones that cannot be read."""
    for label, block in scope.calls:
        name = block.labels[0]
        body = block.body
        address = f"{scope.path}.module.{name}" if scope.path else f"module.{name}"
        source = _module_source(body.get("source"))
        shown = source if isinstance(source, str) and not is_unknown(source) else "(unknown)"
        reason = _module_blocker(scope, source, stack)
        child_dir = None
        if reason is None and scope.directory is not None:
            child_dir = _child_directory(scope.directory, source)
            if child_dir is None:
                reason = "the directory is missing or is reached through a symlink"
            elif os.path.realpath(child_dir) in stack:
                reason = "the module calls itself"
        if reason is not None or child_dir is None:
            _skip_module(session, address, shown, reason or "unreadable", label, block.start_line)
            continue
        instances = _instances(scope, body)
        if instances.drop:
            session.diagnose(
                "info",
                "hcl.count_zero",
                f"{address} has {instances.reason}; it creates nothing and is not analysed",
                label,
                block.start_line,
            )
            continue
        real = os.path.realpath(child_dir)
        if real not in session.documents:
            try:
                files = _terraform_files(child_dir)
            except ParseError as exc:
                if not session.no_variables:
                    raise
                # The resolution pass reads modules that 1.0.0 left out; one it cannot
                # list must not fail a scan that 1.0.0 passes, and is the error it is
                # where 1.0.0 lists it only on a resolved unit (``_resolved``)
                session.diagnose("error", "parse.failed", str(exc), str(child_dir))
                continue
            session.documents[real], _ = _read_documents(files, session)
        session.instances += 1
        inputs = {
            key: value
            for key, value in body.items()
            if key not in ("source", "version", "providers", "count", "for_each", "depends_on")
        }
        child = _Scope(session, address, child_dir, scope, inputs, None, scope.directory_mode)
        for file_label, document in session.documents[real]:
            child.add_document(file_label, document)
        child.module_instances_unknown = "count" in body or "for_each" in body
        child.call_instances_unknown = bool(instances.meta.get("instances_unknown"))
        scope.children[name] = child
        session.followed_modules.append(address)
        _attach_modules(child, session, [*stack, real])


def _module_blocker(scope: _Scope, source: Any, stack: list[str]) -> str | None:
    if not isinstance(source, str) or is_unknown(source):
        return "its source is not a known text"
    if not _is_local_source(source):
        return "it is not a local module, so it is not read"
    if scope.directory is None:
        return "the input has no directory to resolve a local source from"
    if len(stack) >= MAX_MODULE_DEPTH:
        return f"modules are nested more than {MAX_MODULE_DEPTH} levels deep"
    if scope.session.instances >= MAX_MODULE_INSTANCES:
        return f"more than {MAX_MODULE_INSTANCES} module calls were followed"
    return None


def _skip_module(
    session: _Session, address: str, source: str, reason: str, file: str, line: int | None
) -> None:
    session.diagnose(
        "warning",
        "hcl.module_call_skipped",
        f"{address} (source {source}) is not analysed: {reason}. "
        "Scan `terraform show -json` output for full coverage",
        file,
        line,
    )
    session.skipped_modules.append({"module": address, "source": source, "reason": reason})


def _drop_shadowed_references(resources: list[ParsedResource], session: _Session) -> None:
    """Remove a reference the graph would bind to the wrong resource.

    The graph resolves a reference written inside a module against that module first.
    A module input such as ``vpc_id = aws_vpc.main.id`` names the caller's VPC, and written
    that way it would find a ``module.net.aws_vpc.main`` of the module's own instead.
    Such a reference is dropped with a diagnostic rather than left to add an edge to the
    wrong node. References inside a module are already qualified and never collide.
    """
    declared = {resource.address for resource in resources}
    for resource in resources:
        if not resource.module:
            continue
        for attribute, refs in resource.references.items():
            kept: list[str] = []
            for ref in refs:
                intended = strip_attribute_suffix(ref, declared)
                shadow = strip_attribute_suffix(f"{resource.module}.{ref}", declared)
                if shadow in declared and shadow != intended:
                    session.diagnose(
                        "info",
                        "hcl.unresolved_reference",
                        f"{resource.address}: '{attribute}' refers to {intended} of the calling "
                        f"module, which {shadow} shadows inside {resource.module}; "
                        "no edge was added",
                        resource.source_location,
                        resource.start_line,
                    )
                else:
                    kept.append(ref)
            # An attribute whose references were all dropped keeps an empty entry, so the graph
            # does not fall back to guessing an edge from the placeholder value
            resource.references[attribute] = kept


# --- instances: count and for_each ---------------------------------------------------------


@dataclass
class _Instances:
    drop: bool = False
    # The default of these variables of the scanned module is what disabled it
    defaults: tuple[str, ...] = ()
    reason: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool) or is_unknown(value):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def _keys_of(value: Any) -> list[str] | None:
    """The instance keys a ``for_each`` value produces, or None when they are not known."""
    if isinstance(value, dict):
        return [str(key) for key in value]
    if isinstance(value, (list, tuple)):
        if any(is_unknown(item) or isinstance(item, (dict, list)) for item in value):
            return None
        return [str(item) for item in value]
    return None


def _instances(scope: _Scope, body: dict[str, Any]) -> _Instances:
    """What ``count`` and ``for_each`` say about how many instances a block creates.

    A count of zero (or an empty ``for_each``) creates nothing and drops the block.
    When the zero comes from the default of a variable of the module that is scanned itself, the
    block is dropped all the same and ``defaults`` names those variables, so the pipeline can say
    what was left out.
    A count that is not known keeps one node, flagged ``instances_unknown`` in ``meta``.
    """
    result = _Instances()
    session = scope.session
    for key in ("count", "for_each"):
        if key not in body:
            continue
        session.begin()
        value = evaluate_value(body[key], scope)
        defaults = tuple(sorted(session.defaults))
        if key == "count":
            number = _as_int(value)
            empty = number == 0
            known: Any = number
        else:
            keys = _keys_of(value)
            empty = keys is not None and not keys
            known = None if keys is None else keys[:MAX_RECORDED_KEYS]
        if known is None:
            result.meta["instances_unknown"] = True
        elif empty:
            result.drop = True
            result.defaults = defaults
            result.reason = "count 0" if key == "count" else "an empty for_each"
        else:
            result.meta[key] = known
            if defaults:
                result.meta[f"{key}_from_default"] = True
        break
    return result


# --- resources ---------------------------------------------------------------------------


def _emit(scope: _Scope, out: list[ParsedResource], session: _Session) -> None:
    for label, block in scope.blocks:
        resource = _make_resource(scope, label, block, session)
        if resource is not None:
            out.append(resource)
    for child in scope.children.values():
        _emit(child, out, session)


def _plain(value: Any) -> Any:
    """``${aws_s3_bucket.data}`` as ``aws_s3_bucket.data``; other values unchanged."""
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        inner = value[2:-1].strip()
        if "${" not in inner:
            return inner
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    return value


def _first_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, list) and value:
        value = value[0]
    return value if isinstance(value, dict) else None


def _iteration(collection: Any) -> list[tuple[Any, Any]] | None:
    """The (key, value) pairs a ``dynamic`` block iterates, or None when not known."""
    if isinstance(collection, dict):
        return list(collection.items())
    if isinstance(collection, (list, tuple)):
        return list(enumerate(collection))
    return None


def _iterator_name(raw: Any, block_name: str) -> str:
    name = _plain(raw)
    return name if isinstance(name, str) and name and not is_unknown(name) else block_name


@dataclass
class _Notes:
    """The unresolved variables seen per attribute, and the dynamic blocks expanded."""

    unresolved: dict[str, list[_Miss]] = field(default_factory=dict)
    dynamic: list[str] = field(default_factory=list)
    # Blocks generated so far by the dynamic blocks of this resource, charged against
    # MAX_DYNAMIC_BLOCKS
    generated: int = 0


def _has_dynamic(raw: Any, depth: int = 0) -> bool:
    """Whether a raw value holds a ``dynamic`` block anywhere inside it."""
    if depth > 64:
        return False
    if isinstance(raw, dict):
        return "dynamic" in raw or any(_has_dynamic(v, depth + 1) for v in raw.values())
    if isinstance(raw, list):
        return any(_has_dynamic(item, depth + 1) for item in raw)
    return False


def _evaluate_body(
    body: dict[str, Any],
    ctx: Context,
    scope: _Scope,
    path: str,
    references: dict[str, list[str]],
    notes: _Notes,
    top_level: bool,
) -> dict[str, Any]:
    """Evaluate a block body: attributes and nested blocks, with ``dynamic`` blocks expanded."""
    session = scope.session
    result: dict[str, Any] = {}
    for key, raw in body.items():
        if key == "dynamic":
            continue
        if top_level:
            session.begin()
        attribute_path = f"{path}.{key}" if path else key
        if _has_dynamic(raw):
            result[key] = _evaluate_nested(raw, ctx, scope, attribute_path, references, notes)
        else:
            result[key] = evaluate_value(raw, ctx)
            _collect_references(raw, attribute_path, scope, references)
        if top_level and session.misses:
            notes.unresolved[key] = list(session.misses)
    for entry in _as_list(body.get("dynamic")):
        if not isinstance(entry, dict):
            continue
        for block_name, spec_raw in entry.items():
            spec = _first_dict(spec_raw)
            content = _first_dict(spec.get("content")) if spec is not None else None
            if spec is None or content is None:
                continue
            _expand_dynamic(block_name, spec, content, ctx, scope, path, references, notes, result)
    return result


def _evaluate_nested(
    raw: Any,
    ctx: Context,
    scope: _Scope,
    path: str,
    references: dict[str, list[str]],
    notes: _Notes,
) -> Any:
    """Evaluate a nested block that holds a ``dynamic`` block somewhere inside it."""
    if isinstance(raw, list):
        child = f"{path}[]" if any(isinstance(item, dict) for item in raw) else path
        return [_evaluate_nested(item, ctx, scope, child, references, notes) for item in raw]
    if isinstance(raw, dict):
        return _evaluate_body(raw, ctx, scope, path, references, notes, False)
    _collect_references(raw, path, scope, references)
    return evaluate_value(raw, ctx)


def _expand_dynamic(
    name: str,
    spec: dict[str, Any],
    content: dict[str, Any],
    ctx: Context,
    scope: _Scope,
    path: str,
    references: dict[str, list[str]],
    notes: _Notes,
    result: dict[str, Any],
) -> None:
    iterator = _iterator_name(spec.get("iterator"), name)
    # The collection is an input of the attribute that holds the block: what it used is
    # reported with that attribute, and a default it used decides how an empty one is read
    collection, misses, defaults = scope.isolated(lambda: evaluate_value(spec.get("for_each"), ctx))
    scope.replay(misses, defaults)
    by_default = bool(defaults)
    items = _iteration(collection)
    block_path = f"{path}.{name}[]" if path else f"{name}[]"
    expanded: list[dict[str, Any]]
    within_total = items is not None and notes.generated + len(items) <= MAX_DYNAMIC_BLOCKS
    if items is not None and items and len(items) <= MAX_DYNAMIC_EXPANSION and within_total:
        notes.generated += len(items)
        expanded = [
            _evaluate_body(
                content,
                IteratorContext(ctx, iterator, key, value),
                scope,
                block_path,
                references,
                notes,
                False,
            )
            for key, value in items
        ]
        notes.dynamic.append(f"dynamic block '{name}' became {len(expanded)} block(s)")
    elif items is not None and not items and not by_default:
        expanded = []
        notes.dynamic.append(f"dynamic block '{name}' has an empty for_each and creates no block")
    else:
        unknown_ctx = IteratorContext(
            ctx, iterator, Unknown(f"{iterator}.key"), Unknown(f"{iterator}.value")
        )
        expanded = [
            _evaluate_body(content, unknown_ctx, scope, block_path, references, notes, False)
        ]
        if items is not None and items and len(items) <= MAX_DYNAMIC_EXPANSION:
            # a known, small collection that the resource's total left no room for
            scope.exceeded("dynamic blocks")
            notes.dynamic.append(
                f"dynamic block '{name}' became one block; this resource's dynamic blocks "
                f"would generate more than {MAX_DYNAMIC_BLOCKS} blocks"
            )
        else:
            notes.dynamic.append(
                f"dynamic block '{name}' became one block; its for_each is not known here"
            )
    _collect_references(spec.get("for_each"), block_path, scope, references)
    if expanded:
        existing = result.get(name)
        blocks = list(existing) if isinstance(existing, list) else ([existing] if existing else [])
        result[name] = [*blocks, *expanded]


def _make_resource(
    scope: _Scope, label: str, block: HclBlock, session: _Session
) -> ParsedResource | None:
    rtype, name = block.labels
    is_data = block.kind == "data"
    prefix = f"{scope.path}." if scope.path else ""
    address = f"{prefix}{'data.' if is_data else ''}{rtype}.{name}"
    body = dict(block.body)

    instances = _instances(scope, body)
    if instances.drop:
        origin = (
            f" from the default of {', '.join(f'var.{v}' for v in instances.defaults)}"
            if instances.defaults
            else ""
        )
        session.diagnose(
            "info",
            "hcl.count_zero",
            f"{address} has {instances.reason}{origin}; it creates no instances and is not "
            "modelled",
            label,
            block.start_line,
        )
        if instances.defaults:
            session.disabled.append(_Disabled(address, instances.defaults, label, block.start_line))
        return None
    meta: dict[str, Any] = dict(instances.meta)
    if scope.module_instances_unknown:
        meta["module_instances"] = "unknown"

    arguments = {key: body.pop(key) for key in _META_ARGUMENTS if key in body}
    dependencies: list[str] = []
    if "depends_on" in arguments:
        dependencies = raw_references(arguments["depends_on"], scope)
        meta["depends_on"] = [_plain(item) for item in _as_list(arguments["depends_on"])]
    if "lifecycle" in arguments:
        lifecycle = _first_dict(arguments["lifecycle"])
        if lifecycle is not None:
            meta["lifecycle"] = _plain(lifecycle)
    if "provider" in arguments:
        meta["provider"] = _plain(arguments["provider"])

    references: dict[str, list[str]] = {}
    notes = _Notes()
    properties = _evaluate_body(body, scope, scope, "", references, notes, True)

    if notes.unresolved:
        misses = [
            miss for attribute_misses in notes.unresolved.values() for miss in attribute_misses
        ]
        names = list(
            dict.fromkeys(
                (f"{m.scope}: " if m.scope != scope.path else "") + f"{m.kind}.{m.name}"
                for m in misses
            )
        )
        undeclared = any(m.status == "undeclared" for m in misses)
        session.diagnose(
            "warning" if undeclared and scope.directory_mode else "info",
            "hcl.unresolved_reference",
            f"{address}: no value for {', '.join(names)} in this input, so "
            f"{', '.join(repr(a) for a in notes.unresolved)} "
            f"{'is' if len(notes.unresolved) == 1 else 'are'} treated as unknown",
            label,
            block.start_line,
        )
    for message in notes.dynamic:
        session.diagnose(
            "info", "hcl.dynamic_block", f"{address}: {message}", label, block.start_line
        )

    return ParsedResource(
        resource_type=rtype,
        address=address,
        name=name,
        provider=_infer_provider(rtype),
        properties=properties,
        dependencies=dependencies,
        module=scope.path,
        source_location=label,
        references=references,
        start_line=block.start_line,
        end_line=block.end_line,
        mode="data" if is_data else "managed",
        meta=meta,
    )


def _infer_provider(resource_type: str) -> str:
    prefix = resource_type.split("_")[0]
    return {
        "aws": "hashicorp/aws",
        "azurerm": "hashicorp/azurerm",
        "google": "hashicorp/google",
    }.get(prefix, prefix)


# --- resolution for the AgentCore analysis ------------------------------------------------
#
# A unit that holds an AgentCore resource is also resolved: each managed resource gets a
# ``Resolution`` whose values are those 1.0.0's evaluator gives in a mode that evaluates
# only what the block states itself (``_Session.no_variables``): no ``var.*``, because a
# variable default, a value from tfvars and a module input are not proof of what is
# deployed, and no ``local.*``, module output or data source, whose text the checks
# below do not see. What the evaluator leaves as ``values.Unknown`` is unknown, with the
# reason "hcl_not_evaluated". Where the parsed file does not show a value exactly, it is
# unknown as well:
#
# - a heredoc: the file's text is what Terraform deploys with a line end that the parsed
#   value does not keep, so an attribute assigned a heredoc is unknown;
# - an object with a key that may be an expression: python-hcl2 4.x writes the key
#   ``(var.key) = 1`` as if it were the name ``var.key``, so in a ``.tf`` file a key that
#   is not a plain name may be one, and in a ``.tf.json`` file a key that holds an
#   interpolation or a directive is one. A literal ``"a.b"`` key of a ``.tf.json``, of an
#   object or of the block body itself, is that text and makes nothing unknown. Each
#   value this rule makes unknown is said in a ``hcl.key_not_a_name`` warning, because a
#   rule is silent on what it reads as unknown;
# - a number whose text cannot be told for certain (``_number_text``);
# - what a ``dynamic`` block generates: the blocks written out are the first items of an
#   open list.
#
# A block whose count or for_each is not known, or that sits in a module whose call's
# count or for_each is not known, exists only conditionally. No reference between
# resources is followed: what an expression reads is unknown, and a plan JSON carries it.

_HEREDOC_HEADER = re.compile(r"<<-?[ \t]*[A-Za-z_][\w-]*[ \t]*\r?$", re.MULTILINE)
# A line that assigns a heredoc to an attribute and does nothing else
_ASSIGNED = re.compile(r"[ \t]*([A-Za-z_][\w-]*)[ \t]*=[ \t]*")
_PLAIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_KEY_NOT_A_NAME: Final = "hcl.key_not_a_name"
_DYNAMIC = "dynamic"
_EVERY_STRING = "*"


class _SourceTexts:
    """The text of each file a unit's blocks come from, for the heredocs in it."""

    def __init__(self, given: dict[str, str]) -> None:
        self._texts: dict[str, str | None] = dict(given)

    def text(self, label: str) -> str | None:
        """The file's text; "" when it can hold no heredoc; None when it cannot be read."""
        if label not in self._texts:
            path = Path(label)
            if is_terraform_json_name(path.name):
                self._texts[label] = ""
            else:
                try:
                    found = decode_input(path, allow_empty=True) if path.is_file() else None
                except (OSError, ParseError):
                    found = None
                self._texts[label] = found
        return self._texts[label]

    def heredocs(self, label: str, block: HclBlock) -> frozenset[str]:
        """The names that ``block`` assigns a heredoc to, at any depth.

        ``_EVERY_STRING`` among them when a heredoc stands anywhere else in the block (an
        argument of a function, an item of a list or of an object written on one line),
        or when the block's text cannot be read: then no string of the block is shown
        exactly. A name is unknown wherever it stands in the block, which takes in more
        than the one place, and never less.
        """
        text = self.text(label)
        if text == "":
            return frozenset()
        if text is None or block.start_line is None or block.end_line is None:
            return frozenset({_EVERY_STRING})
        lines = text.split("\n")[block.start_line - 1 : block.end_line]
        names: set[str] = set()
        for line in lines:
            for header in _HEREDOC_HEADER.finditer(line):
                assigned = _ASSIGNED.fullmatch(line[: header.start()])
                names.add(assigned.group(1) if assigned else _EVERY_STRING)
        return frozenset(names)


def _holds_agentcore(scope: _Scope) -> bool:
    """Whether the module, or a module it follows, declares an AgentCore resource, one
    whose body is not an object included."""
    return _holds_a_type(scope, lambda rtype: rtype.startswith(TERRAFORM_PREFIX))


def _holds_iam_role(scope: _Scope) -> bool:
    """Whether the module, or a module it follows, declares an IAM role, one whose body
    is not an object included."""
    return _holds_a_type(scope, lambda rtype: rtype == IAM_ROLE)


def _role_resolutions(
    resources: list[ParsedResource], scope: _Scope, texts: _SourceTexts, budget_limit: int | None
) -> tuple[dict[str, str], dict[str, Resolution]]:
    """The types of the nodes the role pass reads the unit in, and the resolution of each
    node it reads as an IAM role, for the first half of the role-only gate
    (``access_scope.may_hold_execution_role``).

    ``scope`` is the strict reading of the unit. As ``_resolve_unit`` makes them: the
    types are 1.0.0's resources', then the stand-ins', then those of the blocks left out
    (a block of the strict reading at an address no resource holds, by the type of the
    first such block). A role is resolved from the first block at its address that
    creates something, whatever that block's type, by the same budget in the order of
    the blocks, and nothing else of the unit is: a role of 1.0.0's and a role left out.
    A role of a data source is read from its stated values, as the role pass reads a
    resource without a resolution (``access_scope.stated_resolution``); a role of
    1.0.0's that the strict reading does not have is unknown as a whole in
    ``_resolve_unit`` and names no service.
    """
    from threatcode.agentcore import access_scope  # it imports the parsers

    parsed = {resource.address for resource in resources}
    blocks = list(_resource_blocks(scope))
    # The first block at each address that creates something, as _resolve_unit takes it
    first: dict[str, tuple[_Scope, str, HclBlock]] = {}
    for owner, label, block in blocks:
        address = _address(owner, block)
        if address not in first and not _instances(owner, block.body).drop:
            first[address] = (owner, label, block)
    left_out = [
        (address, block.labels[0])
        for address, (_, _, block) in first.items()
        if address not in parsed
    ]
    stand_ins = [item for item in _stand_ins(scope) if item.address not in parsed]
    types = access_scope.node_types("terraform_hcl", resources, {}, stand_ins, left_out)
    found: dict[str, Resolution] = {}
    # The keys of the roles of resources and blocks by address, and the roles of data sources
    keys: dict[str, list[str]] = {}
    for key, resource in access_scope.keyed_resources(resources):
        if types[key] != IAM_ROLE:
            continue
        if resource.mode == "data":
            found[key] = access_scope.stated_resolution(key, resource.properties)
        else:
            keys.setdefault(resource.address, []).append(key)
    for address, kind in left_out:
        if types.get(address) == kind == IAM_ROLE:
            keys.setdefault(address, []).append(address)
    if not keys:
        return types, found
    budget = budget_for([block.body for _, _, block in blocks], budget_limit)
    for address, (owner, label, block) in first.items():
        if address in keys:
            heredocs = texts.heredocs(label, block)
            resolution = _resolve_block(owner, address, block, budget, heredocs)
            for key in keys[address]:
                found[key] = resolution
    return types, found


def _holds_a_type(scope: _Scope, accepts: Callable[[str], bool]) -> bool:
    """Whether the module, or a module it follows, declares a resource of a type
    ``accepts`` takes, one whose body is not an object included."""
    stack = [scope]
    while stack:
        current = stack.pop()
        if any(accepts(block.labels[0]) for _, block in current.blocks):
            return True
        if any(accepts(rtype) for rtype, _ in current.unreadable):
            return True
        stack.extend(current.children.values())
    return False


def _strict_scope(parsed: _Scope, documents: list[tuple[str, HclDocument]]) -> _Scope:
    """The unit read again in the mode that resolves no variable, local, module output or
    data source, with the same files and the local modules it calls.

    A module call is followed unless the input itself shows that it creates nothing (a
    count of 0 or an empty for_each written as such), so a module that 1.0.0 leaves out
    by a variable default or a tfvars value is read here. The modules 1.0.0 read are not
    read again.
    """
    session = _Session(no_variables=True)
    session.documents = dict(parsed.session.documents)
    scope = _Scope(
        session, "", parsed.directory, None, None, None, directory_mode=parsed.directory_mode
    )
    for label, document in documents:
        scope.add_document(label, document)
    _attach_modules(scope, session, [os.path.realpath(scope.directory)] if scope.directory else [])
    return scope


def _resolve_unit(
    resources: list[ParsedResource],
    scope: _Scope,
    texts: _SourceTexts,
    budget_limit: int | None,
) -> UnitResolution:
    """Give every managed resource of ``resources`` its resolution; return the unit's.

    ``scope`` is the strict reading of the unit (``_strict_scope``); each managed
    resource gets the resolution of the block with its address. A resource that the
    strict reading does not have (a module that a resolution limit left out) is unknown
    as a whole and exists only conditionally. A block of the strict reading that 1.0.0
    left out (a count or for_each that a variable default, a tfvars value or a local
    sets to nothing) is recorded in ``UnitResolution.left_out`` with its own resolution,
    existing only conditionally; a block that the input itself shows to create nothing
    is not.
    """
    # Imported here: the normalizer is loaded only for an input that is resolved
    from threatcode.agentcore.normalize import Dialect, normalize_unit

    blocks = list(_resource_blocks(scope))
    budget = budget_for([block.body for _, _, block in blocks], budget_limit)
    found: dict[str, tuple[Resolution, str]] = {}
    written: dict[str, tuple[_Scope, str, HclBlock]] = {}
    for owner, label, block in blocks:
        address = _address(owner, block)
        if address not in found and not _instances(owner, block.body).drop:
            resolution = _resolve_block(owner, address, block, budget, texts.heredocs(label, block))
            found[address] = (resolution, block.labels[0])
            written[address] = (owner, label, block)
    for resource in resources:
        if resource.mode == "data":
            continue
        entry = found.get(resource.address)
        if entry is not None:
            resource.resolution = entry[0]
            continue
        resource.resolution = Resolution(
            address=resource.address,
            resolved=Unknowns(resource.address).whole(
                UnknownReason.HCL_NOT_EVALUATED,
                "the resource is there only by the value of a variable",
            ),
            existence=Certainty.CONDITIONAL,
        )
    parsed_addresses = {resource.address for resource in resources}
    left_out = [
        _left_out(address, rtype, resolution, *written[address])
        for address, (resolution, rtype) in found.items()
        if address not in parsed_addresses
    ]
    stand_ins = [item for item in _stand_ins(scope) if item.address not in parsed_addresses]
    gaps = normalize_unit(Dialect.TERRAFORM, resources)
    if stand_ins:
        first = stand_ins[0].address
        gaps.append(
            Gap(
                GapReason.PROPERTIES_NOT_READABLE,
                f"the bodies of {len(stand_ins)} resources are not an object (the first is "
                f"{first}): they cannot be read, so these resources are reported as unknown, "
                "not as resources that set nothing",
                detail=first,
                count=len(stand_ins),
            )
        )
    return UnitResolution(
        format_type="terraform_hcl",
        gaps=gaps,
        truncated=budget.exhausted,
        steps=budget.spent,
        step_limit=budget.limit,
        stand_ins=stand_ins,
        left_out=left_out,
    )


_UNREADABLE_BODY: Final = "the body of the resource is not an object"


def _stand_ins(scope: _Scope) -> list[StandIn]:
    """A stand-in for each resource a JSON-syntax file of the unit states with a body that
    is not an object, which 1.0.0 drops: unknown as a whole, with the reason
    "malformed_input", so that what names it reads as a resource that cannot be read. The
    caller leaves out an address that another body of the unit does state."""
    found: list[StandIn] = []
    stack = [scope]
    while stack:
        current = stack.pop(0)
        for rtype, name in current.unreadable:
            address = f"{current.path}.{rtype}.{name}" if current.path else f"{rtype}.{name}"
            resolved = Unknowns(address).whole(UnknownReason.MALFORMED_INPUT, _UNREADABLE_BODY)
            resolution = Resolution(address=address, resolved=resolved)
            found.append(StandIn(address, rtype, rtype, resolution))
        stack.extend(current.children.values())
    return found


def _left_out(
    address: str, rtype: str, resolution: Resolution, owner: _Scope, label: str, block: HclBlock
) -> StandIn:
    """The record of a block 1.0.0 left out: its resolution, where it is, what switches it."""
    return StandIn(
        address,
        rtype,
        rtype,
        replace(resolution, existence=Certainty.CONDITIONAL),
        source_location=label,
        start_line=block.start_line,
        end_line=block.end_line,
        switched_by="; ".join(_switches(owner, block.body)),
    )


def _switches(scope: _Scope, body: Mapping[str, Any]) -> list[str]:
    """What may leave a block out, as the input writes it: what ``_existence`` reads.

    The ``count`` or ``for_each`` of each module call on the way to the block whose
    instances are not known, outermost first, then the block's own when it is not known
    to create an instance.
    """
    found: list[str] = []
    current = scope
    while current.parent is not None:
        parent = current.parent
        if current.call_instances_unknown:
            name = next(key for key, child in parent.children.items() if child is current)
            call = next((block for _, block in parent.calls if block.labels[0] == name), None)
            for key in ("count", "for_each"):
                if call is not None and key in call.body:
                    found.append(f"{key} of {current.path} = {_as_written(call.body[key])}")
        current = parent
    found.reverse()
    if _own_existence(scope, body) is Certainty.CONDITIONAL:
        for key in ("count", "for_each"):
            if key in body:
                found.append(f"{key} = {_as_written(body[key])}")
    return found


def _as_written(raw: object) -> str:
    """An expression as the file writes it: ``${...}`` around a whole expression taken off."""
    if isinstance(raw, str):
        inner = raw[2:-1]
        if raw.startswith("${") and raw.endswith("}") and "${" not in inner:
            return inner
        return raw
    import json

    return json.dumps(raw, default=str)


def _resource_blocks(scope: _Scope) -> Iterator[tuple[_Scope, str, HclBlock]]:
    """Every resource block of ``scope`` and of the modules it follows, in parse order."""
    for label, block in scope.blocks:
        if block.kind == "resource":
            yield scope, label, block
    for child in scope.children.values():
        yield from _resource_blocks(child)


def _address(scope: _Scope, block: HclBlock) -> str:
    rtype, name = block.labels
    return f"{scope.path}.{rtype}.{name}" if scope.path else f"{rtype}.{name}"


def _resolve_block(
    scope: _Scope,
    address: str,
    block: HclBlock,
    budget: ResolutionBudget,
    heredocs: frozenset[str],
) -> Resolution:
    """The resolution of one resource block, read in the mode that resolves no variable.

    The whole body is resolved in the order of the input, its meta-arguments included,
    so that each unknown part has the number the branch gave it (``Unknowns``); the
    meta-arguments are then taken out, so that they are neither attributes nor reads.
    """
    unknowns = Unknowns(address)
    resolver = _BodyResolver(scope, budget, unknowns, heredocs, json_syntax=block.json_syntax)
    if budget.exhausted:
        resolved = unknowns.whole(UnknownReason.BUDGET)
    else:
        whole = resolver.body(block.body)
        entries = tuple(entry for entry in whole.entries if entry[0] not in _META_ARGUMENTS)
        resolved = replace(whole, entries=entries)
    return Resolution(
        address=address,
        resolved=resolved,
        reads=collect_references(resolved),
        existence=_existence(scope, block.body),
        truncated=budget.exhausted,
    )


def _existence(scope: _Scope, body: Mapping[str, Any]) -> Certainty:
    """Definite when every instance count on the way to the block is known not to be 0."""
    current: _Scope | None = scope
    while current is not None:
        if current.call_instances_unknown:
            return Certainty.CONDITIONAL
        current = current.parent
    return _own_existence(scope, body)


def _own_existence(scope: _Scope, body: Mapping[str, Any]) -> Certainty:
    """Definite when the block's own count or for_each is known not to be 0 or empty."""
    if "count" in body:
        number = _as_int(evaluate_value(body["count"], scope))
        return Certainty.DEFINITE if number is not None and number > 0 else Certainty.CONDITIONAL
    if "for_each" in body:
        keys = _keys_of(evaluate_value(body["for_each"], scope))
        return Certainty.DEFINITE if keys else Certainty.CONDITIONAL
    return Certainty.DEFINITE


class _BodyResolver:
    """Resolves the body of one block: what the file shows exactly is known."""

    def __init__(
        self,
        scope: _Scope,
        budget: ResolutionBudget,
        unknowns: Unknowns,
        heredocs: frozenset[str],
        *,
        json_syntax: bool = False,
    ) -> None:
        self._scope = scope
        self._json_syntax = json_syntax
        self._budget = budget
        self._unknowns = unknowns
        # The names a heredoc is assigned to, unknown wherever they stand
        self._heredocs = heredocs
        # No string of the block is shown exactly (a heredoc stands where it is not
        # assigned to a name)
        self._no_strings = _EVERY_STRING in heredocs

    def body(self, body: Mapping[str, Any]) -> MapValue:
        """The resolved top-level body; see the class docstring."""
        value = self._mapping(body, 0)
        if isinstance(value, MapValue):
            return value
        return open_map((), value)

    def _not_evaluated(self, detail: str = "") -> Scalar:
        return self._unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED, detail)

    def _value(self, raw: object, depth: int) -> Value | None:
        # One unit per value that is looked at, a null included
        if not self._budget.spend():
            return self._unknowns.over_budget()
        if raw is None:
            # null is how Terraform writes "not set"
            return absent(Complete.NO_VALUE)
        if depth >= MAX_VALUE_DEPTH:
            return self._unknowns.too_deep()
        if isinstance(raw, Mapping):
            return self._mapping(raw, depth)
        if isinstance(raw, list):
            return self._list(raw, depth)
        if isinstance(raw, str) and self._no_strings:
            return self._not_evaluated("a heredoc stands in the block")
        if isinstance(raw, str) and "\\" in raw:
            # The parsed file keeps a backslash escape as written, so the text is not
            # what Terraform makes of it
            return self._not_evaluated("an escape sequence")
        if isinstance(raw, str) and _quote_outside_interpolation(raw):
            # python-hcl2 4.x takes the outer quotes off an expression that starts and
            # ends with a quoted string ("a" == var.x ? "b" : "c"), which then reads as
            # a literal; no literal holds a quote that is not escaped
            return self._not_evaluated("an expression the parsed file shows as text")
        evaluated = evaluate_value(raw, self._scope)
        if isinstance(evaluated, (Mapping, list, tuple)) and _holds_unknown(evaluated):
            # The evaluator keeps the shape of what jsonencode encodes when a part of it
            # is not known, so a collection with an unknown part may stand for text
            return self._not_evaluated("a value built from what is not known")
        return self._evaluated(evaluated, depth)

    def _mapping(self, raw: Mapping[Any, Any], depth: int) -> MapValue | Scalar:
        if not all(self._key_as_written(key) for key in raw):
            self._scope.session.diagnose(
                "warning",
                _KEY_NOT_A_NAME,
                f"a value of {self._unknowns.resource} is treated as unknown: an object in it "
                "has a key that may be an expression",
            )
            return self._not_evaluated("an object with a key that may be an expression")
        generated = _generated_names(raw.get(_DYNAMIC))
        entries: list[tuple[str, Value]] = []
        for key, child in raw.items():
            if self._budget.exhausted:
                # The keys that were not reached are unknown, not missing
                return open_map(entries, self._unknowns.over_budget())
            if generated and key == _DYNAMIC:
                continue
            value: Value | None
            if key in self._heredocs:
                value = self._not_evaluated("a heredoc")
            else:
                value = self._value(child, depth + 1)
            if key in generated:
                generated.remove(key)
                value = _with_generated(value, self._generated(key))
            if value is not None:
                entries.append((str(key), value))
        # Blocks that only a dynamic block makes
        for name in generated:
            if not self._budget.spend():
                return open_map(entries, self._unknowns.over_budget())
            entries.append((name, open_list((), self._generated(name))))
        return closed_map(entries, Complete.READ_WHOLE)

    def _key_as_written(self, key: object) -> bool:
        """Whether an object key is the text the parsed file shows, never an expression."""
        if not isinstance(key, str):
            return False
        if self._json_syntax:
            return "${" not in key and "%{" not in key
        return _PLAIN_NAME.fullmatch(key) is not None

    def _list(self, raw: list[Any], depth: int) -> ListValue:
        items: list[Value] = []
        for child in raw:
            if self._budget.exhausted:
                return open_list(items, self._unknowns.over_budget())
            value = self._value(child, depth + 1)
            if value is None:
                # null keeps its place in a list, and it is no text
                value = self._not_evaluated("null in a list")
            items.append(value)
        return closed_list(items, Complete.READ_WHOLE)

    def _generated(self, name: str) -> Scalar:
        return self._not_evaluated(f'the blocks a dynamic "{name}" block generates')

    def _evaluated(self, value: object, depth: int) -> Value | None:
        """What the evaluator gave for one expression, as a resolved value."""
        if is_unknown(value):
            return self._not_evaluated(value.reference)
        if value is None:
            return absent(Complete.NO_VALUE)
        if isinstance(value, bool):
            return known_scalar(value, Proof.STATED)
        if isinstance(value, (int, float)):
            number = _number_text(value)
            return self._not_evaluated() if number is None else known_scalar(number, Proof.STATED)
        if isinstance(value, str):
            return known_scalar(value, Proof.STATED)
        if depth >= MAX_VALUE_DEPTH:
            return self._unknowns.too_deep()
        if isinstance(value, Mapping):
            entries: list[tuple[str, Value]] = []
            for key, child in value.items():
                if not isinstance(key, str) or not self._budget.spend():
                    return self._not_evaluated("an object the evaluator built")
                found = self._evaluated(child, depth + 1)
                if found is not None:
                    entries.append((key, found))
            return closed_map(entries, Complete.READ_WHOLE)
        if isinstance(value, (list, tuple)):
            items: list[Value] = []
            for child in value:
                if not self._budget.spend():
                    return open_list(items, self._unknowns.over_budget())
                found = self._evaluated(child, depth + 1)
                items.append(found if found is not None else self._not_evaluated("null in a list"))
            return closed_list(items, Complete.READ_WHOLE)
        # A type the evaluator does not produce
        return self._not_evaluated()


def _holds_unknown(value: object) -> bool:
    """Whether an evaluated value holds a ``values.Unknown`` at any depth.

    Without a depth limit, unlike ``has_unknown``: what evaluation builds is bounded in
    size (``MAX_COLLECTION_SIZE``), and a part deeper than a limit must not count as known.
    """
    stack = [value]
    while stack:
        current = stack.pop()
        if is_unknown(current):
            return True
        if isinstance(current, Mapping):
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)
    return False


def _quote_outside_interpolation(text: str) -> bool:
    """Whether ``text`` holds a double quote outside every ``${...}`` and ``%{...}``.

    Inside an interpolation a quoted string is skipped whole, so a brace in it does not
    count. Text whose interpolations do not close counts as holding one: it is not shown
    to be a literal.
    """
    depth = 0
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if depth == 0:
            if text.startswith(("$${", "%%{"), position):
                position += 3
                continue
            if text.startswith(("${", "%{"), position):
                depth = 1
                position += 2
                continue
            if char == '"':
                return True
        elif char == '"':
            closing = text.find('"', position + 1)
            if closing < 0:
                return True
            position = closing
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        position += 1
    return depth != 0


def _generated_names(listed: object) -> list[str]:
    """The names of the blocks that the ``dynamic`` blocks of a body generate.

    A ``dynamic`` key that does not have the shape python-hcl2 gives dynamic blocks is an
    ordinary attribute, and nothing is returned for it.
    """
    if not isinstance(listed, list) or not listed:
        return []
    names: dict[str, None] = {}
    for entry in listed:
        if not isinstance(entry, Mapping) or not all(isinstance(name, str) for name in entry):
            return []
        for name in entry:
            names.setdefault(name)
    return list(names)


def _with_generated(written: Value | None, generated: Scalar) -> Value:
    """The blocks written out under a name, followed by what a dynamic block adds."""
    if isinstance(written, ListValue):
        return written if written.rest is not None else open_list(written.items, generated)
    # Not a list of blocks: what the name holds as a whole depends on the dynamic block
    return generated


def _number_text(value: int | float) -> str | None:
    """The text of a number; None when its text cannot be told for certain.

    Terraform has one number type and writes a whole number without a fraction, so
    ``1.0`` is ``1``. A float that Python writes with an exponent, or that is not
    finite, is left unknown.
    """
    if isinstance(value, int):
        return str(value)
    if value != value or value in (float("inf"), float("-inf")):
        return None
    if value.is_integer():
        return str(int(value)) if abs(value) < 2**53 else None
    text = repr(value)
    return None if "e" in text or "E" in text else text
