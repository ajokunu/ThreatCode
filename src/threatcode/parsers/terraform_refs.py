"""Reference resolution for Terraform plan JSON (``terraform show -json``).

A plan describes every resource twice. ``planned_values`` lists the instances that will
exist, with the attribute values Terraform knows at plan time. ``configuration`` lists
the resource blocks as written, where every argument is either a constant or the list of
names its expression refers to. ``PlanResolver`` joins the two, per instance:

- what each argument reads (``references``), and from that the dependencies of the
  instance;
- the attributes as a resolved value (see ``threatcode.ir.values``), in which an
  attribute that is unknown at plan time is unknown, not absent
  (``resource_changes[].change.after_unknown``).

What the plan JSON holds, and what follows from it:

- An expression is recorded as the names it refers to, never as text. An attribute that
  is unknown at plan time is therefore one ``Unknown`` segment that lists what it reads;
  the literal text around a reference and any function applied to it are not in the plan.
- ``planned_values`` leaves out what is unknown, and writes null for it inside lists, so
  a value that is missing is "not set" only where ``after_unknown`` says that nothing
  there is unknown. A resource for which the plan has no ``after_unknown`` (no
  ``resource_changes``, or no entry for it) has open attributes: what its planned values
  leave out is unknown, with what the configuration assigns there as its reads.
- Addresses in ``configuration`` are relative to their module and carry no instance key.
  References are resolved inside the module instance of the resource that makes them,
  module inputs (``var.x``) are followed to the arguments of the module call, and module
  outputs (``module.m.x``) into the child module.
- A write-only argument (Terraform 1.11) is null in ``planned_values`` whatever the
  configuration sets, and ``after_unknown`` does not mark it: "The prior state, planned
  state, and final state values for write-only arguments should always be null"
  (developer.hashicorp.com/terraform/plugin/sdkv2/resources/write-only-arguments, read
  2026-11-21). The plan does not say which arguments are write-only, and it holds the
  same null for an argument whose expression evaluates to null, which is "not set". So
  a null that ``after_unknown`` does not mark is "not set" unless the configuration
  shows that something is set there: the argument is a constant that has a value, it
  reads an ephemeral value, which no other argument of a resource takes, or its name
  ends in ``_wo``, as the names of write-only arguments do in that documentation and
  in hashicorp/aws (``password_wo``, ``secret_string_wo``). Such an argument is
  unknown, with the reason "write_only". The limits: a write-only argument under
  another name that is set from a variable or a reference is not told apart from an
  argument that evaluates to null, and reads as absent; and only the argument that
  stands at the path itself is looked at, so a write-only attribute inside an object
  that the configuration assigns as a whole, with one expression, is not seen.
- Local values are not in the plan JSON, so a reference made through one cannot be
  followed: it is recorded as an ``Unfollowed`` read that names the local value. Blocks
  made by ``dynamic`` are not in ``configuration`` either.
- A data source is something the plan reads, not something it creates: it is never the
  target of a reference. What its arguments refer to passes through it to the resource
  that uses it. Terraform lists a data source in ``planned_values`` only when it defers
  the read to apply, because an argument is not known yet; those entries are used here
  for their values and are not resources of the plan (see the plan parser).

Which instances a reference reaches. The plan records the block an expression refers to,
and an instance key only where the expression wrote a constant one. The rule:

1. ``aws_iam_role.agent["billing"]`` and ``aws_instance.web[0]`` name their instance:
   the reference reaches that instance, definite. A key that no instance has reaches
   nothing.
2. A block without ``count`` or ``for_each`` has one instance: a reference to it is
   definite.
3. Every other reference to a block with ``count`` or ``for_each`` (an index that is not
   a constant, a splat, a ``for`` expression, the block as a whole) reaches every
   instance, and none of them is definite, because the plan does not say which
   instances the expression selects:

   a. If the expression also reads ``each.key`` or ``count.index`` and the target has an
      instance with the key of the referring instance, the idiom is to index by that
      key. That instance is recorded as a conditional ``NodeAttribute`` and is a
      dependency. Every instance of the block is also recorded, once, as unknown reach
      (``AnyInstance``), because ``aws_sqs_queue.per[each.key].arn`` and
      ``[for k, q in aws_sqs_queue.per : q.arn if k != each.key]`` are the same names in
      a plan. Unknown reach is in ``references`` and in what an unknown value reads; it
      is not a dependency, because the graph makes an edge of every dependency.
   b. Otherwise every instance is recorded as a conditional ``NodeAttribute`` and is a
      dependency.

   The instances of a module call and of a deferred data source are selected the same
   way; what is reached through them carries the certainty of the selection.

The attribute a reference names is kept wherever the plan states it
(``aws_iam_role.agent["billing"].arn``, ``each.value.name``, ``var.role.arn``,
``module.agent["billing"].role_arn``). It cannot be kept behind an index that is not a
constant, where Terraform stops recording the path: ``aws_iam_role.agent[each.key].arn``
is ``aws_iam_role.agent`` and ``each.key`` in the plan, and ``module.m[each.key].out``
names neither the output nor an attribute. Such a reference has ``Access.OBJECT``.

Chains. A reference that passes through module inputs, module outputs and data sources
is followed for ``MAX_CHAIN_DEPTH`` steps. One that is longer, or that loops, is not
dropped: the reference that entered the chain is recorded as one ``Unfollowed`` read
with the reason "reference_chain", whole, so that the result does not depend on the
order in which instances are resolved. What a module input, a module output or a data
source instance reads is worked out once and shared.

Policy documents. An ``aws_iam_policy_document`` that is deferred keeps its statements
as arguments. For an attribute that is unknown and reads one such document and nothing
else, the document is rebuilt in IAM JSON shape (see
``threatcode.parsers.terraform_policy_document``) and handed over beside the resolved
value, as a ``RecoveredDocument``: the plan cannot show a function wrapped around the
reference, so the document is an assumption about the attribute, which stays unknown in
the resolved value. An attribute whose planned value is text is never recovered: the
text is what will be deployed.

Limits. The work is bounded by a ``ResolutionBudget``. When it runs out, what was not
resolved is unknown with the reason "budget" and the instance is marked as truncated;
nothing reads as absent because of it. Nothing here raises on input of the wrong shape:
a part that cannot be read is skipped.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final, NamedTuple

from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.values import (
    MAX_VALUE_DEPTH,
    OVER_BUDGET,
    TOO_DEEP,
    Access,
    AnyInstance,
    AttributePath,
    Certainty,
    ListValue,
    MapValue,
    NodeAttribute,
    PathPart,
    Read,
    ResolutionBudget,
    Scalar,
    Unfollowed,
    Unknown,
    UnknownReason,
    Value,
    literal_text,
    size_of,
    strongest,
    text_scalar,
    unknown_map,
    weaken,
)
from threatcode.parsers.terraform_addresses import (
    Index,
    Key,
    Mode,
    ModulePath,
    PlannedInstance,
    Traversal,
    attribute_of,
    block_address,
    is_expression,
    parse_traversal,
    parse_traversals,
    tokenize,
)
from threatcode.parsers.terraform_policy_document import (
    merge_documents,
    parse_policy_json,
    to_policy_document,
)

# Max nesting depth of Terraform modules that is followed
MAX_MODULE_DEPTH: Final = 50

# How many module inputs, module outputs and data sources one reference is followed
# through; a longer chain ends in an Unfollowed read
MAX_CHAIN_DEPTH: Final = 32

POLICY_DOCUMENT: Final = "aws_iam_policy_document"

# The attributes of a policy document data source that hold the rendered document
_DOCUMENT_ATTRIBUTES: Final = ("json", "minified_json")

# Nested blocks whose order in planned values is the order of the configuration. Every
# other kind of block is paired by its constant arguments, because the plan lists the
# blocks of a set in hash order.
_ORDERED_BLOCKS: Final = frozenset({(POLICY_DOCUMENT, ("statement",))})

# The arguments through which an aws_iam_policy_document merges other documents
_SOURCE_ARGUMENTS: Final = ("source_policy_documents", "source_json")
_OVERRIDE_ARGUMENTS: Final = ("override_policy_documents", "override_json")

_ASSUMPTION: Final = (
    "assumed to be the document of {address}, unchanged: the plan records that the "
    "attribute reads this data source, not the expression, so a function applied to the "
    "document or a different instance of the data source cannot be ruled out"
)


@dataclass(frozen=True)
class InstanceResolution:
    """What ``PlanResolver`` works out for one instance."""

    resolved: MapValue
    references: dict[AttributePath, tuple[Read, ...]]
    dependencies: list[str]
    # Policy documents rebuilt for attributes that are unknown, by attribute path
    recovered: dict[AttributePath, RecoveredDocument]
    # Whether the resolution budget ran out before the instance was resolved in full
    truncated: bool


# -- Resolution of one expression ----------------------------------------------------------


@dataclass(frozen=True)
class _Scope:
    """Where an expression is written: its module instance and what ``each`` means."""

    module: ModulePath
    key: Key
    for_each: Mapping[str, Any] | None


@dataclass(frozen=True)
class _Reads:
    """What one expression, or one step of a chain, reads."""

    references: tuple[Read, ...] = ()
    # The longest chain of module inputs, module outputs and data sources below it
    height: int = 0


_NOTHING: Final = _Reads()

# One step of following a reference; the same step twice is a cycle
_Step = tuple[ModulePath, str, str]
# What a step of a chain reads is worked out once, per module input, module output and
# data source instance
_Unit = tuple[ModulePath, str, str, Key]
# A block of the plan: module instance, mode, type and name
_Block = tuple[ModulePath, Mode, str, str]


class _CutError(Exception):
    """A chain of references that is not followed to its end.

    It is raised where the chain is cut and caught where the chain was entered, so that
    the whole reference becomes one ``Unfollowed`` read. Nothing that was worked out on
    the way is kept or shared: it would depend on where the chain was entered.
    """

    def __init__(self, reason: UnknownReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class _Selection(NamedTuple):
    """The instances of a block that one reference reaches; see the module docstring."""

    key: Key = None
    certainty: Certainty = Certainty.DEFINITE
    # Every instance, each with ``certainty``; ``key`` is not used
    every: bool = False
    # ``key`` was picked by inference among several: the block is also unknown reach
    narrowed: bool = False


_EVERY: Final = _Selection(certainty=Certainty.CONDITIONAL, every=True)


def _select(
    keys: Mapping[Key, object], index: Index | None, own_key: Key, paired: bool
) -> _Selection | None:
    """Pick the instances a reference reaches; None when it reaches nothing.

    ``keys`` are the instance keys of the block, ``index`` the constant key the
    reference wrote, ``own_key`` the key of the instance that refers, and ``paired``
    whether the expression reads ``each.key`` or ``count.index``. Nothing here walks the
    keys, so the cost does not grow with the number of instances.
    """
    if index is not None:
        return _Selection(index.key) if index.key in keys else None
    if len(keys) == 1 and None in keys:
        return _Selection()
    if paired and own_key is not None and own_key in keys:
        return _Selection(own_key, Certainty.CONDITIONAL, narrowed=len(keys) > 1)
    return _EVERY


def _named(read: Read, attribute: str) -> Read:
    """Name the attribute when the reference came through a value that was then indexed."""
    if not attribute or isinstance(read, Unfollowed) or read.attribute:
        return read
    return replace(read, attribute=attribute, access=Access.ATTRIBUTE)


def _addresses(reads: Sequence[Read], into: dict[str, None]) -> None:
    """Add every node that ``reads`` reach or may reach to ``into``."""
    for read in reads:
        if isinstance(read, NodeAttribute):
            into.setdefault(read.address)
        elif isinstance(read, AnyInstance):
            for address in read.addresses:
                into.setdefault(address)


def _lost(reads: Sequence[Read]) -> str:
    """Say what an unknown value reads that could not be followed, for its detail."""
    locals_ = [
        read.name
        for read in reads
        if isinstance(read, Unfollowed) and read.reason is UnknownReason.LOCAL_VALUE
    ]
    parts: list[str] = []
    if locals_:
        names = ", ".join(dict.fromkeys(locals_))
        parts.append(f"reads {names}, which the plan JSON does not carry")
    for read in reads:
        if isinstance(read, Unfollowed) and read.reason is not UnknownReason.LOCAL_VALUE:
            parts.append(f"{read.name or 'a reference'}: {read.reason.explanation}")
    return "; ".join(parts)


class _InstanceWalk:
    """What the walk over the configuration of one instance has found so far."""

    def __init__(self) -> None:
        # Attribute path, in planned values, to what the argument there reads
        self.references: dict[AttributePath, tuple[Read, ...]] = {}
        # Paths that have an argument in the configuration
        self.arguments: set[AttributePath] = set()
        # For a path with arguments below it: what those read, merged when asked for
        self.below: dict[AttributePath, list[tuple[Read, ...]]] = {}
        # For a path with arguments below it: the keys and indexes that lead to them
        self.children: dict[AttributePath, dict[PathPart, None]] = {}
        # Paths assigned from one policy document and nothing else
        self.documents: dict[AttributePath, PlannedInstance] = {}
        # The documents rebuilt for paths whose value is unknown
        self.recovered: dict[AttributePath, RecoveredDocument] = {}
        # The mappings and lists of after_unknown that mark something as unknown, by id()
        self.marked_parts: frozenset[int] = frozenset()
        # Paths at which the configuration sets something that a null in the planned
        # values does not take back; see _set_beyond_the_plan
        self.beyond_plan: set[AttributePath] = set()

    def record(self, path: AttributePath, reads: tuple[Read, ...], conditional: bool) -> None:
        references = reads
        if conditional:
            references = tuple(weaken(read) for read in references)
        known = self.references.get(path)
        if known:
            references = strongest((*known, *references))
        if references:
            self.references[path] = references
        self.arguments.add(path)
        for length in range(len(path)):
            prefix = path[:length]
            self.children.setdefault(prefix, {}).setdefault(path[length])
            if length and references:
                self.below.setdefault(prefix, []).append(references)

    def reads_at(self, path: AttributePath) -> tuple[Read, ...] | None:
        """What an unknown value at ``path`` is computed from; None if no argument is.

        The argument is the one at the path or at the nearest path above it (a map or an
        attribute written as one expression); failing that, the arguments below it.
        """
        for length in range(len(path), -1, -1):
            prefix = path[:length]
            if prefix in self.arguments:
                return self.references.get(prefix, ())
        if path in self.children:
            return strongest(read for reads in self.below.get(path, ()) for read in reads)
        return None


class PlanResolver:
    """Resolves the references and attribute values of the instances of one plan."""

    def __init__(
        self,
        plan: Mapping[str, Any],
        instances: Sequence[PlannedInstance],
        budget: ResolutionBudget,
    ) -> None:
        self._budget = budget
        self._instances: dict[_Block, dict[Key, PlannedInstance]] = {}
        self._module_keys: dict[tuple[ModulePath, str], dict[Key, None]] = {}
        self._under: dict[ModulePath, list[str]] = {}
        for instance in instances:
            identity = (instance.module, instance.mode, instance.type, instance.name)
            self._instances.setdefault(identity, {})[instance.key] = instance
            for depth in range(1, len(instance.module) + 1):
                name, key = instance.module[depth - 1]
                self._module_keys.setdefault((instance.module[: depth - 1], name), {})[key] = None
                if instance.mode != "data":
                    self._under.setdefault(instance.module[:depth], []).append(instance.address)

        self._changes: dict[str, Mapping[str, Any]] = {}
        changes = plan.get("resource_changes")
        for entry in changes if isinstance(changes, list) else ():
            if not isinstance(entry, Mapping) or "deposed" in entry:
                continue
            address, change = entry.get("address"), entry.get("change")
            if isinstance(address, str) and isinstance(change, Mapping):
                self._changes.setdefault(address, change)

        # Module call names from the root, to the configuration of that module
        self._modules: dict[tuple[str, ...], Mapping[str, Any]] = {}
        self._resources: dict[tuple[tuple[str, ...], Mode, str, str], Mapping[str, Any]] = {}
        self._calls: dict[tuple[tuple[str, ...], str], Mapping[str, Any]] = {}
        configuration = plan.get("configuration")
        root = configuration.get("root_module") if isinstance(configuration, Mapping) else None
        if isinstance(root, Mapping):
            self._index_configuration(root)

        # By id(): two entries of planned_values with one address stay two instances.
        # The instances outlive the resolver's use, so their ids are stable.
        self._done: dict[int, InstanceResolution] = {}
        self._in_progress: set[str] = set()
        self._inherited: dict[ModulePath, tuple[str, ...]] = {}
        # Recovered policy documents by the address of their data source. A document is
        # built once and shared by every attribute that is assigned from it.
        self._recovered: dict[str, MapValue | None] = {}
        # What each step of a chain reads, once it was followed to its end
        self._units: dict[_Unit, _Reads] = {}
        # Per block and attribute: every instance as a conditional reference, and the
        # block as unknown reach. Built once and shared by every expression that reads
        # the block, so that a reference costs the same however many instances there are.
        self._every: dict[tuple[_Block, str], tuple[Read, ...]] = {}
        self._any: dict[tuple[_Block, str], AnyInstance] = {}
        # Unknown reach through the instances of a module call or a data source, with
        # the longest chain below it; see _unit
        self._reach: dict[tuple[object, ...], tuple[AnyInstance, int]] = {}
        # The references of each expression of the configuration, read once: a block
        # with many instances has its expressions followed once per instance. By id():
        # the configuration outlives the resolver's use.
        self._parsed: dict[int, list[Traversal]] = {}
        # The managed instances for which the plan holds no after_unknown
        self.unmarked: list[str] = []
        # The managed instances whose planned values are not an object
        self.unreadable: list[str] = []

    @property
    def truncated(self) -> bool:
        """Whether the resolution budget ran out, so that some instances are truncated."""
        return self._budget.exhausted

    def _index_configuration(self, root: Mapping[str, Any]) -> None:
        pending: list[tuple[tuple[str, ...], Mapping[str, Any]]] = [((), root)]
        while pending:
            names, module = pending.pop()
            self._modules[names] = module
            resources = module.get("resources")
            for resource in resources if isinstance(resources, list) else ():
                if not isinstance(resource, Mapping):
                    continue
                kind, name = resource.get("type"), resource.get("name")
                if not isinstance(kind, str) or not isinstance(name, str):
                    continue
                address = resource.get("address")
                is_data = resource.get("mode") == "data" or (
                    isinstance(address, str) and address.startswith("data.")
                )
                mode: Mode = "data" if is_data else "managed"
                self._resources.setdefault((names, mode, kind, name), resource)
            calls = module.get("module_calls")
            for call_name, call in calls.items() if isinstance(calls, Mapping) else ():
                if not isinstance(call_name, str) or not isinstance(call, Mapping):
                    continue
                self._calls[(names, call_name)] = call
                child = call.get("module")
                if isinstance(child, Mapping) and len(names) < MAX_MODULE_DEPTH:
                    pending.append(((*names, call_name), child))

    # -- One instance ----------------------------------------------------------------------

    def resolve(self, instance: PlannedInstance) -> InstanceResolution:
        """Resolve one instance; the result for an address is worked out once."""
        done = self._done.get(id(instance))
        if done is not None:
            return done

        self._in_progress.add(instance.address)
        try:
            resolution = self._resolve(instance)
        finally:
            self._in_progress.discard(instance.address)
        self._done[id(instance)] = resolution
        return resolution

    def _resolve(self, instance: PlannedInstance) -> InstanceResolution:
        if self._budget.exhausted:
            # Not reached: unknown as a whole, never empty
            return InstanceResolution(unknown_map(UnknownReason.BUDGET), {}, [], {}, True)

        names = _names(instance.module)
        config = self._resources.get((names, instance.mode, instance.type, instance.name))
        walk = _InstanceWalk()
        meta: dict[AttributePath, tuple[Read, ...]] = {}
        explicit: list[str] = []
        if config is not None:
            scope = _Scope(
                instance.module, instance.key, _mapping(config.get("for_each_expression"))
            )
            self._walk(
                config.get("expressions"), instance.values, (), instance.type, scope, walk, False, 0
            )
            # The meta-arguments are evaluated outside the instance, where "each" has no
            # meaning. An instance made by for_each over another resource exists because
            # of the instance with its key, so that reference is paired by key; count
            # reads the resource as a whole.
            outside = _Scope(instance.module, instance.key, None)
            for name in ("count", "for_each"):
                expression = config.get(f"{name}_expression")
                if is_expression(expression):
                    reads = self._expression(expression, outside, (), name == "for_each")
                    if reads.references:
                        meta[(name,)] = reads.references
            explicit = self._depends_on(config.get("depends_on"), outside)

        change = self._changes.get(instance.address)
        marks = change.get("after_unknown") if change is not None else None
        marked = isinstance(marks, Mapping)
        tree: Value | None
        if instance.readable:
            if not marked and instance.mode != "data":
                self.unmarked.append(instance.address)
            if marked:
                walk.marked_parts = _marked_parts(marks)
            tree = self._build(instance.values, marks if marked else None, (), walk, 0, marked)
        else:
            # Values that cannot be read do not show that nothing is set. What the
            # configuration assigns is kept as what the unknown resource reads.
            if instance.mode != "data":
                self.unreadable.append(instance.address)
            tree = unknown_map(
                UnknownReason.MALFORMED_INPUT,
                "the planned values are not an object",
                strongest(read for reads in walk.references.values() for read in reads),
            )

        references = {**walk.references, **meta}
        dependencies: dict[str, None] = dict.fromkeys(explicit)
        for reads_at_path in references.values():
            for read in reads_at_path:
                # Unknown reach is not a dependency; see the module docstring
                if isinstance(read, NodeAttribute):
                    dependencies.setdefault(read.address)
        for address in self._inherited_dependencies(instance.module):
            dependencies.setdefault(address)
        dependencies.pop(instance.address, None)

        return InstanceResolution(
            resolved=tree if isinstance(tree, MapValue) else MapValue((), OVER_BUDGET),
            references=references,
            dependencies=list(dependencies),
            recovered=walk.recovered,
            truncated=self._budget.exhausted,
        )

    # -- Walking the configuration of an instance --------------------------------------------

    def _walk(
        self,
        node: object,
        planned: object,
        path: AttributePath,
        resource_type: str,
        scope: _Scope,
        walk: _InstanceWalk,
        conditional: bool,
        depth: int,
    ) -> None:
        """Record what each argument below ``node`` reads, at its path in ``planned``."""
        if depth > MAX_VALUE_DEPTH or not self._budget.spend():
            return
        if is_expression(node):
            walk.record(path, self._expression(node, scope, (), False).references, conditional)
            document = self._document(node, scope, ())
            if document is not None:
                walk.documents[path] = document
            if _set_beyond_the_plan(node, path, exact=not conditional):
                walk.beyond_plan.add(path)
        elif isinstance(node, Mapping):
            for key, child in node.items():
                below = planned.get(key) if isinstance(planned, Mapping) else None
                self._walk(
                    child,
                    below,
                    (*path, str(key)),
                    resource_type,
                    scope,
                    walk,
                    conditional,
                    depth + 1,
                )
        elif isinstance(node, list):
            blocks = [block for block in node if isinstance(block, Mapping)]
            if not isinstance(planned, list):
                # The blocks are not in planned values; keep their configuration order
                for index, block in enumerate(blocks):
                    self._walk(
                        block,
                        None,
                        (*path, index),
                        resource_type,
                        scope,
                        walk,
                        conditional,
                        depth + 1,
                    )
                return
            ordered = (resource_type, _block_names(path)) in _ORDERED_BLOCKS
            pairing = self._pairing(blocks, planned, ordered)
            for index, block in enumerate(blocks):
                for target, exact in pairing[index]:
                    self._walk(
                        block,
                        planned[target],
                        (*path, target),
                        resource_type,
                        scope,
                        walk,
                        conditional or not exact,
                        depth + 1,
                    )

    def _pairing(
        self, blocks: Sequence[Mapping[str, Any]], planned: Sequence[object], ordered: bool
    ) -> list[list[tuple[int, bool]]]:
        """For each configuration block, the planned blocks it may describe.

        Each planned block comes with whether the pairing is exact. Planned blocks of a
        set are in hash order, so a block is paired by its constant arguments: with the
        planned block that has the same constants, exactly when no other configuration
        block fits that planned block and the configuration block fits no other. A
        planned block that no configuration block fits (the provider rewrote a constant)
        is described by all of them, inexactly.
        """
        pairs: list[list[tuple[int, bool]]] = [[] for _ in blocks]
        if ordered and len(blocks) == len(planned):
            for index in range(len(blocks)):
                pairs[index].append((index, True))
            return pairs

        # Configuration blocks by the arguments they set to a constant, then by the
        # values of those constants, so that each planned block is looked up, not searched
        shapes: dict[tuple[str, ...], dict[tuple[str, ...], list[int]]] = {}
        for index, block in enumerate(blocks):
            keys = tuple(
                key
                for key, node in block.items()
                if is_expression(node) and node.get("constant_value") is not None
            )
            constants = tuple(_canonical(block[key]["constant_value"], 0) for key in keys)
            shapes.setdefault(keys, {}).setdefault(constants, []).append(index)

        for target, planned_block in enumerate(planned):
            if not self._budget.spend():
                break
            fitting: list[int] = []
            if isinstance(planned_block, Mapping):
                for keys, by_constants in shapes.items():
                    values = tuple(_canonical(planned_block.get(key), 0) for key in keys)
                    fitting.extend(
                        index
                        for index in by_constants.get(values, ())
                        if self._nested_fit(blocks[index], planned_block, 0)
                    )
            if fitting:
                for index in fitting:
                    pairs[index].append((target, len(fitting) == 1))
            elif self._budget.spend(len(blocks)):
                for index in range(len(blocks)):
                    pairs[index].append((target, False))
        return [
            found if len(found) == 1 else [(target, False) for target, _ in found]
            for found in pairs
        ]

    def _nested_fit(self, block: Mapping[str, Any], planned: Mapping[str, Any], depth: int) -> bool:
        """Whether the blocks nested in a configuration block fit a planned block.

        Every nested configuration block needs a planned block of the same name with its
        constants. When the budget runs out the answer is yes: a pairing that cannot be
        ruled out is kept, as an inexact one.
        """
        if depth >= MAX_VALUE_DEPTH:
            return True
        for key, node in block.items():
            if not isinstance(node, list):
                continue
            below = planned.get(key)
            if not isinstance(below, list):
                return False
            for nested in node:
                if not isinstance(nested, Mapping):
                    continue
                if not self._budget.spend(len(below) + 1):
                    return True
                if not any(
                    isinstance(candidate, Mapping)
                    and _constants_fit(nested, candidate)
                    and self._nested_fit(nested, candidate, depth + 1)
                    for candidate in below
                ):
                    return False
        return True

    # -- Expressions -------------------------------------------------------------------------

    def _traversals(self, expression: Mapping[str, Any]) -> list[Traversal]:
        """The references an expression makes; see ``parse_traversals``."""
        known = self._parsed.get(id(expression))
        if known is None:
            known = parse_traversals(expression.get("references"))
            self._parsed[id(expression)] = known
        return known

    def _expression(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...], pair: bool
    ) -> _Reads:
        """Follow every reference of one expression to what it reads.

        ``pair`` says that an unindexed reference to a block with several instances
        stands for the instance with the key of the scope, as ``each.key`` in the
        expression does.

        ``steps`` is the chain the expression is part of. With no steps this is the
        expression of an argument: a reference whose chain is cut becomes an
        ``Unfollowed`` read here. Inside a chain the cut is passed on to where the chain
        was entered.
        """
        traversals = self._traversals(expression)
        if not traversals:
            return _NOTHING
        paired = pair or any(
            traversal.kind in ("each_key", "count_index") for traversal in traversals
        )
        found: list[tuple[Read, ...]] = []
        height = 0
        for traversal in traversals:
            try:
                if not self._budget.spend():
                    raise _CutError(UnknownReason.BUDGET)
                reads = self._follow(traversal, scope, steps, paired)
                if not self._budget.spend(len(reads.references)):
                    raise _CutError(UnknownReason.BUDGET)
            except _CutError as cut:
                if steps:
                    raise
                found.append((Unfollowed(cut.reason, traversal.source),))
                if cut.reason is UnknownReason.BUDGET:
                    break
                continue
            if reads.references:
                found.append(reads.references)
            height = max(height, reads.height)
        if len(found) == 1:
            # The usual case; a tuple a block shares is passed on as it is
            return _Reads(found[0], height)
        return _Reads(strongest(read for part in found for read in part), height)

    def _follow(
        self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...], paired: bool
    ) -> _Reads:
        """What one reference of an expression reads."""
        if traversal.kind == "resource":
            if traversal.mode == "data":
                return self._data_source(traversal, scope, steps, paired)
            return self._managed(traversal, scope, paired)
        if traversal.kind == "module":
            return self._module(traversal, scope, steps, paired)
        if traversal.kind == "var":
            return self._variable(traversal, scope, steps)
        if traversal.kind == "each_value":
            return self._each_value(traversal, scope, steps)
        if traversal.kind == "local":
            return _Reads((Unfollowed(UnknownReason.LOCAL_VALUE, f"local.{traversal.name}"),))
        return _NOTHING

    def _managed(self, traversal: Traversal, scope: _Scope, paired: bool) -> _Reads:
        """A reference to a managed resource, in the module instance of the scope."""
        block: _Block = (scope.module, "managed", traversal.type, traversal.name)
        instances = self._instances.get(block)
        if not instances:
            return _NOTHING
        selection = _select(instances, traversal.index, scope.key, paired)
        if selection is None:
            return _NOTHING
        attribute = attribute_of(traversal.rest)
        if selection.every:
            return _Reads(self._every_instance(block, instances, attribute))
        access = Access.ATTRIBUTE if attribute else Access.OBJECT
        node = NodeAttribute(
            instances[selection.key].address, attribute, access, selection.certainty
        )
        if not selection.narrowed:
            return _Reads((node,))
        return _Reads((node, self._any_instance(block, instances, attribute)))

    def _every_instance(
        self, block: _Block, instances: Mapping[Key, PlannedInstance], attribute: str
    ) -> tuple[Read, ...]:
        """Every instance of a block as a conditional reference; one tuple per block."""
        known = self._every.get((block, attribute))
        if known is None:
            access = Access.ATTRIBUTE if attribute else Access.OBJECT
            known = tuple(
                NodeAttribute(instance.address, attribute, access, Certainty.CONDITIONAL)
                for instance in instances.values()
            )
            self._every[(block, attribute)] = known
        return known

    def _any_instance(
        self, block: _Block, instances: Mapping[Key, PlannedInstance], attribute: str
    ) -> AnyInstance:
        """A block as unknown reach; one object per block."""
        known = self._any.get((block, attribute))
        if known is None:
            addresses = tuple(instance.address for instance in instances.values())
            known = AnyInstance(
                block_address(addresses[0]),
                addresses,
                attribute,
                Access.ATTRIBUTE if attribute else Access.OBJECT,
            )
            self._any[(block, attribute)] = known
        return known

    def _unit(
        self,
        unit: _Unit,
        step: _Step,
        steps: tuple[_Step, ...],
        evaluate: Callable[[tuple[_Step, ...]], _Reads],
    ) -> _Reads:
        """What one step of a chain reads: worked out once, then shared.

        A chain may be ``MAX_CHAIN_DEPTH`` steps long. The height of a result is the
        number of steps below and including it, so whether a chain fits is the same
        question whether the step was followed before or is followed now, and the
        answer does not depend on the order in which instances are resolved.
        """
        known = self._units.get(unit)
        if known is not None:
            if len(steps) + known.height > MAX_CHAIN_DEPTH:
                raise _CutError(UnknownReason.REFERENCE_CHAIN)
            return known
        if step in steps or len(steps) >= MAX_CHAIN_DEPTH:
            raise _CutError(UnknownReason.REFERENCE_CHAIN)
        inner = evaluate((*steps, step))
        reads = _Reads(inner.references, inner.height + 1)
        self._units[unit] = reads
        return reads

    def _data_source(
        self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...], paired: bool
    ) -> _Reads:
        """Follow a reference to a data source to what the data source reads.

        A data source is something the plan reads, not something it creates, so it is
        never the target of a reference; what its arguments refer to passes through it.
        """
        config = self._resources.get((_names(scope.module), "data", traversal.type, traversal.name))
        if config is None:
            return _NOTHING
        block: _Block = (scope.module, "data", traversal.type, traversal.name)
        instances = self._instances.get(block)
        selection: _Selection | None
        if instances:
            # Deferred to apply: its instances and their keys are in the plan
            selection = _select(instances, traversal.index, scope.key, paired)
            if selection is None:
                return _NOTHING
        elif traversal.index is not None:
            selection = _Selection(traversal.index.key)
        elif paired and scope.key is not None:
            selection = _Selection(scope.key, Certainty.CONDITIONAL)
        else:
            selection = _Selection()

        keys: Sequence[Key] = list(instances) if selection.every and instances else [selection.key]
        found: list[Read] = []
        height = 0
        for key in keys:
            unit = self._data_unit(block, key, config, steps)
            height = max(height, unit.height)
            self._charge(len(unit.references))
            if selection.certainty is Certainty.CONDITIONAL:
                found.extend(weaken(read) for read in unit.references)
            else:
                found.extend(unit.references)
        if selection.narrowed and instances:
            found.append(self._data_reach(block, instances, config, steps))
        return _Reads(strongest(found), height)

    def _data_unit(
        self, block: _Block, key: Key, config: Mapping[str, Any], steps: tuple[_Step, ...]
    ) -> _Reads:
        """What one instance of a data source reads through its arguments."""
        module, _, kind, name = block
        label = f"{kind}.{name}"

        def evaluate(inner_steps: tuple[_Step, ...]) -> _Reads:
            for_each = _mapping(config.get("for_each_expression"))
            inner = _Scope(module, key, for_each)
            found: list[Read] = []
            height = 0
            for argument in self._arguments(config.get("expressions"), 0):
                reads = self._expression(argument, inner, inner_steps, False)
                found.extend(reads.references)
                height = max(height, reads.height)
            if is_expression(for_each):
                reads = self._expression(for_each, _Scope(module, key, None), inner_steps, True)
                found.extend(reads.references)
                height = max(height, reads.height)
            return _Reads(strongest(found), height)

        return self._unit((module, "data", label, key), (module, "data", label), steps, evaluate)

    def _data_reach(
        self,
        block: _Block,
        instances: Mapping[Key, PlannedInstance],
        config: Mapping[str, Any],
        steps: tuple[_Step, ...],
    ) -> AnyInstance:
        """Everything the instances of a deferred data source read, as unknown reach."""
        known = self._reach.get(("data", block))
        if known is None:
            addresses: dict[str, None] = {}
            height = 0
            for key in instances:
                unit = self._data_unit(block, key, config, steps)
                self._charge(len(unit.references))
                _addresses(unit.references, addresses)
                height = max(height, unit.height)
            first = next(iter(instances.values()))
            known = (AnyInstance(block_address(first.address), tuple(addresses)), height)
            self._reach[("data", block)] = known
        return self._within_the_limit(known, steps)

    def _within_the_limit(
        self, reach: tuple[AnyInstance, int], steps: tuple[_Step, ...]
    ) -> AnyInstance:
        """Unknown reach that was worked out before, if its chains fit here too; see _unit."""
        found, height = reach
        if len(steps) + height > MAX_CHAIN_DEPTH:
            raise _CutError(UnknownReason.REFERENCE_CHAIN)
        return found

    def _arguments(self, node: object, depth: int) -> Iterator[Mapping[str, Any]]:
        """Every argument below a node of ``expressions``, nested blocks included."""
        if depth > MAX_VALUE_DEPTH:
            raise _CutError(UnknownReason.TOO_DEEP)
        self._charge(1)
        if is_expression(node):
            yield node
        elif isinstance(node, Mapping):
            for child in node.values():
                yield from self._arguments(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                yield from self._arguments(child, depth + 1)

    def _charge(self, amount: int) -> None:
        """Spend on a step of a chain; a chain the budget does not cover is cut."""
        if not self._budget.spend(amount):
            raise _CutError(UnknownReason.BUDGET)

    def _module(
        self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...], paired: bool
    ) -> _Reads:
        """Follow ``module.m.output`` into the child module."""
        call = self._calls.get((_names(scope.module), traversal.name))
        child = call.get("module") if call is not None else None
        outputs = child.get("outputs") if isinstance(child, Mapping) else None
        if not isinstance(outputs, Mapping):
            return _NOTHING
        known = self._module_keys.get((scope.module, traversal.name))
        selection: _Selection | None
        if known:
            selection = _select(known, traversal.index, scope.key, paired)
            if selection is None:
                return _NOTHING
        elif traversal.index is not None:
            selection = _Selection(traversal.index.key)
        else:
            # A module without planned instances can still pass a value through
            selection = _Selection(scope.key if paired else None)

        output = (
            traversal.rest[0] if traversal.rest and isinstance(traversal.rest[0], str) else None
        )
        # With a computed index the plan does not name the output; any of them may be meant
        wanted = (output,) if output is not None else tuple(str(name) for name in outputs)
        attribute = attribute_of(traversal.rest[1:]) if output is not None else ""
        inferred = selection.certainty is Certainty.CONDITIONAL or output is None
        keys: Sequence[Key] = list(known) if selection.every and known else [selection.key]
        found: list[Read] = []
        height = 0
        for key in keys:
            inner = (*scope.module, (traversal.name, key))
            for name in wanted:
                unit = self._output_unit(inner, name, outputs, steps)
                height = max(height, unit.height)
                self._charge(len(unit.references))
                for read in unit.references:
                    read = _named(read, attribute)
                    found.append(weaken(read) if inferred else read)
        if selection.narrowed and known:
            found.append(self._module_reach(scope, traversal.name, known, wanted, outputs, steps))
        return _Reads(strongest(found), height)

    def _output_unit(
        self,
        module: ModulePath,
        name: str,
        outputs: Mapping[str, Any],
        steps: tuple[_Step, ...],
    ) -> _Reads:
        """What one output of one module instance reads."""
        declared = outputs.get(name)
        expression = declared.get("expression") if isinstance(declared, Mapping) else None
        if not isinstance(expression, Mapping):
            return _NOTHING
        scope = _Scope(module, None, None)
        return self._unit(
            (module, "output", name, None),
            (module, "output", name),
            steps,
            lambda inner_steps: self._expression(expression, scope, inner_steps, False),
        )

    def _module_reach(
        self,
        scope: _Scope,
        call_name: str,
        known: Mapping[Key, None],
        wanted: tuple[str, ...],
        outputs: Mapping[str, Any],
        steps: tuple[_Step, ...],
    ) -> AnyInstance:
        """Everything the instances of a module call pass out, as unknown reach."""
        identity = ("module", scope.module, call_name, wanted)
        found = self._reach.get(identity)
        if found is None:
            addresses: dict[str, None] = {}
            height = 0
            for key in known:
                for name in wanted:
                    unit = self._output_unit(
                        (*scope.module, (call_name, key)), name, outputs, steps
                    )
                    self._charge(len(unit.references))
                    _addresses(unit.references, addresses)
                    height = max(height, unit.height)
            label = f"{_module_text(scope.module)}module.{call_name}"
            if len(wanted) == 1:
                label = f"{label}.{wanted[0]}"
            found = (AnyInstance(label, tuple(addresses)), height)
            self._reach[identity] = found
        return self._within_the_limit(found, steps)

    def _variable(self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...]) -> _Reads:
        """Follow ``var.x`` to the argument of the module call that sets it."""
        if not scope.module:
            # A root variable has a value at plan time; it refers to nothing
            return _NOTHING
        module = scope.module
        name = traversal.name

        def evaluate(inner_steps: tuple[_Step, ...]) -> _Reads:
            parent = module[:-1]
            call_name, call_key = module[-1]
            call = self._calls.get((_names(parent), call_name))
            arguments = call.get("expressions") if call is not None else None
            expression = arguments.get(name) if isinstance(arguments, Mapping) else None
            if call is None or not is_expression(expression):
                return _NOTHING
            outer = _Scope(parent, call_key, _mapping(call.get("for_each_expression")))
            return self._expression(expression, outer, inner_steps, False)

        unit = self._unit((module, "var", name, None), (module, "var", name), steps, evaluate)
        attribute = attribute_of(traversal.rest)
        if not attribute:
            return unit
        return _Reads(strongest(_named(read, attribute) for read in unit.references), unit.height)

    def _each_value(self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...]) -> _Reads:
        """Follow ``each.value`` to what ``for_each`` iterates over, paired by key.

        The pairing is inferred, also for a block with one instance: the plan does not
        say whether ``for_each`` hands the instances on as they are or builds new values
        from them, so what ``each.value`` reads is never definite.
        """
        if scope.for_each is None:
            return _NOTHING
        if len(steps) >= MAX_CHAIN_DEPTH:
            raise _CutError(UnknownReason.REFERENCE_CHAIN)
        outside = _Scope(scope.module, scope.key, None)
        step: _Step = (scope.module, "each", "value")
        reads = self._expression(scope.for_each, outside, (*steps, step), True)
        attribute = attribute_of(traversal.rest)
        return _Reads(
            strongest(weaken(_named(read, attribute)) for read in reads.references),
            reads.height + 1,
        )

    # -- Dependencies ------------------------------------------------------------------------

    def _depends_on(self, entries: object, scope: _Scope) -> list[str]:
        """The instances a ``depends_on`` list names, in the module instance of ``scope``."""
        found: list[str] = []
        counted = 0
        for entry in entries if isinstance(entries, list) else ():
            tokens = tokenize(entry) if isinstance(entry, str) else None
            if not tokens or not self._budget.spend():
                continue
            traversal = parse_traversal(tokens)
            if traversal.kind == "resource" and traversal.mode != "data":
                instances = self._instances.get(
                    (scope.module, traversal.mode, traversal.type, traversal.name)
                )
                selection = _select(instances, traversal.index, None, False) if instances else None
                if instances and selection is not None:
                    keys: Sequence[Key] = list(instances) if selection.every else [selection.key]
                    found.extend(instances[key].address for key in keys)
            elif traversal.kind == "module":
                known = self._module_keys.get((scope.module, traversal.name))
                selection = _select(known, traversal.index, None, False) if known else None
                if known and selection is not None:
                    keys = list(known) if selection.every else [selection.key]
                    for key in keys:
                        found.extend(self._under.get((*scope.module, (traversal.name, key)), ()))
            self._budget.spend(len(found) - counted)
            counted = len(found)
        return found

    def _inherited_dependencies(self, module: ModulePath) -> tuple[str, ...]:
        """What the ``depends_on`` of the enclosing module calls adds to every instance."""
        if not module:
            return ()
        known = self._inherited.get(module)
        if known is not None:
            return known
        found: dict[str, None] = {}
        for depth in range(1, len(module) + 1):
            parent = module[: depth - 1]
            name, key = module[depth - 1]
            call = self._calls.get((_names(parent), name))
            if call is not None:
                for address in self._depends_on(call.get("depends_on"), _Scope(parent, key, None)):
                    found.setdefault(address)
        self._inherited[module] = tuple(found)
        return self._inherited[module]

    # -- Policy documents --------------------------------------------------------------------

    def _document(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...]
    ) -> PlannedInstance | None:
        """The policy document an expression stands for, if it refers to nothing else."""
        found = self._documents(expression, scope, steps)
        return found[0] if found is not None and len(found) == 1 else None

    def _documents(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...]
    ) -> list[PlannedInstance] | None:
        """The policy documents an expression refers to; None if it reads anything else.

        The documents are deferred ``aws_iam_policy_document`` instances, referred to by
        their ``json``, directly or through module inputs and outputs. Whatever else the
        expression reads (a resource, a local value, another attribute of the data
        source) means that it builds something of its own, which is not recovered.
        """
        traversals = self._traversals(expression)
        real = [
            traversal
            for traversal in traversals
            if traversal.kind not in ("each_key", "count_index")
        ]
        paired = len(real) != len(traversals)
        documents: list[PlannedInstance] = []
        for traversal in real:
            if not self._budget.spend() or len(steps) >= MAX_CHAIN_DEPTH:
                return None
            if traversal.kind == "resource":
                instances = self._instances.get(
                    (scope.module, "data", traversal.type, traversal.name)
                )
                if traversal.mode != "data" or traversal.type != POLICY_DOCUMENT or not instances:
                    return None
                selection = _select(instances, traversal.index, scope.key, paired)
                if selection is None or selection.every:
                    return None
                attribute = attribute_of(traversal.rest)
                # Behind an index that is not a constant the plan does not name the
                # attribute; everywhere else it has to be the rendered document
                lost = not attribute and traversal.index is None and selection.key is not None
                if attribute not in _DOCUMENT_ATTRIBUTES and not lost:
                    return None
                documents.append(instances[selection.key])
            elif traversal.kind == "var" and scope.module and not traversal.rest:
                parent = scope.module[:-1]
                call_name, call_key = scope.module[-1]
                call = self._calls.get((_names(parent), call_name))
                arguments = call.get("expressions") if call is not None else None
                argument = arguments.get(traversal.name) if isinstance(arguments, Mapping) else None
                step: _Step = (scope.module, "var", traversal.name)
                if call is None or not is_expression(argument) or step in steps:
                    return None
                outer = _Scope(parent, call_key, _mapping(call.get("for_each_expression")))
                inner = self._documents(argument, outer, (*steps, step))
                if inner is None:
                    return None
                documents.extend(inner)
            elif (
                traversal.kind == "module"
                and len(traversal.rest) == 1
                and isinstance(traversal.rest[0], str)
            ):
                call = self._calls.get((_names(scope.module), traversal.name))
                child = call.get("module") if call is not None else None
                outputs = child.get("outputs") if isinstance(child, Mapping) else None
                declared = outputs.get(traversal.rest[0]) if isinstance(outputs, Mapping) else None
                output = declared.get("expression") if isinstance(declared, Mapping) else None
                known = self._module_keys.get((scope.module, traversal.name), {})
                chosen = _select(known, traversal.index, scope.key, paired)
                step = ((*scope.module, (traversal.name, None)), "output", traversal.rest[0])
                if (
                    not isinstance(output, Mapping)
                    or chosen is None
                    or chosen.every
                    or step in steps
                ):
                    return None
                inside = _Scope((*scope.module, (traversal.name, chosen.key)), None, None)
                inner = self._documents(output, inside, (*steps, step))
                if inner is None:
                    return None
                documents.extend(inner)
            else:
                return None
        return documents

    def _recover(self, document: PlannedInstance, depth: int) -> MapValue | None:
        """The IAM document a deferred policy document data source will render.

        None when it cannot be told from the plan: the data source merges a document
        that is not recoverable, or statements whose ``Sid`` decides the result.
        """
        if document.address in self._recovered:
            return self._recovered[document.address]
        if (
            document.address in self._in_progress
            or depth >= MAX_CHAIN_DEPTH
            or len(self._in_progress) >= MAX_CHAIN_DEPTH
        ):
            return None
        recovered = self._recover_once(document, depth)
        if recovered is not None and not self._budget.spend(size_of(recovered)):
            recovered = None
        self._recovered[document.address] = recovered
        return recovered

    def _recover_once(self, document: PlannedInstance, depth: int) -> MapValue | None:
        resolution = self.resolve(document)
        if resolution.truncated:
            return None
        arguments = resolution.resolved
        own = to_policy_document(arguments)
        names = _names(document.module)
        config = self._resources.get((names, "data", document.type, document.name))
        expressions = config.get("expressions") if config is not None else None
        scope = _Scope(
            document.module,
            document.key,
            _mapping(config.get("for_each_expression")) if config is not None else None,
        )

        merged: list[list[MapValue]] = []
        for group in (_SOURCE_ARGUMENTS, _OVERRIDE_ARGUMENTS):
            documents: list[MapValue] = []
            for argument in group:
                value = arguments.get(argument)
                if value is None:
                    continue
                expression = expressions.get(argument) if isinstance(expressions, Mapping) else None
                found = self._merged(value, expression, scope, depth)
                if found is None:
                    return None
                documents.extend(found)
            merged.append(documents)
        return merge_documents(merged[0], own, merged[1])

    def _merged(
        self, value: Value, expression: object, scope: _Scope, depth: int
    ) -> list[MapValue] | None:
        """The documents one source or override argument holds; None if one is not known."""
        if isinstance(value, ListValue) and value.rest is not None:
            return None
        members = value.items if isinstance(value, ListValue) else (value,)
        documents: list[MapValue] = []
        unknown = 0
        for member in members:
            text = member.text if isinstance(member, Scalar) else None
            if text is None:
                unknown += 1
                continue
            parsed = parse_policy_json(text, self._budget)
            if parsed is None or parsed.rest is not None:
                return None
            documents.append(parsed)
        if unknown:
            referred = self._documents(expression, scope, ()) if is_expression(expression) else None
            if referred is None or len(referred) != unknown:
                return None
            for instance in referred:
                recovered = self._recover(instance, depth + 1)
                if recovered is None:
                    return None
                documents.append(recovered)
        return documents

    # -- Attribute values --------------------------------------------------------------------

    def _build(
        self,
        value: object,
        unknown: object,
        path: AttributePath,
        walk: _InstanceWalk,
        depth: int,
        marked: bool,
    ) -> Value | None:
        """Join a planned value with what ``after_unknown`` says about the same place.

        ``marked`` says that the plan holds ``after_unknown`` for the instance. Only
        then is a value that is missing or null "not set"; without the marks it may be
        what the plan left out because it is unknown.

        Terraform writes the marks in the shape of the value: a mapping for a mapping, a
        list of the same length for a list, a boolean for a scalar. Marks that say
        "unknown" somewhere and do not have that shape cannot be placed, so the value
        they stand beside is unknown as a whole. No mark that says "unknown" is dropped.
        """
        if unknown is True:
            return self._unknown(path, walk, UnknownReason.EXPRESSION_NOT_IN_PLAN)
        # Whether the marks, a mapping or a list here, mark anything below as unknown
        marks_unknown = id(unknown) in walk.marked_parts
        if value is None:
            if not marked:
                return self._unknown(path, walk, UnknownReason.NO_UNKNOWN_MARKS)
            if not marks_unknown:
                if path in walk.beyond_plan:
                    # Null in the plan, set in the configuration: a write-only argument
                    return self._unknown(path, walk, UnknownReason.WRITE_ONLY)
                return None
            # Nothing is planned here, yet something below is unknown
            value = {} if isinstance(unknown, Mapping) else [None] * len(_sequence(unknown))
        if not self._budget.spend():
            return OVER_BUDGET
        if isinstance(value, (str, bool, int, float)):
            if marks_unknown:
                return self._misplaced(path, walk)
            return text_scalar(literal_text(value))
        if depth >= MAX_VALUE_DEPTH:
            return TOO_DEEP
        if isinstance(value, Mapping):
            if marks_unknown and not isinstance(unknown, Mapping):
                return self._misplaced(path, walk)
            flags = unknown if isinstance(unknown, Mapping) else {}
            keys: list[object] = list(value)
            if marked:
                keys.extend(key for key in flags if key not in value)
                # Terraform writes null for an argument it holds no value for. A plan
                # that leaves the key out instead says no more than that
                keys.extend(
                    key
                    for key in walk.children.get(path, ())
                    if isinstance(key, str)
                    and key not in value
                    and key not in flags
                    and (*path, key) in walk.beyond_plan
                )
            else:
                # Without marks, what the configuration assigns and the plan leaves out
                # is listed too, so that it carries what it reads
                keys.extend(
                    key
                    for key in walk.children.get(path, ())
                    if isinstance(key, str) and key not in value
                )
            entries: list[tuple[str, Value]] = []
            for key in keys:
                if self._budget.exhausted:
                    return MapValue(tuple(entries), OVER_BUDGET)
                child = self._build(
                    value.get(key), flags.get(key), (*path, str(key)), walk, depth + 1, marked
                )
                if child is not None:
                    entries.append((str(key), child))
            return MapValue(tuple(entries), None if marked else _UNMARKED)
        if isinstance(value, list):
            marks = _sequence(unknown)
            aligned = isinstance(unknown, list) and len(marks) == len(value)
            if marks_unknown and not aligned:
                # Which members the marks mean cannot be told
                return self._misplaced(path, walk)
            items: list[Value] = []
            for index, member in enumerate(value):
                if self._budget.exhausted:
                    return ListValue(tuple(items), OVER_BUDGET)
                child = self._build(
                    member,
                    marks[index] if aligned else None,
                    (*path, index),
                    walk,
                    depth + 1,
                    marked,
                )
                if child is None:
                    # Terraform writes null for a list member it does not know yet
                    child = self._unknown(
                        (*path, index), walk, UnknownReason.EXPRESSION_NOT_IN_PLAN
                    )
                items.append(child)
            return ListValue(tuple(items))
        if marks_unknown:
            return self._misplaced(path, walk)
        return text_scalar(str(value))

    def _misplaced(self, path: AttributePath, walk: _InstanceWalk) -> Value:
        """The value of an attribute whose unknown marks do not have the shape of its value.

        What the configuration assigns there is kept as what the unknown value reads. No
        policy document is recovered for it: the plan contradicts itself at this place.
        """
        reads = walk.reads_at(path)
        return Scalar((Unknown(UnknownReason.MALFORMED_INPUT, _MISPLACED_MARKS, reads or ()),))

    def _unknown(self, path: AttributePath, walk: _InstanceWalk, reason: UnknownReason) -> Value:
        """The value of an attribute that the plan does not hold.

        ``reason`` is EXPRESSION_NOT_IN_PLAN for a value that ``after_unknown`` marks,
        NO_UNKNOWN_MARKS for one that is missing from an instance without marks, and
        WRITE_ONLY for one that is null in the plan and set in the configuration.
        """
        document = walk.documents.get(path)
        detail = ""
        if document is not None:
            recovered = self._recover(document, 0)
            if recovered is not None:
                walk.recovered[path] = RecoveredDocument(
                    recovered, document.address, _ASSUMPTION.format(address=document.address)
                )
            else:
                detail = f"the policy document {document.address} cannot be recovered from the plan"
        if not self._budget.spend():
            return OVER_BUDGET
        reads = walk.reads_at(path)
        if reads is None:
            return _COMPUTED if reason is UnknownReason.EXPRESSION_NOT_IN_PLAN else _UNMARKED
        return Scalar((Unknown(reason, detail or _lost(reads), reads),))


# -- Helpers -------------------------------------------------------------------------------

_COMPUTED: Final = Scalar((Unknown(UnknownReason.COMPUTED),))
_UNMARKED: Final = Scalar((Unknown(UnknownReason.NO_UNKNOWN_MARKS),))
_MISPLACED_MARKS: Final = "after_unknown does not have the shape of the planned value"
# How the names of write-only arguments end, and how a reference to an ephemeral
# resource starts
_WRITE_ONLY_SUFFIX: Final = "_wo"
_EPHEMERAL_PREFIX: Final = "ephemeral."


def _names(module: ModulePath) -> tuple[str, ...]:
    return tuple(name for name, _ in module)


def _module_text(module: ModulePath) -> str:
    """A module instance path as the prefix of an address: ``module.a["k"].``."""
    parts: list[str] = []
    for name, key in module:
        if key is None:
            parts.append(f"module.{name}.")
        elif isinstance(key, int):
            parts.append(f"module.{name}[{key}].")
        else:
            parts.append(f"module.{name}[{json.dumps(key)}].")
    return "".join(parts)


def _mapping(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _sequence(value: object) -> Sequence[object]:
    return value if isinstance(value, list) else ()


def _block_names(path: AttributePath) -> tuple[str, ...]:
    """The block names of a path, without the indexes between them."""
    return tuple(part for part in path if isinstance(part, str))


def _set_beyond_the_plan(expression: Mapping[str, Any], path: AttributePath, exact: bool) -> bool:
    """Whether the configuration sets a value that a null in the plan does not take back.

    A plan holds null for an argument whose expression evaluates to null and for a
    write-only argument, whose value Terraform never records; see the module docstring.
    Three things in a plan show that an argument is set although its planned value is
    null:

    - its name ends in ``_wo`` and it is not the constant null;
    - it reads an ephemeral value (``ephemeral.type.name``), which no argument of a
      resource takes but a write-only one;
    - it is a constant that has a value, which no evaluation makes null. That is only
      said when ``exact`` holds, which is that the configuration block was paired with
      the planned block for certain. The zero value of a type (``""``, ``0``,
      ``false``, an empty list or mapping) does not count: a provider built on the
      older plugin SDK plans null for it, because it does not tell it from "not set".
    """
    name = path[-1] if path else None
    named = isinstance(name, str) and name.endswith(_WRITE_ONLY_SUFFIX)
    if "constant_value" in expression:
        constant = expression["constant_value"]
        if constant is None:
            return False
        return named or (exact and _has_a_value(constant))
    # An argument that is not a constant lists the names it refers to; see is_expression
    return named or any(
        reference.startswith(_EPHEMERAL_PREFIX) for reference in expression["references"]
    )


def _has_a_value(constant: object) -> bool:
    """Whether a constant of a plan is more than the zero value of its type."""
    if isinstance(constant, (str, list, Mapping)):
        return len(constant) > 0
    # What is left are booleans and numbers, whose zero values are false and 0
    return bool(constant)


def _marked_parts(marks: object) -> frozenset[int]:
    """The mappings and lists of ``after_unknown`` that mark something as unknown, by id().

    A part is in the result when a ``true`` stands in it at any depth. The marks of an
    instance are walked once, without recursion and without a depth limit: a mark that
    lies deeper than values are resolved still makes everything above it unknown, and
    asking whether a part marks anything costs one lookup, however often it is asked. A
    part that is reached twice, or that contains itself, is walked once, and what it
    marks counts for every part that holds it.
    """
    holders: dict[int, list[int]] = {}
    marking: list[int] = []
    seen: set[int] = {id(marks)}
    pending: list[object] = [marks]
    while pending:
        part = pending.pop()
        marks_here = False
        for member in _members(part):
            if member is True:
                marks_here = True
            elif isinstance(member, (Mapping, list)):
                holders.setdefault(id(member), []).append(id(part))
                if id(member) not in seen:
                    seen.add(id(member))
                    pending.append(member)
        if marks_here:
            marking.append(id(part))
    # From each part that holds a mark, up through every part that holds it
    found: set[int] = set(marking)
    while marking:
        for holder in holders.get(marking.pop(), ()):
            if holder not in found:
                found.add(holder)
                marking.append(holder)
    return frozenset(found)


def _members(part: object) -> Iterator[object]:
    """The members of a mapping or a list of ``after_unknown``; nothing for anything else."""
    if isinstance(part, Mapping):
        return iter(part.values())
    if isinstance(part, list):
        return iter(part)
    return iter(())


def _constants_fit(block: Mapping[str, Any], planned: Mapping[str, Any]) -> bool:
    """Whether a planned block has the constant arguments of a configuration block."""
    for key, node in block.items():
        if is_expression(node):
            constant = node.get("constant_value")
            if constant is not None and _canonical(constant, 0) != _canonical(planned.get(key), 0):
                return False
    return True


def _canonical(value: object, depth: int) -> str:
    """Text that is equal for a constant argument and the planned value it sets.

    The provider converts a constant to the type of the attribute and orders the members
    of a set by hash, so scalars are compared as text and lists without their order.
    """
    if value is None:
        return "null"
    if isinstance(value, (str, bool, int, float)):
        return json.dumps(literal_text(value))
    if depth >= MAX_VALUE_DEPTH:
        return "?"
    if isinstance(value, list):
        return "[" + ",".join(sorted(_canonical(member, depth + 1) for member in value)) + "]"
    if isinstance(value, Mapping):
        entries = sorted(
            f"{json.dumps(str(key))}:{_canonical(member, depth + 1)}"
            for key, member in value.items()
            if member is not None
        )
        return "{" + ",".join(entries) + "}"
    return "?"
