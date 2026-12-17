"""Find everything a run of the lab created, by name and by tag.

A lab resource is found in two independent ways:

- by name: every service the lab uses is listed, and what starts with the
  run's name prefix is the run's. This also finds what cannot carry the lab's
  tags, such as the log groups AgentCore creates by itself, and the code
  interpreter the pass-role proof creates from inside an agent;
- by tag: the Resource Groups Tagging API is asked for everything that
  carries the project tag and the run id, which catches a resource of a kind
  this module does not list.

Code interpreters are also found by their tags alone. A lab role may create a
code interpreter under any name, because AgentCore takes no name in the
permission for it; the permissions boundary makes it carry the tags of the
role's run instead. So the tags of every custom code interpreter that does not
have a name the lab creates are read, and one that carries the tags of the run
is the run's, whatever its name.

A listing that fails is a problem, and an inventory with a problem never
reports "nothing remains": it could not look.

The tagging API can go on listing a resource for a while after it was deleted.
For the kinds this module lists by name, the listing by name therefore decides
whether a resource exists, and a tag-only entry of such a kind is shown as a
note. A tagged resource of any other kind counts as existing.

Finding is wider than deleting. Whatever starts with the run's prefix is shown,
so that a name nobody expected is seen; ``is_lab_resource`` says which of the
names are ones the lab itself creates, and the teardown deletes nothing else.

One listing looks at one Region, the one the ``Aws`` was built with, and at IAM,
which is global. Which Region a run lives in is what the run record is for; see
``record``.

Only names are shown. ARNs hold the account id and stay inside the process.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Final

from labkit import naming
from labkit.runner import Aws, CommandFailedError

STACK: Final = "cloudformation-stack"
RUNTIME: Final = "agentcore-runtime"
MEMORY: Final = "agentcore-memory"
INTERPRETER: Final = "agentcore-code-interpreter"
WORKLOAD_IDENTITY: Final = "agentcore-workload-identity"
REPOSITORY: Final = "ecr-repository"
SECRET: Final = "secret"  # noqa: S105 - the name of a kind of resource
ROLE: Final = "iam-role"
LOG_GROUP: Final = "log-group"
TAGGED: Final = "tagged-resource"

GONE_STACK_STATUSES: Final = frozenset({"DELETE_COMPLETE"})
# What the ARN of a kind that is listed by name looks like
_LISTED_BY_NAME: Final = (
    ":stack/",
    ":runtime/",
    ":memory/",
    ":code-interpreter-custom/",
    "/workload-identity/",
    ":repository/",
    ":secret:",
    ":role/",
    ":log-group:",
)
# What the shared role of the vulnerable stack reaches in the whole account and Region
REACHED_BY_THE_SHARED_ROLE: Final = (RUNTIME, MEMORY, INTERPRETER, REPOSITORY)
# What follows the ARN of a runtime in the ARN of the default endpoint AgentCore makes with it
DEFAULT_ENDPOINT_SUFFIX: Final = "/runtime-endpoint/DEFAULT"
# What a service appends to a name to make an id
_SERVICE_SUFFIX: Final = r"-[A-Za-z0-9_-]{1,64}"


@dataclass(frozen=True)
class Found:
    """One lab resource that exists."""

    kind: str
    name: str
    identifier: str
    """What the service's delete call takes: an id, a name or an ARN."""
    arn: str = field(default="", repr=False)
    detail: str = ""
    tags: dict[str, str] | None = field(default=None, compare=False)
    """The tags, where the listing itself returns them; None where it does not."""


@dataclass
class Inventory:
    found: list[Found] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    expires: list[str] = field(default_factory=list)
    """The values of the ExpiresUtc tag that tagged resources carry."""

    @property
    def clean(self) -> bool:
        """Nothing was found, and every place was looked at."""
        return not self.found and not self.problems

    def of_kind(self, kind: str) -> list[Found]:
        return [item for item in self.found if item.kind == kind]


def _items(answer: Any, key: str) -> list[dict[str, Any]]:
    values = answer.get(key) if isinstance(answer, dict) else None
    return [value for value in values or [] if isinstance(value, dict)]


def _text(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _bare(arn: str) -> str:
    return arn[:-2] if arn.endswith(":*") else arn


def tag_map(tags: object) -> dict[str, str]:
    """Tags as one mapping, whichever of the two forms a service answers in."""
    if isinstance(tags, dict):
        return {str(key): str(value) for key, value in tags.items()}
    found: dict[str, str] = {}
    for tag in tags if isinstance(tags, list) else []:
        if isinstance(tag, dict):
            key = tag.get("Key", tag.get("key"))
            value = tag.get("Value", tag.get("value"))
            if isinstance(key, str) and isinstance(value, str):
                found[key] = value
    return found


def is_lab_resource(names: naming.Names, item: Found) -> bool:
    """Whether ``item`` has a name the lab itself creates, not merely the run's prefix.

    The prefix is enough to be listed. It is not enough to be deleted: somebody
    else may have named a role or a secret with it.
    """

    def one_of(candidates: tuple[str, ...], text: str, *, suffix: bool) -> bool:
        tail = _SERVICE_SUFFIX if suffix else ""
        return any(re.fullmatch(re.escape(name) + tail, text) for name in candidates)

    agents = naming.AGENTS
    runtimes = tuple(names.runtime(agent) for agent in agents)
    if item.kind == STACK:
        return item.name == names.stack
    if item.kind == REPOSITORY:
        return item.name in {names.repository(agent) for agent in agents}
    if item.kind == SECRET:
        return item.name in (names.interpreter_secret, names.passrole_secret)
    if item.kind == ROLE:
        return item.name in names.roles
    if item.kind == RUNTIME:
        return one_of(runtimes, item.identifier, suffix=True)
    if item.kind == MEMORY:
        memories = tuple(names.memory(agent) for agent in agents)
        return one_of(memories, item.identifier, suffix=True)
    if item.kind == INTERPRETER:
        # A lab role may name a code interpreter as it likes, but must tag it for its run
        interpreters = (names.interpreter, names.passrole_interpreter)
        return one_of(interpreters, item.identifier, suffix=True) or found_by_tags(names, item)
    if item.kind == LOG_GROUP:
        # AgentCore names the log group after the runtime; the group cannot be tagged
        if not item.name.startswith(naming.LOG_GROUP_PREFIX):
            return False
        return one_of(runtimes, item.name[len(naming.LOG_GROUP_PREFIX) :], suffix=True)
    if item.kind == WORKLOAD_IDENTITY:
        return one_of(runtimes, item.name, suffix=True)
    return False


def found_by_tags(names: naming.Names, item: Found) -> bool:
    """Whether ``item`` is a code interpreter that carries the tags of the run, read from AgentCore.

    Only a code interpreter is ever the run's by its tags alone: the one kind a lab role can
    create under a name of its choosing.
    """
    return item.kind == INTERPRETER and item.tags is not None and names.carried_by(item.tags)


@dataclass
class Collector:
    """Lists the lab's resources of one run, or of every run when ``names`` is None."""

    aws: Aws
    names: naming.Names | None
    expires: set[str] = field(default_factory=set)
    service_linked_role: bool = False
    unreadable_interpreters: int = 0
    """Code interpreters without a lab name whose tags the lab identity may not read."""
    _answers: dict[str, Any] = field(default_factory=dict, repr=False)

    def _mine(self, name: str) -> bool:
        if not name:
            return False
        if self.names is None:
            return naming.is_lab_name(name)
        return name.startswith(self.names.prefix)

    def _my_stack(self, name: str) -> bool:
        if self.names is None:
            return name.startswith(f"{naming.STACK_PREFIX}-")
        return name == self.names.stack

    def _my_log_group(self, name: str) -> bool:
        if not name.startswith(naming.LOG_GROUP_PREFIX):
            return False
        return self._mine(name[len(naming.LOG_GROUP_PREFIX) :])

    def _listed(self, service: str, operation: str, *arguments: str) -> Any:
        """One list call, asked once however often its answer is needed."""
        key = " ".join((service, operation, *arguments))
        if key not in self._answers:
            self._answers[key] = self.aws.run(service, operation, *arguments)
        return self._answers[key]

    # Each lister returns what it found; an error it cannot explain is raised

    def stacks(self) -> list[Found]:
        if self.names is not None:
            answer = self.aws.run_or_none(
                "cloudformation", "describe-stacks", "--stack-name", self.names.stack
            )
        else:
            answer = self.aws.run("cloudformation", "describe-stacks")
        return [
            Found(
                STACK,
                _text(stack, "StackName"),
                _text(stack, "StackName"),
                _text(stack, "StackId"),
                _text(stack, "StackStatus"),
                tag_map(stack.get("Tags")),
            )
            for stack in _items(answer or {}, "Stacks")
            if self._my_stack(_text(stack, "StackName"))
            and _text(stack, "StackStatus") not in GONE_STACK_STATUSES
        ]

    def _all_runtimes(self) -> list[dict[str, Any]]:
        answer = self._listed("bedrock-agentcore-control", "list-agent-runtimes")
        return _items(answer, "agentRuntimes")

    def _all_memories(self) -> list[dict[str, Any]]:
        return _items(self._listed("bedrock-agentcore-control", "list-memories"), "memories")

    def _all_interpreters(self) -> list[dict[str, Any]]:
        answer = self._listed(
            "bedrock-agentcore-control", "list-code-interpreters", "--type", "CUSTOM"
        )
        return [
            item
            for item in _items(answer, "codeInterpreterSummaries")
            if _text(item, "status") != "DELETED"
        ]

    def _all_repositories(self) -> list[dict[str, Any]]:
        return _items(self._listed("ecr", "describe-repositories"), "repositories")

    def runtimes(self) -> list[Found]:
        return [
            Found(
                RUNTIME,
                _text(item, "agentRuntimeName"),
                _text(item, "agentRuntimeId"),
                _text(item, "agentRuntimeArn"),
                _text(item, "status"),
            )
            for item in self._all_runtimes()
            if self._mine(_text(item, "agentRuntimeName"))
            or self._mine(_text(item, "agentRuntimeId"))
        ]

    def memories(self) -> list[Found]:
        return [
            Found(
                MEMORY,
                _text(item, "id"),
                _text(item, "id"),
                _text(item, "arn"),
                _text(item, "status"),
            )
            for item in self._all_memories()
            if self._mine(_text(item, "id"))
        ]

    def _carries_the_tags(self, tags: dict[str, str]) -> bool:
        if self.names is None:
            return tags.get(naming.PROJECT_TAG_KEY) == naming.PROJECT_TAG_VALUE
        return self.names.carried_by(tags)

    def _interpreter_tags(self, arn: str) -> dict[str, str] | None:
        """The tags of one code interpreter, or None when the lab identity may not read them.

        The operator policy lets the lab identity read the tags only of a code
        interpreter that carries the lab's project tag, so a denial says that this
        one does not. Any other error is raised: the inventory could not look.
        """
        try:
            answer = self.aws.run(
                "bedrock-agentcore-control", "list-tags-for-resource", "--resource-arn", arn
            )
        except CommandFailedError as exc:
            if exc.denied:
                self.unreadable_interpreters += 1
                return None
            if exc.not_found:
                return {}
            raise
        return tag_map(answer.get("tags") if isinstance(answer, dict) else None)

    def interpreters(self) -> list[Found]:
        found = []
        for item in self._all_interpreters():
            entry = Found(
                INTERPRETER,
                _text(item, "name") or _text(item, "codeInterpreterId"),
                _text(item, "codeInterpreterId"),
                _text(item, "codeInterpreterArn"),
                _text(item, "status"),
            )
            by_name = self._mine(entry.name) or self._mine(entry.identifier)
            if by_name and (self.names is None or is_lab_resource(self.names, entry)):
                found.append(entry)  # a name the lab creates; its tags are read before a delete
                continue
            # Any other name: the tags decide, as a lab role may have chosen the name
            tags = self._interpreter_tags(entry.arn) if entry.arn else None
            if (tags is not None and self._carries_the_tags(tags)) or by_name:
                found.append(replace(entry, tags=tags))
        return found

    def workload_identities(self) -> list[Found]:
        answer = self.aws.run("bedrock-agentcore-control", "list-workload-identities")
        return [
            Found(
                WORKLOAD_IDENTITY,
                _text(item, "name"),
                _text(item, "name"),
                _text(item, "workloadIdentityArn"),
            )
            for item in _items(answer, "workloadIdentities")
            if self._mine(_text(item, "name"))
        ]

    def repositories(self) -> list[Found]:
        return [
            Found(
                REPOSITORY,
                _text(item, "repositoryName"),
                _text(item, "repositoryName"),
                _text(item, "repositoryArn"),
            )
            for item in self._all_repositories()
            if self._mine(_text(item, "repositoryName"))
        ]

    def secrets(self) -> list[Found]:
        answer = self.aws.run("secretsmanager", "list-secrets", "--include-planned-deletion")
        return [
            Found(
                SECRET,
                _text(item, "Name"),
                _text(item, "ARN"),
                _text(item, "ARN"),
                "scheduled for deletion" if item.get("DeletedDate") else "",
                tag_map(item.get("Tags")),
            )
            for item in _items(answer, "SecretList")
            if self._mine(_text(item, "Name"))
        ]

    def roles(self) -> list[Found]:
        answer = self.aws.run("iam", "list-roles")
        listed = _items(answer, "Roles")
        self.service_linked_role = any(
            _text(item, "RoleName") == naming.SERVICE_LINKED_ROLE for item in listed
        )
        return [
            Found(ROLE, _text(item, "RoleName"), _text(item, "RoleName"), _text(item, "Arn"))
            for item in listed
            if self._mine(_text(item, "RoleName"))
        ]

    def log_groups(self) -> list[Found]:
        prefix = (
            self.names.log_group_prefix
            if self.names
            else naming.LOG_GROUP_PREFIX + naming.NAME_PREFIX
        )
        answer = self.aws.run("logs", "describe-log-groups", "--log-group-name-prefix", prefix)
        return [
            Found(
                LOG_GROUP,
                _text(item, "logGroupName"),
                _text(item, "logGroupName"),
                _bare(_text(item, "arn")),
            )
            for item in _items(answer, "logGroups")
            if self._my_log_group(_text(item, "logGroupName"))
        ]

    def tagged(self) -> list[Found]:
        """Everything that carries the project tag and, for one run, the tag of that run."""
        filters = [f"Key={naming.PROJECT_TAG_KEY},Values={naming.PROJECT_TAG_VALUE}"]
        if self.names is not None:
            filters.append(f"Key={naming.RUN_TAG_KEY},Values={self.names.run_id}")
        answer = self.aws.run(
            "resourcegroupstaggingapi", "get-resources", "--tag-filters", *filters
        )
        found = []
        for item in _items(answer, "ResourceTagMappingList"):
            arn = _text(item, "ResourceARN")
            tags = tag_map(item.get("Tags"))
            # The filter was sent; an answer that ignores it is not taken on trust
            if self.names is not None and not self.names.carried_by(tags):
                continue
            if tags.get(naming.EXPIRY_TAG_KEY):
                self.expires.add(tags[naming.EXPIRY_TAG_KEY])
            if arn:
                # The service and what follows the account id; the account id is not shown
                fields = arn.split(":", 5)
                shown = f"{fields[2]} {fields[5]}" if len(fields) == 6 else arn.rsplit(":", 1)[-1]
                found.append(Found(TAGGED, shown, arn, arn, tags=tags))
        return found

    def listers(self) -> list[tuple[str, Callable[[], list[Found]]]]:
        return [
            (STACK, self.stacks),
            (RUNTIME, self.runtimes),
            (MEMORY, self.memories),
            (INTERPRETER, self.interpreters),
            (WORKLOAD_IDENTITY, self.workload_identities),
            (REPOSITORY, self.repositories),
            (SECRET, self.secrets),
            (ROLE, self.roles),
            (LOG_GROUP, self.log_groups),
            (TAGGED, self.tagged),
        ]

    def collect(self) -> Inventory:
        inventory = Inventory()
        for kind, lister in self.listers():
            try:
                items = lister()
            except CommandFailedError as exc:
                inventory.problems.append(f"could not list {kind}: {exc.shown_code}")
                continue
            known = {_bare(item.arn) for item in inventory.found if item.arn}
            runtimes = {
                _bare(item.arn) for item in inventory.found if item.arn and item.kind == RUNTIME
            }
            for item in items:
                if kind != TAGGED:
                    inventory.found.append(item)
                elif _bare(item.arn) in known:
                    continue  # already found by name
                elif _bare(item.arn) in {f"{arn}{DEFAULT_ENDPOINT_SUFFIX}" for arn in runtimes}:
                    continue  # the default endpoint of a runtime found by name, part of the runtime
                elif (listed := self._listed_interpreter(item)) is not None:
                    # A code interpreter AgentCore still lists, carrying the run's tags under a
                    # name the lab does not create
                    inventory.found.append(listed)
                elif any(marker in item.arn for marker in _LISTED_BY_NAME):
                    inventory.notes.append(
                        f"the tagging API still lists {item.name}, which the service itself "
                        "no longer lists; this is usual for some minutes after a delete"
                    )
                else:
                    inventory.found.append(item)
        if self.unreadable_interpreters:
            inventory.notes.append(
                f"{self.unreadable_interpreters} code interpreter(s) without a lab name whose "
                "tags the lab identity may not read; iam/lab-operator-agentcore-policy.json lets "
                "it read the tags only of what carries the lab's Project tag, so they are not "
                "the lab's"
            )
        if self.service_linked_role:
            inventory.notes.append(
                f"the service-linked role {naming.SERVICE_LINKED_ROLE} exists. AWS creates it "
                "with the first runtime of an account; it is account-wide, costs nothing, "
                "belongs to no run, and the lab leaves it in place"
            )
        inventory.expires = sorted(self.expires)
        return inventory

    def _listed_interpreter(self, tagged: Found) -> Found | None:
        """The code interpreter that ``tagged`` names, if AgentCore lists it, with its tags."""
        if ":code-interpreter-custom/" not in tagged.arn or tagged.tags is None:
            return None
        if not self._carries_the_tags(tagged.tags):
            return None
        try:
            listed = self._all_interpreters()
        except CommandFailedError:
            return None  # the listing of interpreters reported its own problem
        for item in listed:
            if _bare(_text(item, "codeInterpreterArn")) == _bare(tagged.arn):
                return Found(
                    INTERPRETER,
                    _text(item, "name") or _text(item, "codeInterpreterId"),
                    _text(item, "codeInterpreterId"),
                    _text(item, "codeInterpreterArn"),
                    _text(item, "status"),
                    tagged.tags,
                )
        return None

    def others(self) -> dict[str, int]:
        """How many resources that are not the lab's the vulnerable shared role would reach.

        Runtimes, memories, custom code interpreters and repositories of this
        account and Region whose names are not names of the lab, of any run.
        Only counted: their names are nobody's business here.
        """

        def foreign(names: list[str]) -> int:
            return sum(1 for name in names if name and not naming.is_lab_name(name))

        return {
            RUNTIME: foreign([_text(item, "agentRuntimeName") for item in self._all_runtimes()]),
            MEMORY: foreign([_text(item, "id") for item in self._all_memories()]),
            INTERPRETER: foreign(
                [
                    _text(item, "name") or _text(item, "codeInterpreterId")
                    for item in self._all_interpreters()
                ]
            ),
            REPOSITORY: foreign(
                [_text(item, "repositoryName") for item in self._all_repositories()]
            ),
        }


def collect(aws: Aws, names: naming.Names | None) -> Inventory:
    return Collector(aws, names).collect()


def render(inventory: Inventory, scope: str, names: naming.Names | None = None) -> str:
    lines = []
    if inventory.found:
        lines.append(f"Lab resources that exist ({scope}):")
        width = max(len(item.kind) for item in inventory.found)
        unexpected = False
        for item in sorted(inventory.found, key=lambda found: (found.kind, found.name)):
            details = [item.detail] if item.detail else []
            if names is not None and item.kind != TAGGED and not is_lab_resource(names, item):
                details.append("not a name the lab creates")
                unexpected = True
            elif names is not None and found_by_tags(names, item):
                details.append("found by the tags of the run, under a name the lab does not use")
            detail = f"  [{'; '.join(details)}]" if details else ""
            lines.append(f"  {item.kind.ljust(width)}  {item.name}{detail}")
        if unexpected:
            lines.append(
                "  note: what is marked as not a name the lab creates has the prefix of this "
                "run, and no teardown script deletes it; look at it yourself"
            )
        if inventory.of_kind(TAGGED):
            lines.append(
                "  note: a tagged-resource is shown as its service and its name, and a name of "
                "a shape that is not known is withheld; list it yourself with "
                "aws resourcegroupstaggingapi get-resources and the two tags of the run"
            )
    else:
        lines.append(f"No lab resource found ({scope}).")
    for moment in inventory.expires:
        lines.append(f"  note: tagged to be torn down by {moment} ({naming.EXPIRY_TAG_KEY})")
    for note in inventory.notes:
        lines.append(f"  note: {note}")
    for problem in inventory.problems:
        lines.append(f"  PROBLEM: {problem}")
    if inventory.problems:
        lines.append("The inventory is incomplete, so it does not confirm that nothing remains.")
    return "\n".join(lines)
