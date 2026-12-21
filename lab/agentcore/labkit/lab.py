"""Find the deployed lab of one run: which stack it is and what its resources are called.

No id is read from a local file. The deploy scripts keep no record of ids;
every script asks AWS, by name, each time. That is why the proofs, the
inventory and the panic teardown work the same for CloudFormation and for
Terraform.

Where to ask is another matter: the Region and the account of a run are in its
run record (``record``), and the scripts hold themselves to it before they come
here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from labkit import guard, inventory, naming
from labkit.runner import Aws

KIT_DIR: Final = Path(__file__).resolve().parent.parent
"""``lab/agentcore``."""

VULNERABLE: Final = "vulnerable"
FIXED: Final = "fixed"
MIXED: Final = "mixed"
NONE: Final = "none"


class LabStateError(Exception):
    """The deployed lab is not in the state a script needs."""


@dataclass(frozen=True)
class Lab:
    """The resources of one run that exist right now."""

    names: naming.Names
    region: str
    account: str = field(repr=False)
    variant: str
    dialect: str
    runtime_ids: dict[str, str]
    memory_ids: dict[str, str]
    interpreter_id: str
    passrole_interpreter_id: str
    secret_arns: dict[str, str] = field(repr=False)
    role_names: frozenset[str]
    memory: bool = True
    """False for a run deployed without memory: no memory exists and none is missing."""

    def runtime_arn(self, agent: str) -> str:
        runtime_id = self.runtime_ids.get(agent)
        if not runtime_id:
            raise LabStateError(f"the runtime of {agent} does not exist")
        return f"arn:aws:bedrock-agentcore:{self.region}:{self.account}:runtime/{runtime_id}"

    def memory_id(self, agent: str) -> str:
        memory_id = self.memory_ids.get(agent)
        if not memory_id:
            raise LabStateError(f"the memory of {agent} does not exist")
        return memory_id

    def secret_arn(self, which: str) -> str:
        arn = self.secret_arns.get(which)
        if not arn:
            raise LabStateError(f"the {which} secret does not exist")
        return arn

    def role_arn(self, role_name: str) -> str:
        if role_name not in self.role_names:
            raise LabStateError(f"the role {role_name} does not exist")
        return f"arn:aws:iam::{self.account}:role/{role_name}"

    def require_complete(self) -> None:
        """Refuse a lab that is half deployed: the proofs would mean nothing."""
        missing = [
            what
            for what, present in (
                ("the runtime of agent_a", "agent_a" in self.runtime_ids),
                ("the runtime of agent_b", "agent_b" in self.runtime_ids),
                ("the memory of agent_a", "agent_a" in self.memory_ids or not self.memory),
                ("the memory of agent_b", "agent_b" in self.memory_ids or not self.memory),
                ("the code interpreter", bool(self.interpreter_id)),
                ("the interpreter secret", "interpreter" in self.secret_arns),
                ("the pass-role secret", "passrole" in self.secret_arns),
                ("the pass-role target role", self.names.passrole_target_role in self.role_names),
            )
            if not present
        ]
        if missing:
            raise LabStateError(
                "the lab of this run is not completely deployed; missing: " + ", ".join(missing)
            )
        if self.variant not in (VULNERABLE, FIXED):
            raise LabStateError(
                "the agent roles of this run are neither the vulnerable nor the fixed set "
                f"(found: {self.variant}); finish or repeat the deploy first"
            )


def _variant(names: naming.Names, role_names: frozenset[str]) -> str:
    shared = names.shared_role in role_names
    per_agent = [names.agent_role(agent) in role_names for agent in naming.AGENTS]
    if shared and not any(per_agent):
        return VULNERABLE
    if all(per_agent) and not shared:
        return FIXED
    return MIXED if shared or any(per_agent) else NONE


def _by_agent(names: naming.Names, items: list[inventory.Found], name_of: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for agent in naming.AGENTS:
        wanted = names.runtime(agent) if name_of == "runtime" else names.memory(agent)
        for item in items:
            # An id is the name, a hyphen and ten characters the service adds
            if (
                item.identifier.startswith(f"{wanted}-")
                and len(item.identifier) == len(wanted) + 11
            ):
                found[agent] = item.identifier
    return found


def discover(
    aws: Aws, settings: guard.Settings, caller: guard.Caller, *, memory: bool = True
) -> Lab:
    """Ask AWS what exists of this run. Raises ``CommandFailedError`` if a listing fails.

    ``memory`` is what the run record says: a run without memory is complete without one.
    The memories are listed all the same, so that a stray one is seen.
    """
    names = settings.names
    collector = inventory.Collector(aws, names)
    interpreters = collector.interpreters()

    def interpreter(name: str) -> str:
        for item in interpreters:
            if item.identifier.startswith(f"{name}-") and item.detail in ("READY", "CREATING"):
                return item.identifier
        return ""

    secret_arns = {}
    for item in collector.secrets():
        if item.detail:
            continue  # scheduled for deletion
        if item.name == names.interpreter_secret:
            secret_arns["interpreter"] = item.arn
        elif item.name == names.passrole_secret:
            secret_arns["passrole"] = item.arn
    role_names = frozenset(item.name for item in collector.roles())
    return Lab(
        names=names,
        region=settings.region,
        account=caller.account,
        variant=_variant(names, role_names),
        dialect="cloudformation" if collector.stacks() else "terraform",
        runtime_ids=_by_agent(names, collector.runtimes(), "runtime"),
        memory_ids=_by_agent(names, collector.memories(), "memory"),
        interpreter_id=interpreter(names.interpreter),
        passrole_interpreter_id=interpreter(names.passrole_interpreter),
        secret_arns=secret_arns,
        role_names=role_names,
        memory=memory,
    )
