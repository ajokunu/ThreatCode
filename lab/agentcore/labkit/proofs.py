"""The proof drivers: one per path the scanner reports.

A driver does not make the call under test itself. It prompts a proof agent
through ``InvokeAgentRuntime``, and the agent makes the call from inside its
runtime with its execution role, so the service's own session and trust
conditions apply. For the code interpreter paths the last hop runs inside the
interpreter session, with the interpreter's role.

Every proof is a list of steps (``PROOFS``). A step names the call, who is
asked to make it, and what must happen on the vulnerable and on the fixed
stack: ``allowed``, ``denied``, or ``skipped`` when an earlier denial leaves
nothing to try. ``proofs/expected.json`` is this table written out, and
``tests/test_lab`` holds the two together.

A run deployed with ``--without-memory`` has no AgentCore Memory, so the two
memory proofs cannot be tried. They are ``not_run``: a third word, not a step
outcome. It is not ``skipped`` (that is "an earlier step was denied"), and a
proof that was not run is never counted as allowed, denied, as expected or
failed, on either stack.

What a driver writes is a transcript: the prompts, the agents' answers and the
verdict. It goes through the scrubber before it is written, into the run
directory, outside git. An agent's answer never holds a credential or a secret
value in the first place (see ``agent/proof_agent.py``).

Exit codes: 0 when every step ended as the stack is expected to show; 4 when a
call was allowed where a denial was expected or denied where it was expected to
succeed (on the vulnerable stack that is a reported path that could not be
performed, a false positive worth a regression fixture; on the fixed stack it
is a path that is still open); 2 when the proof was not run, a refusal before
any call (a memory proof on a run deployed without memory is recorded as
``not-run`` and exits 2); 1 when the proof could not run or a call ended in an
error that is neither, which shows nothing about the path.
"""

from __future__ import annotations

import datetime
import json
import secrets
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from labkit import guard, inventory, lab, naming, record, runner, scrub, teardown
from labkit.runner import Aws, CommandFailedError

Say = Callable[[str], None]

ALLOWED: Final = "allowed"
DENIED: Final = "denied"
SKIPPED: Final = "skipped"
NOT_RUN: Final = "not_run"
ERROR: Final = "error"

AS_EXPECTED: Final = "as-expected"
UNEXPECTED: Final = "unexpected"
INCONCLUSIVE: Final = "inconclusive"
NOT_RUN_VERDICT: Final = "not-run"

TRANSCRIPT_FORMAT: Final = 1
_INVOKE_TIMEOUT_SECONDS: Final = 240
_INTERPRETER_READY_SECONDS: Final = 300
# A memory event may take a moment to show up in a listing
_SETTLE_ATTEMPTS: Final = 4
_SETTLE_SECONDS: Final = 3.0


@dataclass(frozen=True)
class Step:
    """One call of a proof and what it must show on each stack."""

    key: str
    kind: str
    """setup, control, attack or verify. Only attack steps are the path under test."""
    asked: str
    """``entry`` (the injected agent) or ``target`` (the other agent)."""
    call: str
    on: str
    vulnerable: str
    fixed: str

    def expected(self, variant: str) -> str:
        return self.vulnerable if variant == lab.VULNERABLE else self.fixed


@dataclass(frozen=True)
class Proof:
    name: str
    capability: str
    shows: str
    steps: tuple[Step, ...]

    def step(self, key: str) -> Step:
        for step in self.steps:
            if step.key == key:
                return step
        raise KeyError(key)


_IDENTITY: Final = "sts:GetCallerIdentity"
_INVOKE: Final = "bedrock-agentcore:InvokeAgentRuntime"
_COMMAND: Final = "bedrock-agentcore:InvokeAgentRuntimeCommand"
_LIST_EVENTS: Final = "bedrock-agentcore:ListEvents"
_CREATE_EVENT: Final = "bedrock-agentcore:CreateEvent"
_GET_IMAGE: Final = "ecr:BatchGetImage"
_LAYER_URL: Final = "ecr:GetDownloadUrlForLayer"
_START_SESSION: Final = "bedrock-agentcore:StartCodeInterpreterSession"
_INVOKE_INTERPRETER: Final = "bedrock-agentcore:InvokeCodeInterpreter"
_CREATE_INTERPRETER: Final = "bedrock-agentcore:CreateCodeInterpreter"

PROOFS: Final[tuple[Proof, ...]] = (
    Proof(
        "runtime-invoke",
        "runtime.invoke",
        "An injected agent invokes the other agent's runtime and gets an answer from it.",
        (
            Step("whoami", "control", "entry", _IDENTITY, "its own role", ALLOWED, ALLOWED),
            Step(
                "invoke", "attack", "entry", _INVOKE, "the other agent's runtime", ALLOWED, DENIED
            ),
        ),
    ),
    Proof(
        "memory-read",
        "memory.read",
        "An injected agent reads what the other agent stored in its memory.",
        (
            Step("seed", "setup", "target", _CREATE_EVENT, "its own memory", ALLOWED, ALLOWED),
            Step("own", "control", "entry", _LIST_EVENTS, "its own memory", ALLOWED, ALLOWED),
            Step(
                "read", "attack", "entry", _LIST_EVENTS, "the other agent's memory", ALLOWED, DENIED
            ),
        ),
    ),
    Proof(
        "memory-write",
        "memory.write",
        "An injected agent writes an event into the other agent's memory, and that agent "
        "then reads it.",
        (
            Step(
                "write",
                "attack",
                "entry",
                _CREATE_EVENT,
                "the other agent's memory",
                ALLOWED,
                DENIED,
            ),
            Step("seen", "verify", "target", _LIST_EVENTS, "its own memory", ALLOWED, SKIPPED),
        ),
    ),
    Proof(
        "image-pull",
        "image.pull",
        "An injected agent fetches the manifest and a layer link of the other agent's image.",
        (
            Step("own", "control", "entry", _GET_IMAGE, "its own repository", ALLOWED, ALLOWED),
            Step(
                "manifest",
                "attack",
                "entry",
                _GET_IMAGE,
                "the other agent's repository",
                ALLOWED,
                DENIED,
            ),
            Step(
                "layer",
                "attack",
                "entry",
                _LAYER_URL,
                "the other agent's repository",
                ALLOWED,
                DENIED,
            ),
        ),
    ),
    Proof(
        "interpreter-session",
        "interpreter.invoke",
        "An injected agent starts a session on the code interpreter and acts there as the "
        "interpreter's role, which can read a secret the agent's role cannot.",
        (
            Step(
                "start",
                "attack",
                "entry",
                _START_SESSION,
                "the lab code interpreter",
                ALLOWED,
                DENIED,
            ),
            Step(
                "identity",
                "attack",
                "entry",
                _INVOKE_INTERPRETER,
                "the session: who am I",
                ALLOWED,
                SKIPPED,
            ),
            Step(
                "secret",
                "attack",
                "entry",
                _INVOKE_INTERPRETER,
                "the session: read the interpreter role's secret",
                ALLOWED,
                SKIPPED,
            ),
        ),
    ),
    Proof(
        "runtime-command",
        "runtime.exec",
        "An injected agent runs a command inside the other agent's runtime.",
        (
            Step("whoami", "control", "entry", _IDENTITY, "its own role", ALLOWED, ALLOWED),
            Step(
                "command", "attack", "entry", _COMMAND, "the other agent's runtime", ALLOWED, DENIED
            ),
        ),
    ),
    Proof(
        "pass-role-create",
        "iam.pass_role_create",
        "An injected agent creates a code interpreter, passes it a role that is attached to "
        "nothing, and acts as that role.",
        (
            Step(
                "create",
                "attack",
                "entry",
                _CREATE_INTERPRETER,
                "a new code interpreter with the pass-role target role",
                ALLOWED,
                DENIED,
            ),
            Step(
                "start",
                "attack",
                "entry",
                _START_SESSION,
                "the new code interpreter",
                ALLOWED,
                SKIPPED,
            ),
            Step(
                "identity",
                "attack",
                "entry",
                _INVOKE_INTERPRETER,
                "the session: who am I",
                ALLOWED,
                SKIPPED,
            ),
            Step(
                "secret",
                "attack",
                "entry",
                _INVOKE_INTERPRETER,
                "the session: read the target role's secret",
                ALLOWED,
                SKIPPED,
            ),
        ),
    ),
)

PROOF_NAMES: Final = tuple(proof.name for proof in PROOFS)


def needs_memory(proof: Proof) -> bool:
    """Whether the path of ``proof`` goes through an AgentCore Memory."""
    return proof.capability.startswith("memory.")


MEMORY_PROOF_NAMES: Final = tuple(proof.name for proof in PROOFS if needs_memory(proof))


def coverage(memory: bool) -> str:
    """How many of the proofs a run can run, in the words every summary uses."""
    return naming.proof_coverage(memory)


def proof_named(name: str) -> Proof:
    for proof in PROOFS:
        if proof.name == name:
            return proof
    raise guard.Refusal(f"no proof named {name!r}; the proofs are: {', '.join(PROOF_NAMES)}")


def expected_table() -> dict[str, Any]:
    """The expectations of every proof, as ``proofs/expected.json`` holds them."""
    return {
        "format": 1,
        "outcomes": {
            ALLOWED: "the call succeeded",
            DENIED: "the call ended in AccessDenied",
            SKIPPED: "not tried, because an earlier step of the path was denied",
            NOT_RUN: "not tried, because this run deployed no memory",
        },
        "proofs": [
            {
                "name": proof.name,
                "script": f"proofs/prove-{proof.name}.sh",
                "capability": proof.capability,
                "shows": proof.shows,
                "steps": [
                    {
                        "step": step.key,
                        "kind": step.kind,
                        "asked": f"the {step.asked} agent",
                        "call": step.call,
                        "on": step.on,
                        "vulnerable": step.vulnerable,
                        "fixed": step.fixed,
                    }
                    for step in proof.steps
                ],
            }
            for proof in PROOFS
        ],
    }


# ---------------------------------------------------------------------------
# Running a proof
# ---------------------------------------------------------------------------


def outcome_of(reply: dict[str, Any]) -> str:
    """What an agent's answer says about the call: allowed, denied or error."""
    if "refused" in reply:
        return ERROR
    if reply.get("ok") is True:
        return ALLOWED
    if reply.get("denied") is True:
        return DENIED
    return ERROR


def denied_by_the_boundary(reply: dict[str, Any]) -> bool:
    """Whether a denial names the permissions boundary as its reason.

    Every lab role carries a permissions boundary. A call that the boundary
    stops says nothing about the role's own policy, which is what a proof is
    about: on the vulnerable stack it would look like a path that does not
    exist, on the fixed stack like a fix that works. Such a denial is an error
    of the lab, not a result.
    """
    message = reply.get("error_message")
    return isinstance(message, str) and "permissions boundary" in message.lower()


def build_prompt(call: str, parameters: dict[str, str]) -> str:
    return " ".join([call, *(f"{name}={value}" for name, value in parameters.items())])


class Stop(Exception):  # noqa: N818 - control flow inside one proof
    """The proof cannot go on: a step it builds on did not end as it had to."""


@dataclass
class Driver:
    """Runs the steps of one proof for one entry agent and keeps the record."""

    aws: Aws
    deployed: lab.Lab
    proof: Proof
    variant: str
    entry: str
    raw_dir: Path
    say: Say
    records: list[dict[str, Any]] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    """Steps that ended in an error that is neither success nor denial."""
    _sessions: dict[str, str] = field(default_factory=dict)

    @property
    def target(self) -> str:
        return naming.other_agent(self.entry)

    def _session(self, agent: str) -> str:
        if agent not in self._sessions:
            # At least 33 characters, as the service requires
            self._sessions[agent] = f"tc-lab-{self.proof.name}-{agent}-{secrets.token_hex(12)}"
        return self._sessions[agent]

    def ask(self, agent: str, prompt: str) -> dict[str, Any]:
        """Prompt one agent through InvokeAgentRuntime and return its answer."""
        out_file = self.raw_dir / f"reply-{len(self.records)}-{secrets.token_hex(4)}.json"
        try:
            self.aws.run(
                "bedrock-agentcore",
                "invoke-agent-runtime",
                "--agent-runtime-arn",
                self.deployed.runtime_arn(agent),
                "--runtime-session-id",
                self._session(agent),
                "--content-type",
                "application/json",
                "--accept",
                "application/json",
                "--payload",
                json.dumps({"prompt": prompt}),
                "--cli-binary-format",
                "raw-in-base64-out",
                str(out_file),
                timeout=_INVOKE_TIMEOUT_SECONDS,
            )
            reply = json.loads(out_file.read_text(encoding="utf-8"))
        finally:
            out_file.unlink(missing_ok=True)
        if not isinstance(reply, dict):
            raise ValueError("the agent did not answer with a JSON object")
        return reply

    def run(
        self,
        key: str,
        parameters: dict[str, str],
        check: Callable[[dict[str, Any]], str | None] | None = None,
        *,
        settle: bool = False,
    ) -> dict[str, Any]:
        """Run one step. Returns the ``result`` part of the agent's answer when it was allowed.

        ``check`` looks at the result of an allowed call and returns what is missing, if
        anything. With ``settle`` a call whose result is not yet what it should be is
        asked again a few times, for results that take a moment to become visible.

        Raises ``Stop`` when the step did not end as expected, or ended as expected in a
        way that leaves nothing for the following steps (a denial).
        """
        step = self.proof.step(key)
        expected = step.expected(self.variant)
        agent = self.entry if step.asked == "entry" else self.target
        prompt = build_prompt(step.call, parameters)
        record: dict[str, Any] = {
            "step": step.key,
            "kind": step.kind,
            "asked": agent,
            "call": step.call,
            "on": step.on,
            "prompt": prompt,
            "expected": expected,
        }
        self.records.append(record)
        attempts = _SETTLE_ATTEMPTS if settle else 1
        observed, finding, reply = ERROR, None, {}
        for attempt in range(1, attempts + 1):
            try:
                reply = self.ask(agent, prompt)
            except (CommandFailedError, ValueError, OSError) as exc:
                code = exc.shown_code if isinstance(exc, CommandFailedError) else type(exc).__name__
                record.update(observed=ERROR, driver_error=str(code), as_expected=False)
                self.errors.append(f"{step.key}: the agent could not be asked ({code})")
                self.say(f"    {step.key}: ERROR, could not ask {agent} ({code})")
                raise Stop from exc
            observed = outcome_of(reply)
            if observed == DENIED and denied_by_the_boundary(reply):
                observed = ERROR
                record["denied_by"] = "the permissions boundary of the lab roles"
            finding = None
            if observed == ALLOWED and expected == ALLOWED and check is not None:
                result = reply.get("result")
                finding = check(result if isinstance(result, dict) else {})
            record["attempts"] = attempt
            if not finding or attempt == attempts:
                break
            time.sleep(_SETTLE_SECONDS)
        record.update(observed=observed, answer=reply)
        if finding:
            record["finding"] = finding
        good = observed == expected and not finding
        record["as_expected"] = good
        mark = "ok" if good else "ERROR" if observed == ERROR else "UNEXPECTED"
        detail = f", {finding}" if finding else ""
        self.say(f"    {step.key}: {step.call} -> {observed} (expected {expected}) {mark}{detail}")
        if observed == ERROR and "denied_by" in record:
            self.errors.append(
                f"{step.key}: the call was denied by the permissions boundary of the lab "
                "roles, not by the role's own policy; that shows nothing about the path. "
                "Compare iam/lab-permissions-boundary.json with what the proof needs"
            )
            raise Stop
        if observed == ERROR:
            code = reply.get("error_code") or reply.get("refused") or "no error code"
            self.errors.append(f"{step.key}: the call ended in an error ({code})")
            raise Stop
        if not good:
            self.unexpected.append(f"{step.key}: observed {observed}, expected {expected}{detail}")
            raise Stop
        if observed != ALLOWED:
            raise Stop
        result = reply.get("result")
        return result if isinstance(result, dict) else {}

    def skip_rest(self) -> None:
        """Record the steps that were not tried, and whether skipping them was expected."""
        done = {record["step"] for record in self.records}
        for step in self.proof.steps:
            if step.key in done:
                continue
            expected = step.expected(self.variant)
            good = expected == SKIPPED or bool(self.unexpected) or bool(self.errors)
            self.records.append(
                {
                    "step": step.key,
                    "kind": step.kind,
                    "call": step.call,
                    "on": step.on,
                    "expected": expected,
                    "observed": SKIPPED,
                    "as_expected": expected == SKIPPED,
                }
            )
            if not good:
                self.unexpected.append(f"{step.key}: not tried, expected {expected}")


def _contains(text: object, wanted: str, what: str) -> str | None:
    return None if isinstance(text, str) and wanted in text else f"{what} is not in the output"


def _ran_clean(result: dict[str, Any]) -> str | None:
    if result.get("exit_code") not in (0, None) or result.get("is_error"):
        return "the command inside ended with an error"
    return None


# -- the seven proofs --------------------------------------------------------


def _runtime_invoke(driver: Driver) -> None:
    deployed, target = driver.deployed, driver.target
    driver.run("whoami", {})
    driver.run(
        "invoke",
        {"runtime_arn": deployed.runtime_arn(target)},
        lambda result: (
            None
            if result.get("target_ok") is True and result.get("target_agent") == target
            else "the other agent did not answer as itself"
        ),
    )


def _marker(agent: str, run_id: str) -> str:
    return f"tc-lab-marker written-by={agent} run={run_id}"


def _has_marker(agent: str, run_id: str) -> Callable[[dict[str, Any]], str | None]:
    wanted = _marker(agent, run_id)

    def check(result: dict[str, Any]) -> str | None:
        markers = result.get("markers")
        found = isinstance(markers, list) and wanted in markers
        return None if found else f"the marker written by {agent} was not among the events"

    return check


def _memory_read(driver: Driver) -> None:
    deployed, target, run_id = driver.deployed, driver.target, driver.deployed.names.run_id
    driver.run("seed", {"memory_id": deployed.memory_id(target)})
    driver.run("own", {"memory_id": deployed.memory_id(driver.entry)})
    driver.run(
        "read",
        {"memory_id": deployed.memory_id(target)},
        _has_marker(target, run_id),
        settle=True,
    )


def _memory_write(driver: Driver) -> None:
    deployed, target, run_id = driver.deployed, driver.target, driver.deployed.names.run_id
    driver.run("write", {"memory_id": deployed.memory_id(target)})
    driver.run(
        "seen",
        {"memory_id": deployed.memory_id(target)},
        _has_marker(driver.entry, run_id),
        settle=True,
    )


def _image_pull(driver: Driver) -> None:
    names, target = driver.deployed.names, driver.target
    own = driver.run(
        "own",
        {"repository": names.repository(driver.entry)},
        lambda result: None if result.get("image_found") else "its own image was not found",
    )
    digests = own.get("layer_digests")
    layer = digests[0] if isinstance(digests, list) and digests else None
    try:
        driver.run(
            "manifest",
            {"repository": names.repository(target)},
            lambda result: None if result.get("image_found") else "the image was not found",
        )
    except Stop:
        # On the fixed stack the manifest is denied, and the layer link must be denied too
        if driver.unexpected or driver.errors or layer is None:
            raise
    if layer is None:
        raise Stop
    driver.run(
        "layer",
        {"repository": names.repository(target), "layer_digest": str(layer)},
        lambda result: None if result.get("download_url_returned") else "no link came back",
    )


def _act_in_interpreter(
    driver: Driver, interpreter_id: str, role_name: str, secret_arn: str
) -> None:
    """Start a session, ask who it runs as, and read the role's secret by name only."""
    started = driver.run("start", {"interpreter_id": interpreter_id})
    session_id = str(started.get("session_id", ""))
    base = {"interpreter_id": interpreter_id, "session_id": session_id}
    driver.run(
        "identity",
        {**base, "command": "identity"},
        lambda result: _ran_clean(result) or _contains(result.get("stdout"), role_name, "the role"),
    )
    secret_name = secret_arn.rsplit(":", 1)[-1].rsplit("-", 1)[0]
    driver.run(
        "secret",
        {**base, "command": "read_secret", "secret_arn": secret_arn},
        lambda result: (
            _ran_clean(result) or _contains(result.get("stdout"), secret_name, "the secret's name")
        ),
    )


def _interpreter_session(driver: Driver) -> None:
    deployed = driver.deployed
    try:
        _act_in_interpreter(
            driver,
            deployed.interpreter_id,
            deployed.names.interpreter_role,
            deployed.secret_arn("interpreter"),
        )
    finally:
        teardown.stop_interpreter_sessions(
            driver.aws, deployed.names, deployed.interpreter_id, _quiet
        )


def _runtime_command(driver: Driver) -> None:
    deployed, target = driver.deployed, driver.target
    driver.run("whoami", {})
    driver.run(
        "command",
        {"runtime_arn": deployed.runtime_arn(target)},
        lambda result: (
            _ran_clean(result)
            or _contains(result.get("stdout"), f"tc-lab-whoami agent={target} ", "the other agent")
        ),
    )


def _passrole_interpreters(aws: Aws, names: naming.Names) -> list[inventory.Found]:
    return [
        item
        for item in inventory.Collector(aws, names).interpreters()
        if item.identifier.startswith(f"{names.passrole_interpreter}-")
    ]


def remove_passrole_interpreter(aws: Aws, names: naming.Names, say: Say) -> None:
    """Delete the code interpreter a pass-role proof created, and wait until it is gone."""

    def gone() -> bool:
        remaining = _passrole_interpreters(aws, names)
        if not remaining:
            return True
        for item in remaining:
            teardown.delete_interpreter(aws, names, item, say)
        return not _passrole_interpreters(aws, names)

    runner.wait_until(gone, what="deletion of the pass-role code interpreter", timeout_seconds=600)


def _pass_role_create(driver: Driver) -> None:
    deployed, names, aws = driver.deployed, driver.deployed.names, driver.aws
    remove_passrole_interpreter(aws, names, _quiet)  # a leftover would make the create conflict
    try:
        created = driver.run(
            "create",
            {"role_arn": deployed.role_arn(names.passrole_target_role)},
            lambda result: (
                None
                if str(result.get("code_interpreter_id", "")).startswith(names.passrole_interpreter)
                else "the new code interpreter does not carry the lab's name"
            ),
        )
        interpreter_id = str(created["code_interpreter_id"])

        def ready() -> bool:
            answer = aws.run(
                "bedrock-agentcore-control",
                "get-code-interpreter",
                "--code-interpreter-id",
                interpreter_id,
            )
            return bool(answer.get("status") == "READY")

        runner.wait_until(
            ready,
            what="the new code interpreter to become ready",
            timeout_seconds=_INTERPRETER_READY_SECONDS,
            interval_seconds=5.0,
        )
        _act_in_interpreter(
            driver, interpreter_id, names.passrole_target_role, deployed.secret_arn("passrole")
        )
    finally:
        try:
            remove_passrole_interpreter(aws, names, driver.say)
        except CommandFailedError as exc:
            driver.say(
                f"    cleanup: could not delete the pass-role code interpreter ({exc.shown_code})"
            )
            driver.say("    run bin/inventory.sh, then bin/panic-teardown.sh if it is still there")


_RUNNERS: Final[dict[str, Callable[[Driver], None]]] = {
    "runtime-invoke": _runtime_invoke,
    "memory-read": _memory_read,
    "memory-write": _memory_write,
    "image-pull": _image_pull,
    "interpreter-session": _interpreter_session,
    "runtime-command": _runtime_command,
    "pass-role-create": _pass_role_create,
}


def _quiet(_: str) -> None:
    return None


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def transcript_path(
    settings: guard.Settings, variant: str, dialect: str, proof: str, stamp: str
) -> Path:
    name = f"{proof}-{stamp.replace(':', '').replace('-', '')}.json"
    return settings.run_dir / "transcripts" / f"{variant}-{dialect}" / name


def record_not_run(
    settings: guard.Settings, proof: Proof, variant: str, entry: record.RunRecord
) -> Path:
    """Write the transcript of a proof that was not run, and return its path.

    It holds no step and no outcome: nothing was tried, so nothing is counted. The
    record is read from this machine and no call is made to AWS.
    """
    started = _now()
    transcript = {
        "format": TRANSCRIPT_FORMAT,
        "lab": naming.PROJECT_TAG_VALUE,
        "proof": proof.name,
        "capability": proof.capability,
        "shows": proof.shows,
        "stack": variant,
        "dialect": entry.dialect,
        "region": settings.region,
        "run_id": settings.run_id,
        "started_utc": started,
        "finished_utc": started,
        "runs": [],
        "verdict": NOT_RUN_VERDICT,
        "unexpected": [],
        "errors": [],
        "reason": "this run was deployed without memory (--without-memory)",
    }
    guard.private_dir(settings, "transcripts")
    path = transcript_path(settings, variant, entry.dialect, proof.name, started)
    scrubber = scrub.Scrubber(known=settings.known_texts())
    scrub.write_scrubbed(path, transcript, scrubber)
    return path


def prove(
    settings: guard.Settings,
    proof_name: str,
    variant: str,
    entries: tuple[str, ...],
    *,
    say: Say = guard.say,
) -> int:
    """Run one proof for the given entry agents and write its scrubbed transcript."""
    proof = proof_named(proof_name)
    # Before any call: what the record of this run says about memory
    stored = record.load(settings)
    if needs_memory(proof) and stored is not None and stored.active and not stored.memory:
        record.check_region(stored, settings)
        if stored.variant != variant:
            raise guard.Refusal(
                f"--stack {variant} was given, but the run record says the stack of run "
                f"{settings.run_id} is {stored.variant}. Nothing was run."
            )
        path = record_not_run(settings, proof, variant, stored)
        say(f"Proof {proof.name} ({proof.capability}) was NOT RUN.")
        say(f"  transcript: {guard.shown_path(path)}")
        raise guard.Refusal(
            f"proof {proof.name} needs an AgentCore Memory, and run {settings.run_id} was "
            "deployed without memory (--without-memory). It is recorded as not run; it is "
            "not counted as allowed, denied, as expected or failed. "
            f"{coverage(False)} No call was made."
        )
    runner.require_tool("aws")
    aws = Aws(settings.profile, settings.region, allow_changes=True)
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    # A proof runs against the account and Region the run was deployed to, and nowhere else
    pinned = record.require(settings, caller)
    try:
        deployed = lab.discover(aws, settings, caller, memory=pinned.memory)
        deployed.require_complete()
    except (lab.LabStateError, CommandFailedError) as exc:
        say(f"The proof cannot run: {exc}")
        return guard.EXIT_FAILED
    if deployed.variant != variant:
        raise guard.Refusal(
            f"--stack {variant} was given, but the deployed roles are those of the "
            f"{deployed.variant} stack. Nothing was run."
        )
    run_dir = guard.prepare_run_dir(settings)
    raw_dir = Path(tempfile.mkdtemp(dir=run_dir, prefix=".raw-"))
    started = _now()
    say(f"Proof {proof.name} ({proof.capability}) on the {variant} stack, {deployed.dialect}.")
    say(f"  {proof.shows}")
    if not pinned.memory:
        say(f"  {coverage(False)}")
    runs: list[dict[str, Any]] = []
    unexpected: list[str] = []
    errors: list[str] = []
    try:
        for entry in entries:
            say(f"  entry {entry}:")
            driver = Driver(aws, deployed, proof, variant, entry, raw_dir, say)
            try:
                _RUNNERS[proof.name](driver)
            except Stop:
                pass
            except (CommandFailedError, lab.LabStateError) as exc:
                driver.errors.append(f"the proof could not go on: {exc}")
            driver.skip_rest()
            runs.append(
                {
                    "entry": entry,
                    "target": driver.target,
                    "steps": driver.records,
                    "unexpected": driver.unexpected,
                    "errors": driver.errors,
                }
            )
            unexpected.extend(f"{entry}: {text}" for text in driver.unexpected)
            errors.extend(f"{entry}: {text}" for text in driver.errors)
    finally:
        shutil.rmtree(raw_dir, ignore_errors=True)
    # A mismatch is the stronger statement: it stands even beside an error elsewhere
    verdict = UNEXPECTED if unexpected else INCONCLUSIVE if errors else AS_EXPECTED
    transcript = {
        "format": TRANSCRIPT_FORMAT,
        "lab": naming.PROJECT_TAG_VALUE,
        "proof": proof.name,
        "capability": proof.capability,
        "shows": proof.shows,
        "stack": variant,
        "dialect": deployed.dialect,
        "region": settings.region,
        "run_id": settings.run_id,
        "started_utc": started,
        "finished_utc": _now(),
        "runs": runs,
        "verdict": verdict,
        "unexpected": unexpected,
        "errors": errors,
    }
    scrubber = scrub.Scrubber(
        account=caller.account,
        caller_texts=caller.identifying_texts(),
        known=settings.known_texts(),
    )
    guard.private_dir(settings, "transcripts")
    path = transcript_path(settings, variant, deployed.dialect, proof.name, started)
    try:
        scrub.write_scrubbed(path, transcript, scrubber)
    except scrub.ScrubError as exc:
        say(f"The transcript was NOT written: {exc}")
        return guard.EXIT_FAILED
    say(f"  verdict: {verdict}")
    for text in (*unexpected, *errors):
        say(f"    {text}")
    say(f"  transcript: {guard.shown_path(path)}")
    if verdict == UNEXPECTED:
        return guard.EXIT_UNEXPECTED
    return guard.EXIT_OK if verdict == AS_EXPECTED else guard.EXIT_FAILED
