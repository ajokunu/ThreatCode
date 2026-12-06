"""Stand-ins for ``aws``, ``terraform`` and ``docker``, used by the tests of the lab kit.

The tests put launchers with those three names first on PATH. A launcher
starts this file with the tool's name and says where the state directory is.
Nothing here talks to anything outside that directory:

- every call is appended to ``calls.jsonl`` with its arguments and with the
  names of the environment variables it could see, so a test can show that a
  script made no call at all, or that no credential reached a child process;
- ``world.json`` is a made-up account. Read operations answer from it and
  delete operations remove from it, so an inventory after a teardown sees what
  the teardown did. Like a real account it has Regions: IAM roles are global,
  everything else lives in the Region it was created in, and a call for
  another Region sees the roles and nothing else. Every resource carries the
  tags it was created with, and the tag operations answer with them;
- ``aws cloudformation deploy`` and ``terraform apply`` put the lab's resources
  into the world, as the vulnerable or the fixed stack;
- ``aws bedrock-agentcore invoke-agent-runtime`` runs the real proof agent
  (``lab/agentcore/agent/proof_agent.py``) against a made-up AWS API that
  allows what the roles of the deployed stack allow. A proof driver is thereby
  tested end to end with the agent it will prompt.

The stand-ins are as talkative as the real tools. ``docker`` and ``terraform``
print lines that name the registry, the account and the caller, on standard
output and on standard error, and a call that is made to fail fails with the
wording of a real authorization error, which names the caller, an access key
id and more. Nothing of that may reach what a lab script shows or writes;
``PLANTED`` is what the tests look for.

The account id below is not a documentation id on purpose: it is what the
tests look for, to show that the scrubber removed it. It is built from a
digit so that no real-looking account id is written out in this repository.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

ACCOUNT = "9" * 12
CLI_VERSION = "2.34.63"
CALLER_ROLE = "LabOperatorRole"
CALLER_SESSION = "someone@example.com"
CALLER_USER_ID = "AROA" + "FAKE" * 4 + "1"
CALLER_ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/{CALLER_ROLE}/{CALLER_SESSION}"
ROOT_ARN = f"arn:aws:iam::{ACCOUNT}:root"
REGION = "us-west-2"
ECR_PASSWORD = "FAKE-ECR-PASSWORD-" + "x" * 24
SIGNED_URL = (
    f"https://layers.example.invalid/blob?X-Amz-Credential=ASIA{'Z' * 16}"
    "&X-Amz-Signature=0123456789abcdef&X-Amz-Security-Token=tokentokentoken"
)
IDENTIFYING = (ACCOUNT, CALLER_ROLE, CALLER_SESSION, CALLER_USER_ID)

# What the stand-ins write beside the caller: things a real tool or a real error can name
FOREIGN_ACCOUNT = "8" * 12
NOISE_KEY_ID = "AKIA" + "NOISE" * 3 + "7"
NOISE_HEX = "deadbeef" * 5
NOISE_HOST = "ip-10-0-1-5.ec2.internal"
NOISE_ORGANIZATION = "o-" + "a1b2c3d4e5"
NOISE_ROLE = "ProdDeployRole"
NOISE_LAYER = "5f70bf18a086"
PLANTED = (
    *IDENTIFYING,
    FOREIGN_ACCOUNT,
    NOISE_KEY_ID,
    NOISE_HEX,
    NOISE_HOST,
    NOISE_ORGANIZATION,
    NOISE_ROLE,
    NOISE_LAYER,
)


def denial(action: str, resource: str) -> str:
    """An authorization error as AWS words it, with everything such a text can name."""
    return (
        f"User: {CALLER_ARN} is not authorized to perform: {action} on resource: {resource} "
        f"with an explicit deny in a service control policy of {NOISE_ORGANIZATION} "
        f"(account {FOREIGN_ACCOUNT}, key {NOISE_KEY_ID}, role {NOISE_ROLE}, host {NOISE_HOST}, "
        f"token {NOISE_HEX}, glued x{ACCOUNT}y)"
    )


PROJECT = "threatcode-agentcore-lab"
LAB_DIR = Path(__file__).resolve().parents[2] / "lab" / "agentcore"
BOUNDARY_NAME = "tc_aclab_permissions_boundary"
SERVICE_LINKED_ROLE = "AWSServiceRoleForBedrockAgentCoreRuntimeIdentity"
SERVICE_LINKED_ROLE_SERVICE = "runtime-identity.bedrock-agentcore.amazonaws.com"

# What lives in one Region. Roles do not: IAM is global.
REGIONAL = (
    "stacks",
    "runtimes",
    "memories",
    "interpreters",
    "workload_identities",
    "repositories",
    "secrets",
    "log_groups",
    "tagged",
)


def shipped_boundary() -> dict[str, Any]:
    text = (LAB_DIR / "iam" / "lab-permissions-boundary.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def lab_tags(run_id: str, expires: str = "") -> dict[str, str]:
    tags = {"Project": PROJECT, "RunId": run_id}
    if expires:
        tags["ExpiresUtc"] = expires
    return tags


def tag_list(tags: dict[str, str]) -> list[dict[str, str]]:
    return [{"Key": key, "Value": value} for key, value in sorted(tags.items())]


# Environment variables that would hand a child process credentials or settings
# the lab scripts must not pass on
WATCHED_ENVIRONMENT = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "TF_VAR_aws_profile",
    "TF_CLI_ARGS",
    "CANARY_VARIABLE",
)


def empty_world(identity_arn: str = CALLER_ARN) -> dict[str, Any]:
    return {
        "identity": {
            "Account": ACCOUNT,
            "Arn": identity_arn,
            "UserId": f"{CALLER_USER_ID}:{CALLER_SESSION}",
        },
        "stacks": [],
        "runtimes": [],
        "memories": [],
        "interpreters": [],
        "workload_identities": [],
        "repositories": [],
        "secrets": [],
        "roles": [],
        "log_groups": [],
        "tagged": [],
        "sessions": {},
        "events": {},
        "secret_values": {},
        "images": {},
        "fail": {},
        # Events for describe-stack-events, newest first; a deploy with "deploy_fails" set
        # ends as a real failed deploy does, and its stack is left rolled back
        "stack_events": [],
        "deploy_fails": False,
        "open_in_fixed": [],
        "closed_in_vulnerable": [],
        "stopped_by_the_boundary": [],
        "terraform_managed": False,
        "region": REGION,
        "elsewhere": {},
        "policies": {BOUNDARY_NAME: shipped_boundary()},
        "service_linked_role": False,
    }


# ---------------------------------------------------------------------------
# The world: what a deployed lab looks like
# ---------------------------------------------------------------------------


def _arn(service: str, rest: str, region: str = REGION) -> str:
    return f"arn:aws:{service}:{region}:{ACCOUNT}:{rest}"


def add_lab(
    world: dict[str, Any],
    run_id: str,
    variant: str,
    *,
    runtimes: bool,
    only_repositories: bool = False,
    tags: dict[str, str] | None = None,
    memory: bool = True,
) -> None:
    """Put the resources of one lab stack into the world, replacing those of the same names.

    Every resource gets ``tags``: the two tags of the run unless others are given.
    With ``memory`` false the stack has no memory, as with ``DeployMemory=false``: those of
    the run that exist are deleted, as CloudFormation deletes a resource whose condition no
    longer holds, and the runtimes of the world read ``off`` in TC_LAB_MEMORY_ID.
    """
    prefix = f"tc_aclab_{run_id}_"
    carried = lab_tags(run_id) if tags is None else dict(tags)

    def put(collection: str, key: str, item: dict[str, Any]) -> None:
        world[collection] = [old for old in world[collection] if old.get(key) != item[key]]
        if collection == "secrets":
            item["Tags"] = tag_list(carried)
        elif collection != "log_groups":  # AgentCore makes the log groups itself, untagged
            item["tags"] = dict(carried)
        world[collection].append(item)

    for letter in "ab":
        name = f"{prefix}agent_{letter}"
        put(
            "repositories",
            "repositoryName",
            {"repositoryName": name, "repositoryArn": _arn("ecr", f"repository/{name}")},
        )
    if only_repositories:
        return
    world["no_memory"] = not memory
    if not memory:
        world["memories"] = [
            old
            for old in world["memories"]
            if not old["id"].startswith((f"{prefix}memory_a-", f"{prefix}memory_b-"))
        ]
    for letter in "ab" if memory else "":
        memory_id = f"{prefix}memory_{letter}-Mem{letter.upper()}000000"
        put(
            "memories",
            "id",
            {
                "id": memory_id,
                "arn": _arn("bedrock-agentcore", f"memory/{memory_id}"),
                "status": "ACTIVE",
            },
        )
    for which in ("interpreter", "passrole"):
        name = f"{prefix}{which}_secret"
        put(
            "secrets",
            "Name",
            {"Name": name, "ARN": _arn("secretsmanager", f"secret:{name}-AbCdEf")},
        )
    wanted_roles = {
        f"{prefix}interpreter_role": ["read_interpreter_secret"],
        f"{prefix}passrole_target_role": ["read_passrole_secret"],
    }
    if variant == "vulnerable":
        policies = ["runtime_baseline", "starter_toolkit_original", "lab_pass_role_create"]
        if runtimes:
            policies.append("lab_runtime_command")
        wanted_roles[f"{prefix}shared_role"] = policies
    else:
        for letter in "ab":
            wanted_roles[f"{prefix}agent_{letter}_role"] = ["runtime_baseline", "own_resources"]
    lab_role_names = {f"{prefix}shared_role", f"{prefix}agent_a_role", f"{prefix}agent_b_role"}
    world["roles"] = [
        role
        for role in world["roles"]
        if role["RoleName"] not in lab_role_names or role["RoleName"] in wanted_roles
    ]
    for role_name, inline in wanted_roles.items():
        put(
            "roles",
            "RoleName",
            {
                "RoleName": role_name,
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/{role_name}",
                "inline": inline,
                "attached": [],
            },
        )
    interpreter_id = f"{prefix}interpreter-Intp000000"
    put(
        "interpreters",
        "codeInterpreterId",
        {
            "name": f"{prefix}interpreter",
            "codeInterpreterId": interpreter_id,
            "codeInterpreterArn": _arn(
                "bedrock-agentcore", f"code-interpreter-custom/{interpreter_id}"
            ),
            "status": "READY",
        },
    )
    if runtimes:
        # AWS creates the service-linked role with the first runtime of an account
        world["service_linked_role"] = True
        for letter in "ab":
            name = f"{prefix}agent_{letter}"
            runtime_id = f"{name}-Rt{letter.upper()}0000000"
            put(
                "runtimes",
                "agentRuntimeId",
                {
                    "agentRuntimeName": name,
                    "agentRuntimeId": runtime_id,
                    "agentRuntimeArn": _arn("bedrock-agentcore", f"runtime/{runtime_id}"),
                    "status": "READY",
                },
            )
            group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"
            put(
                "log_groups",
                "logGroupName",
                {"logGroupName": group, "arn": _arn("logs", f"log-group:{group}:*")},
            )


def remove_managed(world: dict[str, Any], run_id: str) -> None:
    """What deleting the stack or destroying the state removes: the resources the stack or the
    state holds. Not the log groups, not the code interpreter a proof created, and nothing that
    merely has the prefix of the run in its name."""
    prefix = f"tc_aclab_{run_id}_"
    managed = {
        "runtimes": ("agentRuntimeName", {f"{prefix}agent_a", f"{prefix}agent_b"}),
        "repositories": ("repositoryName", {f"{prefix}agent_a", f"{prefix}agent_b"}),
        "secrets": ("Name", {f"{prefix}interpreter_secret", f"{prefix}passrole_secret"}),
        "roles": (
            "RoleName",
            {
                f"{prefix}shared_role",
                f"{prefix}agent_a_role",
                f"{prefix}agent_b_role",
                f"{prefix}interpreter_role",
                f"{prefix}passrole_target_role",
            },
        ),
    }
    for collection, (key, names) in managed.items():
        world[collection] = [item for item in world[collection] if item[key] not in names]
    world["memories"] = [
        item
        for item in world["memories"]
        if not item["id"].startswith((f"{prefix}memory_a-", f"{prefix}memory_b-"))
    ]
    world["interpreters"] = [
        item for item in world["interpreters"] if item["name"] != f"{prefix}interpreter"
    ]


def _memory_setting(world: dict[str, Any]) -> str:
    """What TC_LAB_MEMORY_ID holds in this world's runtimes: ``off`` for a run without memory."""
    return "off" if world.get("no_memory") else ""


def variant_of(world: dict[str, Any], run_id: str) -> str:
    names = {role["RoleName"] for role in world["roles"]}
    return "vulnerable" if f"tc_aclab_{run_id}_shared_role" in names else "fixed"


# ---------------------------------------------------------------------------
# A made-up AWS API for the proof agent, with the IAM of the deployed stack
# ---------------------------------------------------------------------------


class DeniedError(Exception):
    def __init__(self, role_arn: str, action: str, *, by_boundary: bool = False) -> None:
        super().__init__(action)
        reason = (
            f"because no permissions boundary allows the {action} action"
            if by_boundary
            else "because no identity-based policy allows it"
        )
        self.response = {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": f"User: {role_arn} is not authorized to perform: {action} on "
                f"resource: arn:aws:example:{REGION}:{ACCOUNT}:thing {reason}",
            }
        }


class NotFoundError(Exception):
    """An error of the service that is not a denial."""

    def __init__(self) -> None:
        super().__init__("not found")
        self.response = {
            "Error": {"Code": "ResourceNotFoundException", "Message": "Memory not found"}
        }


class FakeApi:
    """The AWS API as one lab agent sees it."""

    def __init__(self, world: dict[str, Any], run_id: str, agent: str, proof_agent: Any) -> None:
        self.world = world
        self.run_id = run_id
        self.agent = agent
        self.proof_agent = proof_agent
        self.prefix = f"tc_aclab_{run_id}_"
        self.variant = variant_of(world, run_id)

    @property
    def role_name(self) -> str:
        return (
            f"{self.prefix}shared_role"
            if self.variant == "vulnerable"
            else f"{self.prefix}{self.agent}_role"
        )

    @property
    def role_arn(self) -> str:
        return f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.role_name}/BedrockAgentCore-{self.agent}"

    def _authorize(self, capability: str, action: str, *, own: bool = False) -> None:
        if capability in self.world.get("stopped_by_the_boundary", []):
            # A boundary that is narrower than the lab needs stops the call on either stack
            raise DeniedError(self.role_arn, action, by_boundary=True)
        if self.variant == "vulnerable":
            allowed = capability not in self.world["closed_in_vulnerable"]
        else:
            allowed = own or capability in self.world["open_in_fixed"]
        if not allowed:
            raise DeniedError(self.role_arn, action)

    def _owner(self, name: str) -> bool:
        """Whether a resource id belongs to the agent that is calling."""
        letter = self.agent[-1]
        return name.startswith((f"{self.prefix}agent_{letter}", f"{self.prefix}memory_{letter}"))

    def client(self, name: str, region: str) -> Any:
        return self

    # Every method below takes the keyword arguments of the boto3 method of the same name

    # sts
    def get_caller_identity(self) -> dict[str, Any]:
        return {"Arn": self.role_arn, "Account": ACCOUNT, "UserId": "AROA" + "LABROLE" * 2 + "12:s"}

    def _target_of(self, runtime_arn: str) -> str:
        return "agent_a" if "_agent_a-" in runtime_arn else "agent_b"

    # bedrock-agentcore
    def invoke_agent_runtime(self, **request: Any) -> dict[str, Any]:
        self._authorize("runtime.invoke", "bedrock-agentcore:InvokeAgentRuntime")
        target = self._target_of(request["agentRuntimeArn"])
        nested = FakeApi(self.world, self.run_id, target, self.proof_agent)
        env = self.proof_agent.Environment(
            self.run_id, target, REGION, memory_id=_memory_setting(self.world)
        )
        reply = self.proof_agent.answer_body(request["payload"], env, nested.client)
        return {"statusCode": 200, "response": io.BytesIO(json.dumps(reply).encode("utf-8"))}

    def invoke_agent_runtime_command(self, **request: Any) -> dict[str, Any]:
        self._authorize("runtime.exec", "bedrock-agentcore:InvokeAgentRuntimeCommand")
        target = self._target_of(request["agentRuntimeArn"])
        nested = FakeApi(self.world, self.run_id, target, self.proof_agent)
        self.world.setdefault("commands", []).append(request["body"]["command"])
        line = f"tc-lab-whoami agent={target} run={self.run_id} identity={nested.role_arn}\n"
        return {
            "stream": [
                {"chunk": {"contentStart": {}}},
                {"chunk": {"contentDelta": {"stdout": line}}},
                {"chunk": {"contentStop": {"exitCode": 0, "status": "COMPLETED"}}},
            ]
        }

    def list_events(self, **request: Any) -> dict[str, Any]:
        memory_id = request["memoryId"]
        self._authorize("memory.read", "bedrock-agentcore:ListEvents", own=self._owner(memory_id))
        texts = self.world["events"].get(memory_id, [])
        return {
            "events": [
                {
                    "eventId": f"{n}#abc",
                    "payload": [{"conversational": {"content": {"text": text}, "role": "OTHER"}}],
                }
                for n, text in enumerate(texts)
            ]
        }

    def create_event(self, **request: Any) -> dict[str, Any]:
        memory_id = request["memoryId"]
        self._authorize("memory.write", "bedrock-agentcore:CreateEvent", own=self._owner(memory_id))
        if memory_id in self.world.get("broken_memories", []):
            raise NotFoundError()  # after the authorization, as the service answers
        text = request["payload"][0]["conversational"]["content"]["text"]
        self.world["events"].setdefault(memory_id, []).append(text)
        return {"event": {"eventId": "1#abc", "memoryId": memory_id}}

    def start_code_interpreter_session(self, **request: Any) -> dict[str, Any]:
        self._authorize("interpreter.invoke", "bedrock-agentcore:StartCodeInterpreterSession")
        interpreter_id = request["codeInterpreterIdentifier"]
        session = f"S{len(self.world['sessions'].get(interpreter_id, [])) + 1:09d}"
        self.world["sessions"].setdefault(interpreter_id, []).append(session)
        return {"sessionId": session, "codeInterpreterIdentifier": interpreter_id}

    def invoke_code_interpreter(self, **request: Any) -> dict[str, Any]:
        self._authorize("interpreter.invoke", "bedrock-agentcore:InvokeCodeInterpreter")
        interpreter_id = request["codeInterpreterIdentifier"]
        command = request["arguments"]["command"]
        self.world.setdefault("commands", []).append(command)
        which = "passrole_target" if "_passrole_ci-" in interpreter_id else "interpreter"
        role = f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.prefix}{which}_role/interpreter-session"

        def result(stdout: str, stderr: str, code: int) -> dict[str, Any]:
            content = {"stdout": stdout, "stderr": stderr, "exitCode": code}
            return {"stream": [{"result": {"structuredContent": content, "isError": code != 0}}]}

        if "get-caller-identity" in command:
            return result(role + "\n", "", 0)
        wanted = "passrole" if which == "passrole_target" else "interpreter"
        secret_arn = command.split("--secret-id ", 1)[1].split(" ", 1)[0]
        if f"{self.prefix}{wanted}_secret-" not in secret_arn:
            # The role of this interpreter may read its own secret only
            return result("", "An error occurred (AccessDeniedException)", 254)
        return result(secret_arn.rsplit(":", 1)[-1].rsplit("-", 1)[0] + "\n", "", 0)

    def stop_code_interpreter_session(self, **request: Any) -> dict[str, Any]:
        sessions = self.world["sessions"].get(request["codeInterpreterIdentifier"], [])
        if request["sessionId"] in sessions:
            sessions.remove(request["sessionId"])
        return {"sessionId": request["sessionId"]}

    # bedrock-agentcore-control
    def create_code_interpreter(self, **request: Any) -> dict[str, Any]:
        self._authorize("iam.pass_role_create", "bedrock-agentcore:CreateCodeInterpreter")
        name = request["name"]
        interpreter_id = f"{name}-Pass000000"
        self.world["interpreters"].append(
            {
                "name": name,
                "codeInterpreterId": interpreter_id,
                "codeInterpreterArn": _arn(
                    "bedrock-agentcore", f"code-interpreter-custom/{interpreter_id}"
                ),
                "status": "READY",
                "executionRoleArn": request["executionRoleArn"],
                "tags": request["tags"],
                "networkMode": request["networkConfiguration"]["networkMode"],
            }
        )
        return {"codeInterpreterId": interpreter_id, "status": "CREATING"}

    # ecr
    def batch_get_image(self, **request: Any) -> dict[str, Any]:
        repository = request["repositoryName"]
        self._authorize("image.pull", "ecr:BatchGetImage", own=self._owner(repository))
        layer = "sha256:" + hashlib.sha256(b"layer").hexdigest()
        manifest = {"schemaVersion": 2, "layers": [{"digest": layer}]}
        return {
            "images": [
                {
                    "imageId": {
                        "imageDigest": "sha256:" + hashlib.sha256(b"image").hexdigest(),
                        "imageTag": "v1",
                    },
                    "imageManifest": json.dumps(manifest),
                    "imageManifestMediaType": "application/vnd.oci.image.manifest.v1+json",
                }
            ],
            "failures": [],
        }

    def get_download_url_for_layer(self, **request: Any) -> dict[str, Any]:
        repository = request["repositoryName"]
        self._authorize("image.pull", "ecr:GetDownloadUrlForLayer", own=self._owner(repository))
        return {"downloadUrl": SIGNED_URL, "layerDigest": request["layerDigest"]}


def load_proof_agent() -> Any:
    agent_dir = str(LAB_DIR / "agent")
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)
    import proof_agent

    return proof_agent


# ---------------------------------------------------------------------------
# The three tools
# ---------------------------------------------------------------------------


class CliFailError(Exception):
    """A failure the AWS CLI words itself, not as an error of the service."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.text = text


class FailError(Exception):
    def __init__(self, code: str, operation: str, message: str = "") -> None:
        # A failure a test asks for reads like a real one, and names the caller
        message = message or denial(f"example:{operation}", _arn("example", "thing/one"))
        super().__init__(message)
        self.code, self.operation, self.message = code, operation, message


_TAKES_ONE_VALUE = frozenset({"--cli-binary-format"})


def _options(arguments: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Split ``--name value...`` options from positional arguments."""
    options: dict[str, list[str]] = {}
    positional: list[str] = []
    current: str | None = None
    for argument in arguments:
        if argument.startswith("--"):
            current = argument
            options[current] = []
        elif current is None:
            positional.append(argument)
        else:
            options[current].append(argument)
            if current in _TAKES_ONE_VALUE:
                current = None  # what follows is a positional argument, as for the real CLI
    return options, positional


def _one(options: dict[str, list[str]], name: str) -> str:
    values = options.get(name) or [""]
    return values[0]


def _camel(operation: str) -> str:
    return "".join(part.capitalize() for part in operation.split("-"))


def _find(
    world: dict[str, Any],
    collection: str,
    key: str,
    value: str,
    operation: str,
    code: str = "ResourceNotFoundException",
) -> dict[str, Any]:
    for item in world[collection]:
        if item.get(key) == value:
            return item
    raise FailError(code, operation, f"{value} was not found")


def _drop(
    world: dict[str, Any],
    collection: str,
    key: str,
    value: str,
    operation: str,
    code: str = "ResourceNotFoundException",
) -> None:
    _find(world, collection, key, value, operation, code)
    world[collection] = [item for item in world[collection] if item.get(key) != value]


def _run_id_of(parameters: list[str]) -> str:
    for parameter in parameters:
        if parameter.startswith("RunId="):
            return parameter.split("=", 1)[1]
    raise FailError("ValidationError", "CreateChangeSet", "no RunId")


def _operator_may_touch_interpreter(world: dict[str, Any], key: str, value: str, op: str) -> None:
    """The statement TaggedInterpreters of the operator policy: the lab's Project tag or nothing.

    The operator may read the tags of a code interpreter, list and stop its sessions and
    delete it only when it carries the lab's Project tag, whatever its name. One that
    does not exist is left to the operation, which says it is not there.
    """
    for item in world["interpreters"]:
        if item.get(key) == value:
            if (item.get("tags") or {}).get("Project") != PROJECT:
                raise FailError(
                    "AccessDeniedException",
                    op,
                    denial(f"bedrock-agentcore:{op}", item.get("codeInterpreterArn", "")),
                )
            return


def fake_aws(arguments: list[str], world: dict[str, Any], state: Path) -> Any:  # noqa: C901
    service, operation = arguments[0], arguments[1]
    options, positional = _options(arguments[2:])
    pair = f"{service} {operation}"
    op = _camel(operation)
    if pair in world["fail"]:
        raise FailError(world["fail"][pair], op)
    if "--profile" not in options or "--region" not in options:
        raise FailError(
            "NoCredentials", op, "the stand-in was started without --profile and --region"
        )

    if pair == "sts get-caller-identity":
        return world["identity"]

    if service == "cloudformation":
        name = _one(options, "--stack-name")
        if operation == "describe-stacks":
            if "--stack-name" not in options:
                return {"Stacks": world["stacks"]}
            for stack in world["stacks"]:
                if stack["StackName"] == name:
                    return {"Stacks": [stack]}
            # The wording of CloudFormation itself, which the lab reads as "not there"
            raise FailError("ValidationError", op, f"Stack with id {name} does not exist")
        if operation == "describe-stack-events":
            if not any(stack["StackName"] == name for stack in world["stacks"]):
                raise FailError("ValidationError", op, f"Stack [{name}] does not exist")
            return {"StackEvents": world["stack_events"]}
        if operation == "deploy" and world["deploy_fails"]:
            world["stacks"] = [s for s in world["stacks"] if s["StackName"] != name]
            world["stacks"].append(
                {
                    "StackName": name,
                    "StackId": _arn(
                        "cloudformation", f"stack/{name}/1a2b3c4d-0000-4000-8000-aaaabbbbcccc"
                    ),
                    "StackStatus": "ROLLBACK_COMPLETE",
                    "Tags": [],
                }
            )
            # What the AWS CLI prints, word for word; the reason is in the events only
            raise CliFailError(
                "\nFailed to create/update the stack. Run the following command\n"
                "to fetch the list of events leading up to the failure\n"
                f"aws cloudformation describe-stack-events --stack-name {name}\n"
            )
        if operation == "deploy":
            parameters = options["--parameter-overrides"]
            run_id = _run_id_of(parameters)
            variant = Path(_one(options, "--template-file")).stem
            # Tags on a stack are put on every resource of the stack
            stack_tags = dict(tag.split("=", 1) for tag in options.get("--tags", []))
            add_lab(
                world,
                run_id,
                variant,
                runtimes="DeployRuntimes=true" in parameters,
                tags=stack_tags,
                memory="DeployMemory=false" not in parameters,
            )
            if "DeployRuntimes=false" in parameters:
                world["runtimes"] = [
                    r
                    for r in world["runtimes"]
                    if not r["agentRuntimeName"].startswith(f"tc_aclab_{run_id}_")
                ]
            world["stacks"] = [s for s in world["stacks"] if s["StackName"] != name]
            world["stacks"].append(
                {
                    "StackName": name,
                    "StackId": _arn(
                        "cloudformation", f"stack/{name}/1a2b3c4d-0000-4000-8000-aaaabbbbcccc"
                    ),
                    "StackStatus": "CREATE_COMPLETE",
                    "Outputs": [{"OutputKey": "Variant", "OutputValue": variant}],
                    "Tags": tag_list(stack_tags),
                }
            )
            return None
        if operation == "delete-stack":
            if any(stack["StackName"] == name for stack in world["stacks"]):
                world["stacks"] = [s for s in world["stacks"] if s["StackName"] != name]
                remove_managed(world, name.rsplit("-", 1)[-1])
            return None
        if operation == "wait":
            return None

    if service == "bedrock-agentcore-control":
        if operation == "list-agent-runtimes":
            return {"agentRuntimes": world["runtimes"]}
        if operation == "get-agent-runtime":
            return _find(
                world, "runtimes", "agentRuntimeId", _one(options, "--agent-runtime-id"), op
            )
        if operation == "list-agent-runtime-endpoints":
            runtime = _find(
                world, "runtimes", "agentRuntimeId", _one(options, "--agent-runtime-id"), op
            )
            return {
                "runtimeEndpoints": [
                    {
                        "name": "DEFAULT",
                        "status": "READY",
                        "liveVersion": "1",
                        "agentRuntimeArn": runtime["agentRuntimeArn"],
                        "agentRuntimeEndpointArn": f"{runtime['agentRuntimeArn']}"
                        "/runtime-endpoint/DEFAULT",
                    }
                ]
            }
        if operation == "get-resource-policy":
            raise FailError("ResourceNotFoundException", op, "the resource has no policy")
        if operation in (
            "list-harnesses",
            "list-gateways",
            "list-browsers",
            "list-policy-engines",
            "list-oauth2-credential-providers",
            "list-api-key-credential-providers",
        ):
            key = {
                "list-harnesses": "harnesses",
                "list-gateways": "items",
                "list-browsers": "browserSummaries",
                "list-policy-engines": "policyEngines",
            }.get(operation, "credentialProviders")
            return {key: []}
        if operation == "delete-agent-runtime":
            runtime_id = _one(options, "--agent-runtime-id")
            _drop(world, "runtimes", "agentRuntimeId", runtime_id, op)
            return {"status": "DELETING"}
        if operation == "list-memories":
            return {"memories": world["memories"]}
        if operation == "get-memory":
            return {"memory": _find(world, "memories", "id", _one(options, "--memory-id"), op)}
        if operation == "delete-memory":
            _drop(world, "memories", "id", _one(options, "--memory-id"), op)
            return {"status": "DELETING"}
        if operation == "list-code-interpreters":
            return {"codeInterpreterSummaries": world["interpreters"]}
        if operation == "get-code-interpreter":
            return _find(
                world,
                "interpreters",
                "codeInterpreterId",
                _one(options, "--code-interpreter-id"),
                op,
            )
        if operation == "delete-code-interpreter":
            interpreter_id = _one(options, "--code-interpreter-id")
            _operator_may_touch_interpreter(world, "codeInterpreterId", interpreter_id, op)
            if world["sessions"].get(interpreter_id):
                raise FailError("ConflictException", op, "sessions are running")
            _drop(world, "interpreters", "codeInterpreterId", interpreter_id, op)
            return {"status": "DELETING"}
        if operation == "list-tags-for-resource":
            wanted = _one(options, "--resource-arn")
            if ":code-interpreter-custom/" in wanted:
                _operator_may_touch_interpreter(world, "codeInterpreterArn", wanted, op)
            for collection, key in (
                ("runtimes", "agentRuntimeArn"),
                ("memories", "arn"),
                ("interpreters", "codeInterpreterArn"),
            ):
                for item in world[collection]:
                    if item.get(key) == wanted:
                        return {"tags": item.get("tags", {})}
            raise FailError("ResourceNotFoundException", op, "no such resource")
        if operation == "list-workload-identities":
            return {"workloadIdentities": world["workload_identities"]}
        if operation == "delete-workload-identity":
            _drop(world, "workload_identities", "name", _one(options, "--name"), op)
            return {}

    if service == "bedrock-agentcore":
        interpreter_id = _one(options, "--code-interpreter-identifier")
        if operation in ("list-code-interpreter-sessions", "stop-code-interpreter-session"):
            _operator_may_touch_interpreter(world, "codeInterpreterId", interpreter_id, op)
        if operation == "list-code-interpreter-sessions":
            # One page, as the service answers; the CLI does not follow the token
            running = world["sessions"].get(interpreter_id, [])
            page = running[: world.get("session_page", 100)]
            answer: dict[str, Any] = {"items": [{"sessionId": s, "status": "READY"} for s in page]}
            if len(page) < len(running):
                answer["nextToken"] = "more"
            return answer
        if operation == "stop-code-interpreter-session":
            sessions = world["sessions"].get(interpreter_id, [])
            if _one(options, "--session-id") in sessions:
                sessions.remove(_one(options, "--session-id"))
            return {}
        if operation == "invoke-agent-runtime":
            runtime_arn = _one(options, "--agent-runtime-arn")
            runtime = _find(world, "runtimes", "agentRuntimeArn", runtime_arn, op)
            if len(_one(options, "--runtime-session-id")) < 33:
                raise FailError("ValidationException", op, "the session id is too short")
            if _one(options, "--cli-binary-format") != "raw-in-base64-out":
                raise FailError("ParamValidation", op, "the payload would be read as base64")
            name = runtime["agentRuntimeName"]
            run_id, agent = name[len("tc_aclab_") :].split("_", 1)
            proof_agent = load_proof_agent()
            api = FakeApi(world, run_id, agent, proof_agent)
            env = proof_agent.Environment(
                run_id, agent, _one(options, "--region"), memory_id=_memory_setting(world)
            )
            reply = proof_agent.answer_body(
                _one(options, "--payload").encode("utf-8"), env, api.client
            )
            Path(positional[0]).write_text(json.dumps(reply), encoding="utf-8")
            return {
                "statusCode": 200,
                "contentType": "application/json",
                "runtimeSessionId": _one(options, "--runtime-session-id"),
            }

    if pair == "iam get-account-authorization-details":
        boundary = f"arn:aws:iam::{ACCOUNT}:policy/{BOUNDARY_NAME}"
        return {
            "RoleDetailList": [
                {
                    "RoleName": role["RoleName"],
                    "Arn": role["Arn"],
                    "RoleId": "AROA" + "ROLEID" * 2 + "1234",
                    "Path": "/",
                    "AssumeRolePolicyDocument": {"Statement": []},
                    "RolePolicyList": [
                        {
                            "PolicyName": name,
                            "PolicyDocument": {
                                "Statement": [{"Resource": _arn("ecr", "repository/*")}]
                            },
                        }
                        for name in role["inline"]
                    ],
                    "AttachedManagedPolicies": [{"PolicyArn": arn} for arn in role["attached"]],
                    "PermissionsBoundary": {
                        "PermissionsBoundaryType": "Policy",
                        "PermissionsBoundaryArn": boundary,
                    },
                }
                for role in world["roles"]
            ],
            "Policies": [
                {
                    "PolicyName": name,
                    "Arn": f"arn:aws:iam::{ACCOUNT}:policy/{name}",
                    "DefaultVersionId": "v3",
                    "PolicyVersionList": [
                        {"Document": document, "VersionId": "v3", "IsDefaultVersion": True}
                    ],
                }
                for name, document in world["policies"].items()
            ],
        }

    if service == "iam":
        role_name = _one(options, "--role-name")
        if operation in ("get-policy", "get-policy-version"):
            policy_arn = _one(options, "--policy-arn")
            name = policy_arn.rsplit("/", 1)[-1]
            if policy_arn != f"arn:aws:iam::{ACCOUNT}:policy/{name}" or (
                name not in world["policies"]
            ):
                raise FailError("NoSuchEntity", op, f"Policy {policy_arn} was not found.")
            if operation == "get-policy":
                return {"Policy": {"PolicyName": name, "Arn": policy_arn, "DefaultVersionId": "v3"}}
            if _one(options, "--version-id") != "v3":
                raise FailError("NoSuchEntity", op, "no such version")
            return {
                "PolicyVersion": {
                    "Document": world["policies"][name],
                    "VersionId": "v3",
                    "IsDefaultVersion": True,
                }
            }
        if operation == "list-roles":
            listed = [
                {
                    "RoleName": r["RoleName"],
                    "Arn": r["Arn"],
                    "RoleId": "AROA" + "ROLEID" * 2 + "1234",
                }
                for r in world["roles"]
            ]
            if world.get("service_linked_role"):
                listed.append(
                    {
                        "RoleName": SERVICE_LINKED_ROLE,
                        "Path": f"/aws-service-role/{SERVICE_LINKED_ROLE_SERVICE}/",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/"
                        f"{SERVICE_LINKED_ROLE_SERVICE}/{SERVICE_LINKED_ROLE}",
                        "RoleId": "AROA" + "SLRSLR" * 2 + "1234",
                    }
                )
            return {"Roles": listed}
        role = _find(world, "roles", "RoleName", role_name, op, "NoSuchEntity")
        if operation == "get-role":
            return {
                "Role": {
                    "RoleName": role_name,
                    "Arn": role["Arn"],
                    "AssumeRolePolicyDocument": {"Statement": []},
                }
            }
        if operation == "list-role-tags":
            return {"Tags": tag_list(role.get("tags", {}))}
        if operation == "list-role-policies":
            return {"PolicyNames": role["inline"]}
        if operation == "get-role-policy":
            return {
                "RoleName": role_name,
                "PolicyName": _one(options, "--policy-name"),
                "PolicyDocument": {"Statement": [{"Resource": _arn("ecr", "repository/*")}]},
            }
        if operation == "list-attached-role-policies":
            return {"AttachedPolicies": [{"PolicyArn": arn} for arn in role["attached"]]}
        if operation == "delete-role-policy":
            role["inline"].remove(_one(options, "--policy-name"))
            return None
        if operation == "detach-role-policy":
            role["attached"].remove(_one(options, "--policy-arn"))
            return None
        if operation == "delete-role":
            if role["inline"] or role["attached"]:
                raise FailError("DeleteConflict", op, "the role still has policies")
            _drop(world, "roles", "RoleName", role_name, op, "NoSuchEntity")
            return None

    if service == "ecr":
        if operation == "describe-repositories":
            return {
                "repositories": [
                    {key: value for key, value in repository.items() if key != "tags"}
                    for repository in world["repositories"]
                ]
            }
        if operation == "list-tags-for-resource":
            wanted = _one(options, "--resource-arn")
            for repository in world["repositories"]:
                if repository.get("repositoryArn") == wanted:
                    return {"tags": tag_list(repository.get("tags", {}))}
            raise FailError("RepositoryNotFoundException", op, "no such repository")
        if operation == "delete-repository":
            if "--force" not in options:
                raise FailError("RepositoryNotEmptyException", op, "the repository holds images")
            _drop(
                world,
                "repositories",
                "repositoryName",
                _one(options, "--repository-name"),
                op,
                "RepositoryNotFoundException",
            )
            return {}
        if operation == "get-repository-policy":
            _find(
                world,
                "repositories",
                "repositoryName",
                _one(options, "--repository-name"),
                op,
                "RepositoryNotFoundException",
            )
            raise FailError("RepositoryPolicyNotFoundException", op, "no policy")
        if operation == "get-login-password":
            sys.stdout.write(ECR_PASSWORD + "\n")
            return None

    if service == "secretsmanager":
        secret_id = _one(options, "--secret-id")
        if operation == "list-secrets":
            return {"SecretList": world["secrets"]}
        secret = next((s for s in world["secrets"] if secret_id in (s["Name"], s["ARN"])), None)
        if secret is None:
            raise FailError("ResourceNotFoundException", op, "no such secret")
        if operation == "get-resource-policy":
            return {"ARN": secret["ARN"], "Name": secret["Name"]}
        if operation == "describe-secret":
            return {
                "Name": secret["Name"],
                "ARN": secret["ARN"],
                "Tags": secret.get("Tags", []),
                "VersionIdsToStages": {"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": ["AWSCURRENT"]},
            }
        if operation == "put-secret-value":
            world["secret_values"][secret["Name"]] = _one(options, "--secret-string")
            # A new version, which ListSecrets then lists by its id, a UUID
            digest = hashlib.sha256(secret["Name"].encode()).hexdigest()
            version = (
                f"{digest[:8]}-{digest[8:12]}-4{digest[13:16]}-8{digest[17:20]}-{digest[20:32]}"
            )
            secret["SecretVersionsToStages"] = {version: ["AWSCURRENT"]}
            return {"Name": secret["Name"], "VersionId": version}
        if operation == "delete-secret":
            if "--force-delete-without-recovery" not in options:
                secret["DeletedDate"] = "2026-11-21T00:00:00Z"
            else:
                world["secrets"] = [s for s in world["secrets"] if s["Name"] != secret["Name"]]
            return {}

    if service == "logs":
        if operation == "describe-log-groups":
            prefix = _one(options, "--log-group-name-prefix")
            return {
                "logGroups": [
                    g for g in world["log_groups"] if g["logGroupName"].startswith(prefix)
                ]
            }
        if operation == "delete-log-group":
            _drop(world, "log_groups", "logGroupName", _one(options, "--log-group-name"), op)
            return None

    # The lab has no bucket and no table
    if pair == "s3api list-buckets":
        return {"Buckets": [], "Owner": {"DisplayName": NOISE_ROLE, "ID": NOISE_HEX}}
    if pair == "dynamodb list-tables":
        return {"TableNames": []}

    if pair == "resourcegroupstaggingapi get-resources":
        # --tag-filters Key=K,Values=V ...: a resource is listed if it carries every one
        wanted_tags = {}
        for tag_filter in options.get("--tag-filters", []):
            key, _, value = tag_filter.partition(",Values=")
            wanted_tags[key.removeprefix("Key=")] = value
        candidates: list[tuple[str, dict[str, str]]] = []
        for entry in world["tagged"]:
            if isinstance(entry, str):
                # Short for a resource of run r1a
                candidates.append((entry, lab_tags("r1a")))
            else:
                candidates.append((entry["arn"], entry["tags"]))
        for collection, key in (
            ("runtimes", "agentRuntimeArn"),
            ("memories", "arn"),
            ("interpreters", "codeInterpreterArn"),
            ("repositories", "repositoryArn"),
            ("roles", "Arn"),
        ):
            candidates += [
                (item[key], item["tags"]) for item in world[collection] if "tags" in item
            ]
        candidates += [
            (secret["ARN"], {tag["Key"]: tag["Value"] for tag in secret["Tags"]})
            for secret in world["secrets"]
            if "Tags" in secret
        ]
        candidates += [
            (stack["StackId"], {tag["Key"]: tag["Value"] for tag in stack["Tags"]})
            for stack in world["stacks"]
            if "Tags" in stack
        ]
        if world.get("tagging_ignores_filters"):
            wanted_tags = {}  # a tagging API that answers with more than was asked for
        return {
            "ResourceTagMappingList": [
                {"ResourceARN": arn, "Tags": tag_list(tags)}
                for arn, tags in candidates
                if all(tags.get(key) == value for key, value in wanted_tags.items())
            ]
        }

    raise FailError("UnknownOperation", op, f"the stand-in does not know {pair}")


def _variable(arguments: list[str], name: str) -> str:
    for index, argument in enumerate(arguments):
        if argument == "-var" and arguments[index + 1].startswith(f"{name}="):
            return arguments[index + 1].split("=", 1)[1]
    return ""


def fake_terraform(arguments: list[str], world: dict[str, Any], cwd: Path) -> int:
    command = arguments[0]
    variant = (
        "fixed"
        if 'value       = "fixed"' in (cwd / "outputs.tf").read_text(encoding="utf-8")
        else "vulnerable"
    )
    run_id = _variable(arguments, "run_id")
    role = f"tc_aclab_{run_id}_shared_role"
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/{role}"
    if f"terraform {command}" in world["fail"]:
        sys.stdout.write("aws_iam_role.shared: Creating...\n")
        sys.stderr.write(
            f"Error: {world['fail'][f'terraform {command}']}\n\n"
            f"creating IAM Role ({role}): operation error IAM: CreateRole, https response error "
            "StatusCode: 403, RequestID: 0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9, api error "
            f"AccessDenied: {denial('iam:CreateRole', role_arn)}\n"
        )
        return 1
    if command == "init":
        sys.stdout.write(
            "Initializing provider plugins...\n- Installing hashicorp/aws v6.73.0...\n"
            "Terraform has been successfully initialized!\n"
        )
        return 0
    if command == "validate":
        sys.stdout.write("Success! The configuration is valid.\n")
        return 0
    if command == "plan":
        (cwd / "lab.tfplan").write_text("binary plan", encoding="utf-8")
        sys.stdout.write(
            "data.aws_caller_identity.current: Reading...\n"
            f"data.aws_caller_identity.current: Read complete after 0s [id={ACCOUNT}]\n"
            "  # aws_iam_role.shared will be created\n"
            '  + resource "aws_iam_role" "shared" {\n'
            "      + arn                = (known after apply)\n"
            "      + assume_role_policy = jsonencode(\n"
            f'            + "aws:SourceAccount" = "{ACCOUNT}"\n'
            f'            + "aws:SourceArn" = "arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:*"\n'
            f'      + name               = "{role}"\n'
            f"      # (caller {CALLER_ARN}, user id {CALLER_USER_ID}:{CALLER_SESSION})\n"
            f"Plan: 20 to add, 0 to change, 0 to destroy. ({variant})\n"
        )
        sys.stderr.write(f"Warning: provider credentials come from {NOISE_KEY_ID}\n")
        return 0
    if command == "show":
        plan = {
            "format_version": "1.2",
            "variables": {"aws_profile": {"value": "the-profile-name"}, "run_id": {"value": "r1a"}},
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "data.aws_caller_identity.current",
                                "values": {
                                    "account_id": ACCOUNT,
                                    "arn": CALLER_ARN,
                                    "user_id": f"{CALLER_USER_ID}:{CALLER_SESSION}",
                                },
                            }
                        ]
                    }
                }
            },
            "resource_changes": [
                {
                    "address": "aws_iam_role.shared",
                    "change": {
                        "after": {
                            "name": "tc_aclab_r1a_shared_role",
                            "assume_role_policy": json.dumps(
                                {
                                    "Statement": [
                                        {
                                            "Condition": {
                                                "StringEquals": {"aws:SourceAccount": ACCOUNT}
                                            }
                                        }
                                    ]
                                }
                            ),
                        }
                    },
                }
            ],
        }
        sys.stdout.write(json.dumps(plan))
        return 0
    if command == "apply":
        targeted = any(argument.startswith("-target=") for argument in arguments)
        add_lab(
            world,
            run_id,
            variant,
            runtimes=not targeted,
            only_repositories=targeted,
            tags=lab_tags(run_id, _variable(arguments, "expires_utc")),
        )
        world["terraform_managed"] = True
        role_arn = f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_{run_id}_interpreter_role"
        state = {
            "version": 4,
            "resources": [
                {"type": "aws_iam_role", "instances": [{"attributes": {"arn": role_arn}}]}
            ],
        }
        (cwd / "terraform.tfstate").write_text(json.dumps(state), encoding="utf-8")
        sys.stdout.write(
            "aws_ecr_repository.agent_a: Creating...\n"
            "aws_ecr_repository.agent_a: Creation complete after 1s "
            f"[id=tc_aclab_{run_id}_agent_a]\n"
            f"aws_iam_role.interpreter: Creation complete after 1s [id={role_arn}]\n"
            "Apply complete! Resources: 2 added, 0 changed, 0 destroyed.\n"
            f'registry = "{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"\n'
        )
        return 0
    if command == "destroy":
        remove_managed(world, run_id)
        world["terraform_managed"] = False
        sys.stdout.write(
            f"aws_iam_role.interpreter: Destroying... [id={role_arn}]\n"
            "Destroy complete! Resources: 20 destroyed.\n"
        )
        return 0
    sys.stderr.write(f"the stand-in does not know terraform {command}\n")
    return 2


def fake_docker(arguments: list[str], world: dict[str, Any], record: dict[str, Any]) -> int:
    command = arguments[0]
    if f"docker {command}" in world["fail"]:
        resource = _arn("ecr", "repository/tc_aclab_r1a_agent_a")
        sys.stdout.write(f"The push refers to repository [{arguments[-1]}]\n")
        sys.stderr.write("docker failed: denied: " + denial("ecr:PutImage", resource) + "\n")
        return 1
    if command == "build":
        tags = [arguments[n + 1] for n, word in enumerate(arguments) if word == "--tag"]
        # BuildKit writes its progress to standard error
        sys.stderr.write("#1 [internal] load build definition from Dockerfile\n")
        sys.stderr.write("#5 [2/4] RUN pip install --no-cache-dir -r /app/requirements.txt\n")
        sys.stderr.write("#7 exporting to image\n")
        for tag in tags:
            sys.stderr.write(f"#7 naming to {tag} done\n")
    if command == "login":
        password = sys.stdin.read().strip()
        record["password_from_stdin"] = password == ECR_PASSWORD
        sys.stdout.write("Login Succeeded\n")
    if command == "push":
        reference = arguments[1]
        repository, _, tag = reference.split("/", 1)[1].partition(":")
        world["images"][repository] = tag
        digest = hashlib.sha256(reference.encode("utf-8")).hexdigest()
        sys.stdout.write(f"The push refers to repository [{reference.rpartition(':')[0]}]\n")
        sys.stdout.write(f"{NOISE_LAYER}: Pushed\n")
        sys.stdout.write(f"{tag}: digest: sha256:{digest} size: 1234\n")
    return 0


def write_whole(path: Path, text: str) -> None:
    """Replace a file in one step.

    Two stand-ins can run at once: ``aws ecr get-login-password`` pipes into
    ``docker login``. One of them must never read a world the other has only
    half written.
    """
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _error_text(failure: FailError, world: dict[str, Any]) -> str:
    """An error of AWS as the AWS CLI writes it to standard error.

    The format is the CLI's: the variable ``AWS_CLI_ERROR_FORMAT`` first, then the
    profile's ``cli_error_format`` (here ``world["profile_cli_error_format"]``), then
    ``enhanced`` (awscli 2.34.63, clidriver.py ``_construct_cli_error_format_chain``).
    ``legacy`` and ``enhanced`` write the text of the error, which is all an error of the
    stand-in holds; the structured formats write its code and message as a document.
    """
    chosen = (
        os.environ.get("AWS_CLI_ERROR_FORMAT")
        or world.get("profile_cli_error_format")
        or "enhanced"
    ).lower()
    if chosen in ("json", "yaml", "text", "table"):
        return (
            "\n" + json.dumps({"Code": failure.code, "Message": failure.message}, indent=4) + "\n"
        )
    return (
        f"\nAn error occurred ({failure.code}) when calling the {failure.operation} "
        f"operation: {failure.message}\n"
    )


def main() -> int:
    tool, arguments = sys.argv[1], sys.argv[2:]
    state = Path(os.environ["FAKE_LAB_STATE"])
    world_path = state / "world.json"
    world = json.loads(world_path.read_text(encoding="utf-8"))
    record: dict[str, Any] = {
        "tool": tool,
        "argv": arguments,
        "environment": sorted(name for name in WATCHED_ENVIRONMENT if name in os.environ),
        "aws_variables": sorted(name for name in os.environ if name.startswith("AWS_")),
        "stdin_is_terminal": sys.stdin.isatty(),
        "cwd": os.getcwd(),
    }
    try:
        if tool == "aws" and arguments == ["--version"]:
            # As version 2 of the AWS CLI prints it, on standard output; it asks AWS nothing
            sys.stdout.write(f"aws-cli/{CLI_VERSION} Python/3.14.0 Darwin/25.6.0 source/arm64\n")
            return 0
        if tool == "aws":
            # A call for another Region sees that Region: the roles, and what was made there
            region = REGION
            if "--region" in arguments[:-1]:
                region = arguments[arguments.index("--region") + 1]
            home = {name: world[name] for name in REGIONAL}
            away = region != world["region"]
            if away:
                there = world["elsewhere"].setdefault(region, {name: [] for name in REGIONAL})
                world.update(there)
            try:
                answer = fake_aws(arguments, world, state)
            except CliFailError as failure:
                sys.stderr.write(failure.text)
                record["failed"] = "cli"
                return 255
            except FailError as failure:
                sys.stderr.write(_error_text(failure, world))
                record["failed"] = failure.code
                return 254
            finally:
                if away:
                    if any(world[name] for name in REGIONAL):
                        world["elsewhere"][region] = {name: world[name] for name in REGIONAL}
                    else:
                        world["elsewhere"].pop(region, None)
                    world.update(home)
            if answer is not None:
                sys.stdout.write(json.dumps(answer))
            return 0
        if tool == "terraform":
            return fake_terraform(arguments, world, Path.cwd())
        if tool == "docker":
            return fake_docker(arguments, world, record)
        return 96
    finally:
        write_whole(world_path, json.dumps(world))
        with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
