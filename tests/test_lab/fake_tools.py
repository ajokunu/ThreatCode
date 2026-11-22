"""Stand-ins for ``aws``, ``terraform`` and ``docker``, used by the tests of the lab kit.

The tests put launchers with those three names first on PATH. A launcher
starts this file with the tool's name and says where the state directory is.
Nothing here talks to anything outside that directory:

- every call is appended to ``calls.jsonl`` with its arguments and with the
  names of the environment variables it could see, so a test can show that a
  script made no call at all, or that no credential reached a child process;
- ``world.json`` is a made-up account. Read operations answer from it and
  delete operations remove from it, so an inventory after a teardown sees what
  the teardown did;
- ``aws cloudformation deploy`` and ``terraform apply`` put the lab's resources
  into the world, as the vulnerable or the fixed stack;
- ``aws bedrock-agentcore invoke-agent-runtime`` runs the real proof agent
  (``lab/agentcore/agent/proof_agent.py``) against a made-up AWS API that
  allows what the roles of the deployed stack allow. A proof driver is thereby
  tested end to end with the agent it will prompt.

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

PROJECT = "threatcode-agentcore-lab"
LAB_DIR = Path(__file__).resolve().parents[2] / "lab" / "agentcore"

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
        "open_in_fixed": [],
        "closed_in_vulnerable": [],
        "terraform_managed": False,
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
) -> None:
    """Put the resources of one lab stack into the world, replacing those of the same names."""
    prefix = f"tc_aclab_{run_id}_"

    def put(collection: str, key: str, item: dict[str, Any]) -> None:
        world[collection] = [old for old in world[collection] if old.get(key) != item[key]]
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
    for letter in "ab":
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
    """What deleting the stack or destroying the state removes: everything but the log groups
    and the code interpreter a proof created."""
    prefix = f"tc_aclab_{run_id}_"
    for collection, key in (
        ("runtimes", "agentRuntimeName"),
        ("memories", "id"),
        ("repositories", "repositoryName"),
        ("secrets", "Name"),
        ("roles", "RoleName"),
    ):
        world[collection] = [item for item in world[collection] if not item[key].startswith(prefix)]
    world["interpreters"] = [
        item for item in world["interpreters"] if item["name"] != f"{prefix}interpreter"
    ]


def variant_of(world: dict[str, Any], run_id: str) -> str:
    names = {role["RoleName"] for role in world["roles"]}
    return "vulnerable" if f"tc_aclab_{run_id}_shared_role" in names else "fixed"


# ---------------------------------------------------------------------------
# A made-up AWS API for the proof agent, with the IAM of the deployed stack
# ---------------------------------------------------------------------------


class DeniedError(Exception):
    def __init__(self, role_arn: str, action: str) -> None:
        super().__init__(action)
        self.response = {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": f"User: {role_arn} is not authorized to perform: {action} on "
                f"resource: arn:aws:example:{REGION}:{ACCOUNT}:thing because no identity-based "
                "policy allows it",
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
        env = self.proof_agent.Environment(self.run_id, target, REGION)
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


class FailError(Exception):
    def __init__(self, code: str, operation: str, message: str = "it failed") -> None:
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
        if operation == "deploy":
            parameters = options["--parameter-overrides"]
            run_id = _run_id_of(parameters)
            variant = Path(_one(options, "--template-file")).stem
            add_lab(world, run_id, variant, runtimes="DeployRuntimes=true" in parameters)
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
            return {"runtimeEndpoints": [{"name": "DEFAULT", "status": "READY"}]}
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
            if world["sessions"].get(interpreter_id):
                raise FailError("ConflictException", op, "sessions are running")
            _drop(world, "interpreters", "codeInterpreterId", interpreter_id, op)
            return {"status": "DELETING"}
        if operation == "list-tags-for-resource":
            return {"tags": {"Project": PROJECT, "RunId": "from-the-stand-in"}}
        if operation == "list-workload-identities":
            return {"workloadIdentities": world["workload_identities"]}
        if operation == "delete-workload-identity":
            _drop(world, "workload_identities", "name", _one(options, "--name"), op)
            return {}

    if service == "bedrock-agentcore":
        interpreter_id = _one(options, "--code-interpreter-identifier")
        if operation == "list-code-interpreter-sessions":
            return {
                "items": [
                    {"sessionId": s, "status": "READY"}
                    for s in world["sessions"].get(interpreter_id, [])
                ]
            }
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
            env = proof_agent.Environment(run_id, agent, _one(options, "--region"))
            reply = proof_agent.answer_body(
                _one(options, "--payload").encode("utf-8"), env, api.client
            )
            Path(positional[0]).write_text(json.dumps(reply), encoding="utf-8")
            return {
                "statusCode": 200,
                "contentType": "application/json",
                "runtimeSessionId": _one(options, "--runtime-session-id"),
            }

    if service == "iam":
        role_name = _one(options, "--role-name")
        if operation == "list-roles":
            return {
                "Roles": [
                    {
                        "RoleName": r["RoleName"],
                        "Arn": r["Arn"],
                        "RoleId": "AROA" + "ROLEID" * 2 + "1234",
                    }
                    for r in world["roles"]
                ]
            }
        role = _find(world, "roles", "RoleName", role_name, op, "NoSuchEntity")
        if operation == "get-role":
            return {
                "Role": {
                    "RoleName": role_name,
                    "Arn": role["Arn"],
                    "AssumeRolePolicyDocument": {"Statement": []},
                }
            }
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
            return {"repositories": world["repositories"]}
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
        if operation == "describe-secret":
            return {
                "Name": secret["Name"],
                "ARN": secret["ARN"],
                "VersionIdsToStages": {"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": ["AWSCURRENT"]},
            }
        if operation == "put-secret-value":
            world["secret_values"][secret["Name"]] = _one(options, "--secret-string")
            return {"Name": secret["Name"]}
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

    if pair == "resourcegroupstaggingapi get-resources":
        return {"ResourceTagMappingList": [{"ResourceARN": arn} for arn in world["tagged"]]}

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
    if f"terraform {command}" in world["fail"]:
        sys.stderr.write(f"Error: {world['fail'][f'terraform {command}']}\n")
        return 1
    if command in ("init", "validate"):
        return 0
    if command == "plan":
        (cwd / "lab.tfplan").write_text("binary plan", encoding="utf-8")
        sys.stdout.write(f"Plan: 20 to add, 0 to change, 0 to destroy. ({variant})\n")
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
        add_lab(world, run_id, variant, runtimes=not targeted, only_repositories=targeted)
        world["terraform_managed"] = True
        role_arn = f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_{run_id}_interpreter_role"
        state = {
            "version": 4,
            "resources": [
                {"type": "aws_iam_role", "instances": [{"attributes": {"arn": role_arn}}]}
            ],
        }
        (cwd / "terraform.tfstate").write_text(json.dumps(state), encoding="utf-8")
        return 0
    if command == "destroy":
        remove_managed(world, run_id)
        world["terraform_managed"] = False
        return 0
    sys.stderr.write(f"the stand-in does not know terraform {command}\n")
    return 2


def fake_docker(arguments: list[str], world: dict[str, Any], record: dict[str, Any]) -> int:
    command = arguments[0]
    if f"docker {command}" in world["fail"]:
        sys.stderr.write("docker failed\n")
        return 1
    if command == "login":
        password = sys.stdin.read().strip()
        record["password_from_stdin"] = password == ECR_PASSWORD
    if command == "push":
        reference = arguments[1]
        repository, _, tag = reference.split("/", 1)[1].partition(":")
        world["images"][repository] = tag
    return 0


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
        if tool == "aws":
            try:
                answer = fake_aws(arguments, world, state)
            except FailError as failure:
                sys.stderr.write(
                    f"\nAn error occurred ({failure.code}) when calling the {failure.operation} "
                    f"operation: {failure.message}\n"
                )
                record["failed"] = failure.code
                return 254
            if answer is not None:
                sys.stdout.write(json.dumps(answer))
            return 0
        if tool == "terraform":
            return fake_terraform(arguments, world, Path.cwd())
        if tool == "docker":
            return fake_docker(arguments, world, record)
        return 96
    finally:
        world_path.write_text(json.dumps(world), encoding="utf-8")
        with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
