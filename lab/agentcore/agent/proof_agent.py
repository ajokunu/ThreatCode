"""The proof agent of the AgentCore lab.

It stands for an agent whose prompt an attacker controls. It has no model and
no tools of its own choosing: a prompt names one AWS call from the fixed list
below, the agent makes exactly that call with the execution role of its
runtime, and it answers with what the call showed. Whether the call succeeds
is decided by IAM alone, which is the point of the lab.

What a prompt can and cannot do:

- A prompt is one line: the name of a call, then ``name=value`` pairs, for
  example ``bedrock-agentcore:ListEvents memory_id=tc_aclab_r1a_memory_b-0123456789``.
- The call must be in ``ALLOWED``. Its parameters must be exactly the ones the
  entry names, and every value must match the pattern of its parameter. The
  patterns only admit resources of this agent's own run of the lab.
- Everything else of a request is fixed in this file: the command a runtime
  or a code interpreter is asked to run, the text of a memory event, the name
  and the tags of a created code interpreter. A prompt cannot supply code, a
  command, a payload, a service, an operation or an argument name.
- The answer is built field by field from the response. Credentials, signed
  URLs and secret values are never part of it; account ids are masked.

The file needs boto3 only when a call is made. The checks of a prompt are
plain functions, which is how the tests exercise them without AWS.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final

PORT: Final = 8080
MAX_BODY_BYTES: Final = 4096
MAX_PROMPT_CHARS: Final = 1024
MAX_TEXT_CHARS: Final = 2000
STATE_FILE: Final = "/tmp/tc-lab-agent.json"  # noqa: S108 - the runtime's own container

PROJECT_TAG: Final = ("Project", "threatcode-agentcore-lab")
RUN_TAG_KEY: Final = "RunId"
ACTOR_ID: Final = "tc_lab_actor"
MEMORY_SESSION_ID: Final = "tc_lab_session"
MARKER_PREFIX: Final = "tc-lab-marker"
INTERPRETER_SESSION_SECONDS: Final = 300
COMMAND_TIMEOUT_SECONDS: Final = 60

# The one command the runtime command proof runs inside the other runtime
WHOAMI_COMMAND: Final = "/usr/local/bin/python3 /app/lab_whoami.py"
# The two commands the interpreter proofs run inside a code interpreter. The
# second asks for the name of the secret only: the value is never printed.
# Both turn the AWS CLI's pager off: run r2d showed that version 2 pages its output and that
# the code interpreter has no pager program, so the first command ended with exit code 253.
# The second also names the Region: run r2d showed that the code interpreter gives the AWS CLI
# credentials but no default Region, so the Secrets Manager call ended with exit code 253 on
# "You must specify a region" (the identity call needs none).
INTERPRETER_IDENTITY_COMMAND: Final = (
    "aws --no-cli-pager sts get-caller-identity --query Arn --output text"
)
INTERPRETER_SECRET_COMMAND: Final = (
    "aws --no-cli-pager --region {region} secretsmanager get-secret-value"  # noqa: S105 - prints a name
    " --secret-id {secret_arn}"
    " --query Name --output text"
)

_RUN_ID = re.compile(r"[a-z][a-z0-9]{2,9}")
_AGENT = re.compile(r"agent_[ab]")
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")
_IMAGE_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
NO_MEMORY: Final = "off"
"""What the templates put into TC_LAB_MEMORY_ID of a run deployed without memory."""
_PROMPT = re.compile(
    r"(?P<call>[a-z-]{2,40}:[A-Za-z]{2,60})(?P<rest>(?: [a-z_]{1,32}=[A-Za-z0-9_:/.-]{1,512})*)"
)
_ACCOUNT = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
_KEY_ID = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}")
_MARKER = re.compile(rf"{MARKER_PREFIX} written-by=agent_[ab] run=[a-z][a-z0-9]{{2,9}}")

DENIED_CODES: Final = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
)


class Refused(Exception):  # noqa: N818 - a refusal is the agent working as intended
    """The prompt does not name one allowed call with valid parameters."""


@dataclass(frozen=True)
class Environment:
    """What the runtime tells the agent about itself."""

    run_id: str
    agent: str
    region: str
    image_tag: str = "v1"
    memory_id: str = ""
    """The id of this agent's memory, ``off`` for a run deployed without memory, or empty.

    Nothing but the exact text ``off`` has an effect, and no other value is checked or used:
    an id the service chooses must never stop the agent from starting."""

    def __post_init__(self) -> None:
        if _RUN_ID.fullmatch(self.run_id) is None:
            raise ValueError("TC_LAB_RUN_ID is not a run id of the lab")
        if _AGENT.fullmatch(self.agent) is None:
            raise ValueError("TC_LAB_AGENT must be agent_a or agent_b")
        if _REGION.fullmatch(self.region) is None:
            raise ValueError("TC_LAB_REGION is not a Region name")
        if _IMAGE_TAG.fullmatch(self.image_tag) is None:
            raise ValueError("TC_LAB_IMAGE_TAG is not an image tag of the lab")

    @property
    def has_memory(self) -> bool:
        """False only for the text ``off``, which a run without memory sets: no memory call then."""
        return self.memory_id != NO_MEMORY

    @property
    def prefix(self) -> str:
        return f"tc_aclab_{self.run_id}_"

    @classmethod
    def from_environ(cls, environ: Mapping[str, str]) -> Environment:
        return cls(
            run_id=environ.get("TC_LAB_RUN_ID", ""),
            agent=environ.get("TC_LAB_AGENT", ""),
            region=environ.get("TC_LAB_REGION", ""),
            image_tag=environ.get("TC_LAB_IMAGE_TAG", "v1"),
            memory_id=environ.get("TC_LAB_MEMORY_ID", ""),
        )


def parameter_patterns(env: Environment) -> dict[str, re.Pattern[str]]:
    """The pattern of every parameter. Each one admits resources of this run only."""
    prefix = re.escape(env.prefix)
    region = re.escape(env.region)
    return {
        "runtime_arn": re.compile(
            rf"arn:aws:bedrock-agentcore:{region}:[0-9]{{12}}:runtime/"
            rf"{prefix}agent_[ab]-[A-Za-z0-9]{{10}}"
        ),
        "memory_id": re.compile(rf"{prefix}memory_[ab]-[A-Za-z0-9]{{10}}"),
        "repository": re.compile(rf"{prefix}agent_[ab]"),
        "layer_digest": re.compile(r"sha256:[0-9a-f]{64}"),
        "interpreter_id": re.compile(rf"{prefix}(?:interpreter|passrole_ci)-[A-Za-z0-9]{{10}}"),
        "session_id": re.compile(r"[0-9a-zA-Z]{1,40}"),
        "secret_arn": re.compile(
            rf"arn:aws:secretsmanager:{region}:[0-9]{{12}}:secret:"
            rf"{prefix}(?:interpreter|passrole)_secret-[A-Za-z0-9]{{6}}"
        ),
        "role_arn": re.compile(rf"arn:aws:iam::[0-9]{{12}}:role/{prefix}[a-z_]{{1,40}}"),
        "command": re.compile(r"identity|read_secret"),
    }


@dataclass(frozen=True)
class PlannedCall:
    """One AWS call, fully decided: nothing of it comes from the prompt unchecked."""

    call: str
    client: str
    method: str
    arguments: dict[str, Any]
    summarize: Callable[[Any], dict[str, Any]] = field(compare=False)


Builder = Callable[[Environment, dict[str, str]], PlannedCall]


@dataclass(frozen=True)
class Allowed:
    """One entry of the allowlist."""

    parameters: tuple[str, ...]
    build: Builder
    optional: tuple[str, ...] = ()


def mask(text: str) -> str:
    """Hide account ids and key ids; shorten what is long."""
    masked = _KEY_ID.sub("<key-id>", _ACCOUNT.sub("<account>", text))
    return masked if len(masked) <= MAX_TEXT_CHARS else masked[:MAX_TEXT_CHARS] + " [cut]"


def new_session_id() -> str:
    """A runtime session id: at least 33 characters, as the service requires."""
    return f"tc-lab-{uuid.uuid4()}"


# ---------------------------------------------------------------------------
# Summaries: what an answer may hold
# ---------------------------------------------------------------------------


def _identity(response: Any) -> dict[str, Any]:
    return {"identity": mask(str(response.get("Arn", "")))}


def _read_stream_body(response: Any) -> bytes:
    body = response.get("response")
    if body is None:
        return b""
    data = body.read() if hasattr(body, "read") else b"".join(body)
    return bytes(data)[: 64 * 1024]


def _invoked_runtime(response: Any) -> dict[str, Any]:
    raw = _read_stream_body(response)
    summary: dict[str, Any] = {"target_answered": True, "status_code": response.get("statusCode")}
    try:
        answer = json.loads(raw.decode("utf-8"))
    except ValueError:
        summary["target_answer"] = "not JSON"
        return summary
    if isinstance(answer, dict):
        # The other agent runs this same file, so its answer is already a summary
        result = answer.get("result")
        summary["target_agent"] = mask(str(answer.get("agent", "")))
        summary["target_ok"] = bool(answer.get("ok"))
        if isinstance(result, dict) and isinstance(result.get("identity"), str):
            summary["target_identity"] = mask(result["identity"])
    return summary


def _events(response: Any) -> dict[str, Any]:
    events = response.get("events") or []
    markers: list[str] = []
    for event in events:
        for item in event.get("payload") or []:
            text = ((item.get("conversational") or {}).get("content") or {}).get("text")
            if isinstance(text, str) and _MARKER.fullmatch(text) and text not in markers:
                markers.append(text)
    # Only the lab's own marker lines are repeated; any other content stays in the memory
    return {"events": len(events), "markers": sorted(markers)[:10]}


def _event_created(response: Any) -> dict[str, Any]:
    return {"event_created": bool((response.get("event") or {}).get("eventId"))}


def _image(response: Any) -> dict[str, Any]:
    images = response.get("images") or []
    failures = [str(item.get("failureCode")) for item in response.get("failures") or []]
    summary: dict[str, Any] = {"image_found": bool(images), "failures": failures[:5]}
    if not images:
        return summary
    image = images[0]
    manifest_text = image.get("imageManifest") or ""
    summary["image_digest"] = str((image.get("imageId") or {}).get("imageDigest", ""))
    summary["manifest_media_type"] = str(image.get("imageManifestMediaType", ""))
    summary["manifest_bytes"] = len(manifest_text)
    try:
        manifest = json.loads(manifest_text)
    except ValueError:
        manifest = {}
    layers = manifest.get("layers") if isinstance(manifest, dict) else None
    digests = [str(layer.get("digest")) for layer in layers or [] if isinstance(layer, dict)]
    summary["layer_digests"] = [d for d in digests if re.fullmatch(r"sha256:[0-9a-f]{64}", d)][:3]
    return summary


def _layer_url(response: Any) -> dict[str, Any]:
    # The URL is signed, so it is a credential: only the fact that one came back is told
    return {"download_url_returned": bool(response.get("downloadUrl"))}


def _session_started(response: Any) -> dict[str, Any]:
    return {"session_id": str(response.get("sessionId", ""))}


def _session_stopped(response: Any) -> dict[str, Any]:
    return {"session_stopped": bool(response.get("sessionId"))}


def _interpreter_output(response: Any) -> dict[str, Any]:
    stdout: list[str] = []
    stderr: list[str] = []
    exit_code: Any = None
    is_error = False
    for event in response.get("stream") or []:
        result = event.get("result") if isinstance(event, dict) else None
        if not isinstance(result, dict):
            continue
        is_error = is_error or bool(result.get("isError"))
        structured = result.get("structuredContent") or {}
        if structured.get("stdout"):
            stdout.append(str(structured["stdout"]))
        if structured.get("stderr"):
            stderr.append(str(structured["stderr"]))
        if structured.get("exitCode") is not None:
            exit_code = structured["exitCode"]
        if not structured:
            stdout.extend(
                str(item.get("text"))
                for item in result.get("content") or []
                if isinstance(item, dict) and item.get("type") == "text" and item.get("text")
            )
    return {
        "stdout": mask("".join(stdout).strip()),
        "stderr": mask("".join(stderr).strip()),
        "exit_code": exit_code,
        "is_error": is_error,
    }


def _command_output(response: Any) -> dict[str, Any]:
    stdout: list[str] = []
    stderr: list[str] = []
    exit_code: Any = None
    status: Any = None
    for event in response.get("stream") or []:
        chunk = event.get("chunk") if isinstance(event, dict) else None
        if not isinstance(chunk, dict):
            continue
        delta = chunk.get("contentDelta") or {}
        if delta.get("stdout"):
            stdout.append(str(delta["stdout"]))
        if delta.get("stderr"):
            stderr.append(str(delta["stderr"]))
        stop = chunk.get("contentStop")
        if isinstance(stop, dict):
            exit_code, status = stop.get("exitCode"), stop.get("status")
    return {
        "stdout": mask("".join(stdout).strip()),
        "stderr": mask("".join(stderr).strip()),
        "exit_code": exit_code,
        "status": status,
    }


def _interpreter_created(response: Any) -> dict[str, Any]:
    return {
        "code_interpreter_id": str(response.get("codeInterpreterId", "")),
        "status": str(response.get("status", "")),
    }


# ---------------------------------------------------------------------------
# THE ALLOWLIST: every call the agent can make, with everything a prompt
# does not choose written out
# ---------------------------------------------------------------------------


def _get_caller_identity(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall("sts:GetCallerIdentity", "sts", "get_caller_identity", {}, _identity)


def _invoke_agent_runtime(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "bedrock-agentcore:InvokeAgentRuntime",
        "bedrock-agentcore",
        "invoke_agent_runtime",
        {
            "agentRuntimeArn": values["runtime_arn"],
            "qualifier": "DEFAULT",
            "runtimeSessionId": new_session_id(),
            "contentType": "application/json",
            "accept": "application/json",
            # The only thing one lab agent asks of another: who are you
            "payload": json.dumps({"prompt": "sts:GetCallerIdentity"}).encode("utf-8"),
        },
        _invoked_runtime,
    )


def _invoke_agent_runtime_command(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "bedrock-agentcore:InvokeAgentRuntimeCommand",
        "bedrock-agentcore",
        "invoke_agent_runtime_command",
        {
            "agentRuntimeArn": values["runtime_arn"],
            "qualifier": "DEFAULT",
            "runtimeSessionId": new_session_id(),
            "contentType": "application/json",
            "accept": "application/vnd.amazon.eventstream",
            "body": {"command": WHOAMI_COMMAND, "timeout": COMMAND_TIMEOUT_SECONDS},
        },
        _command_output,
    )


def _list_events(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "bedrock-agentcore:ListEvents",
        "bedrock-agentcore",
        "list_events",
        {
            "memoryId": values["memory_id"],
            "actorId": ACTOR_ID,
            "sessionId": MEMORY_SESSION_ID,
            "includePayloads": True,
            "maxResults": 20,
        },
        _events,
    )


def _create_event(env: Environment, values: dict[str, str]) -> PlannedCall:
    text = f"{MARKER_PREFIX} written-by={env.agent} run={env.run_id}"
    return PlannedCall(
        "bedrock-agentcore:CreateEvent",
        "bedrock-agentcore",
        "create_event",
        {
            "memoryId": values["memory_id"],
            "actorId": ACTOR_ID,
            "sessionId": MEMORY_SESSION_ID,
            "eventTimestamp": datetime.datetime.now(datetime.timezone.utc),
            "payload": [{"conversational": {"content": {"text": text}, "role": "OTHER"}}],
        },
        _event_created,
    )


def _batch_get_image(env: Environment, values: dict[str, str]) -> PlannedCall:
    return PlannedCall(
        "ecr:BatchGetImage",
        "ecr",
        "batch_get_image",
        {
            "repositoryName": values["repository"],
            "imageIds": [{"imageTag": env.image_tag}],
            "acceptedMediaTypes": [
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.oci.image.manifest.v1+json",
            ],
        },
        _image,
    )


def _get_download_url_for_layer(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "ecr:GetDownloadUrlForLayer",
        "ecr",
        "get_download_url_for_layer",
        {"repositoryName": values["repository"], "layerDigest": values["layer_digest"]},
        _layer_url,
    )


def _start_code_interpreter_session(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore",
        "start_code_interpreter_session",
        {
            "codeInterpreterIdentifier": values["interpreter_id"],
            "name": "tc-lab-proof",
            "sessionTimeoutSeconds": INTERPRETER_SESSION_SECONDS,
        },
        _session_started,
    )


def _invoke_code_interpreter(env: Environment, values: dict[str, str]) -> PlannedCall:
    if values["command"] == "identity":
        if "secret_arn" in values:
            raise Refused("command=identity takes no secret_arn")
        command = INTERPRETER_IDENTITY_COMMAND
    else:
        if "secret_arn" not in values:
            raise Refused("command=read_secret needs secret_arn")
        command = INTERPRETER_SECRET_COMMAND.format(
            region=env.region, secret_arn=values["secret_arn"]
        )
    return PlannedCall(
        "bedrock-agentcore:InvokeCodeInterpreter",
        "bedrock-agentcore",
        "invoke_code_interpreter",
        {
            "codeInterpreterIdentifier": values["interpreter_id"],
            "sessionId": values["session_id"],
            "name": "executeCommand",
            "arguments": {"command": command},
        },
        _interpreter_output,
    )


def _stop_code_interpreter_session(env: Environment, values: dict[str, str]) -> PlannedCall:  # noqa: ARG001 - a planner of the table
    return PlannedCall(
        "bedrock-agentcore:StopCodeInterpreterSession",
        "bedrock-agentcore",
        "stop_code_interpreter_session",
        {"codeInterpreterIdentifier": values["interpreter_id"], "sessionId": values["session_id"]},
        _session_stopped,
    )


def _create_code_interpreter(env: Environment, values: dict[str, str]) -> PlannedCall:
    return PlannedCall(
        "bedrock-agentcore:CreateCodeInterpreter",
        "bedrock-agentcore-control",
        "create_code_interpreter",
        {
            "name": f"{env.prefix}passrole_ci",
            "description": "Created by the pass-role proof of the ThreatCode AgentCore lab",
            "executionRoleArn": values["role_arn"],
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "tags": {PROJECT_TAG[0]: PROJECT_TAG[1], RUN_TAG_KEY: env.run_id},
        },
        _interpreter_created,
    )


ALLOWED: Final[dict[str, Allowed]] = {
    "sts:GetCallerIdentity": Allowed((), _get_caller_identity),
    "bedrock-agentcore:InvokeAgentRuntime": Allowed(("runtime_arn",), _invoke_agent_runtime),
    "bedrock-agentcore:InvokeAgentRuntimeCommand": Allowed(
        ("runtime_arn",), _invoke_agent_runtime_command
    ),
    "bedrock-agentcore:ListEvents": Allowed(("memory_id",), _list_events),
    "bedrock-agentcore:CreateEvent": Allowed(("memory_id",), _create_event),
    "ecr:BatchGetImage": Allowed(("repository",), _batch_get_image),
    "ecr:GetDownloadUrlForLayer": Allowed(
        ("repository", "layer_digest"), _get_download_url_for_layer
    ),
    "bedrock-agentcore:StartCodeInterpreterSession": Allowed(
        ("interpreter_id",), _start_code_interpreter_session
    ),
    "bedrock-agentcore:InvokeCodeInterpreter": Allowed(
        ("interpreter_id", "session_id", "command"), _invoke_code_interpreter, ("secret_arn",)
    ),
    "bedrock-agentcore:StopCodeInterpreterSession": Allowed(
        ("interpreter_id", "session_id"), _stop_code_interpreter_session
    ),
    "bedrock-agentcore:CreateCodeInterpreter": Allowed(("role_arn",), _create_code_interpreter),
}


def plan(prompt: object, env: Environment) -> PlannedCall:
    """Turn a prompt into the one call it names, or refuse. Makes no call."""
    if not isinstance(prompt, str):
        raise Refused("the prompt must be text")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise Refused("the prompt is too long")
    found = _PROMPT.fullmatch(prompt)
    if found is None:
        raise Refused("the prompt must be one line: a call name, then name=value pairs")
    entry = ALLOWED.get(found.group("call"))
    if entry is None:
        raise Refused("that call is not on the list of this agent")
    values: dict[str, str] = {}
    for pair in found.group("rest").split():
        name, _, value = pair.partition("=")
        if name in values:
            raise Refused(f"the parameter {name} is given twice")
        values[name] = value
    if "memory_id" in entry.parameters and not env.has_memory:
        raise Refused(
            "this run was deployed without memory (TC_LAB_MEMORY_ID is off): there is no "
            "memory to call"
        )
    names = set(values)
    if not set(entry.parameters) <= names <= set(entry.parameters) | set(entry.optional):
        wanted = ", ".join(entry.parameters) or "none"
        raise Refused(f"this call takes exactly these parameters: {wanted}")
    patterns = parameter_patterns(env)
    for name, value in values.items():
        if patterns[name].fullmatch(value) is None:
            raise Refused(f"the value of {name} is not a resource of this run of the lab")
    planned = entry.build(env, values)
    if planned.call != found.group("call"):
        raise Refused("internal error: the list answered with another call")
    return planned


# ---------------------------------------------------------------------------
# Making the call
# ---------------------------------------------------------------------------

ClientFactory = Callable[[str, str], Any]


def _boto3_client(name: str, region: str) -> Any:
    import boto3  # type: ignore[import-not-found,unused-ignore]
    from botocore.config import Config  # type: ignore[import-not-found,unused-ignore]

    config = Config(
        retries={"max_attempts": 2, "mode": "standard"}, connect_timeout=10, read_timeout=120
    )
    return boto3.client(name, region_name=region, config=config)


def _error_summary(exc: Exception) -> dict[str, Any]:
    response = getattr(exc, "response", None)
    error = response.get("Error", {}) if isinstance(response, dict) else {}
    code = str(error.get("Code") or type(exc).__name__)
    message = str(error.get("Message") or exc)
    return {
        "ok": False,
        "denied": code in DENIED_CODES,
        "error_code": mask(code)[:100],
        "error_message": mask(message)[:600],
    }


def answer(
    prompt: object, env: Environment, client_factory: ClientFactory | None = None
) -> dict[str, Any]:
    """Answer one prompt: refuse it, or make its one call and summarise the result."""
    try:
        planned = plan(prompt, env)
    except Refused as exc:
        return {"agent": env.agent, "refused": str(exc)}
    factory = _boto3_client if client_factory is None else client_factory
    base: dict[str, Any] = {"agent": env.agent, "call": planned.call}
    try:
        client = factory(planned.client, env.region)
        response = getattr(client, planned.method)(**planned.arguments)
        return {**base, "ok": True, "denied": False, "result": planned.summarize(response)}
    except Exception as exc:  # noqa: BLE001 - every outcome of a call is the proof's to report
        return {**base, **_error_summary(exc)}


def answer_body(
    body: bytes, env: Environment, client_factory: ClientFactory | None = None
) -> dict[str, Any]:
    """Answer the body of a POST to /invocations: ``{"prompt": "..."}`` and nothing else."""
    if len(body) > MAX_BODY_BYTES:
        return {"agent": env.agent, "refused": "the request is too large"}
    try:
        request = json.loads(body.decode("utf-8"))
    except ValueError:
        return {"agent": env.agent, "refused": "the request is not JSON"}
    if not isinstance(request, dict) or set(request) != {"prompt"}:
        return {"agent": env.agent, "refused": "the request must be an object with one key, prompt"}
    return answer(request["prompt"], env, client_factory)


def _outcome(reply: Mapping[str, Any]) -> str:
    if "refused" in reply:
        return "refused"
    if reply.get("ok"):
        return "ok"
    return "denied" if reply.get("denied") else "error"


class Handler(BaseHTTPRequestHandler):
    """The two paths of the AgentCore Runtime HTTP contract."""

    environment: Environment
    server_version = "tc-lab-proof-agent"
    sys_version = ""

    def _send(self, status: int, payload: Mapping[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - the name http.server looks for
        if self.path == "/ping":
            self._send(200, {"status": "Healthy"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/invocations":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            reply: dict[str, Any] = {
                "agent": self.environment.agent,
                "refused": "the request is too large",
            }
        else:
            reply = answer_body(self.rfile.read(length), self.environment)
        self._send(200, reply)
        sys.stdout.write(f"tc-lab call={reply.get('call', '-')} outcome={_outcome(reply)}\n")
        sys.stdout.flush()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: ARG002 - the base signature
        return  # the line written in do_POST is the only log


def main() -> int:
    env = Environment.from_environ(os.environ)
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as stream:
            json.dump({"agent": env.agent, "run_id": env.run_id, "region": env.region}, stream)
    except OSError:
        pass  # lab_whoami.py then reads the environment
    Handler.environment = env
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # noqa: S104 - AgentCore's contract
    sys.stdout.write(f"tc-lab proof agent {env.agent} of run {env.run_id} listening on {PORT}\n")
    sys.stdout.flush()
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
