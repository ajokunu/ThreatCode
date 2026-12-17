"""A stand-in for the ``aws`` executable, used by the recorder's tests.

It is started through a launcher named ``aws`` that the tests put first on
PATH. It never talks to anything: it appends its arguments, its environment
and what it was started with (a session, a terminal, standard input and
output) to ``calls.jsonl`` in the directory named by FAKE_AWS_STATE, which the
launcher sets, and answers as ``plan.json`` in that directory tells it to.

``plan.json`` holds ``{"preflight": step, "simulate": [step, ...]}``. A step is
``"ok"`` or an object: ``{"error": code, "message": text, "format": name}``
fails the call the way the CLI reports a service error, ``{"shape": name}``
answers in another response shape, ``{"raw": text}`` prints that text as the
answer, ``{"leak": name}`` puts identifying text into a field the recorder
keeps, and ``{"unlisted": true}`` puts text that no pattern would call
identifying into every such field. Simulator calls consume the list in order;
once it is used up every call answers ``"ok"``.

The identity below is made up. It is what the tests look for, to prove that
nothing of the preflight answer is written or printed anywhere.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

FOREIGN_ACCOUNT = "999999999999"
FOREIGN_USER_ID = "AROAFAKEFAKEFAKEFAKE1"
FOREIGN_SESSION = "someone@example.com"
FOREIGN_ARN = f"arn:aws:sts::{FOREIGN_ACCOUNT}:assumed-role/OracleAdmin/{FOREIGN_SESSION}"
FOREIGN_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
IDENTITY = {
    "UserId": f"{FOREIGN_USER_ID}:{FOREIGN_SESSION}",
    "Account": FOREIGN_ACCOUNT,
    "Arn": FOREIGN_ARN,
}
IDENTIFYING = (FOREIGN_ACCOUNT, FOREIGN_USER_ID, FOREIGN_SESSION, "OracleAdmin", FOREIGN_KEY_ID)
# Text that says whose account an answer came from, in forms no pattern of the
# scrubber knows: an account id as the console writes it, the ids of an
# organization, of one of its units and of a service control policy, and names
HYPHENATED_ACCOUNT = "9999-9999-9999"
ORGANIZATION_ID = "o-a1b2c3d4e5"
UNIT_ID = "ou-ab12-c3d4e5f6"
SCP_ID = "p-9z8y7x6w"
USER_NAME = "jane.doe"
TEAM_NAME = "Payments Platform"
UNLISTED = (HYPHENATED_ACCOUNT, ORGANIZATION_ID, UNIT_ID, SCP_ID, USER_NAME, TEAM_NAME)
# What the launcher, its shell and the interpreter of the stand-in add to its
# environment by themselves; LC_CTYPE is what Python sets when it finds the C locale
OWN_ENVIRONMENT = (
    "FAKE_AWS_STATE",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "__CF_USER_TEXT_ENCODING",
    "LC_CTYPE",
)
STATEMENT = {
    "SourcePolicyId": "PolicyInputList.1",
    "SourcePolicyType": "none",
    "StartPosition": {"Line": 1, "Column": 39},
    "EndPosition": {"Line": 1, "Column": 120},
}


def decide(action: str, resource: str) -> str:
    """A fixed rule, so that the tests know what a recording has to hold."""
    if action.endswith("DeleteObject"):
        return "explicitDeny"
    return "allowed" if resource == "*" or "oracle-data" in resource else "implicitDeny"


def aggregate(decisions: list[str]) -> str:
    for decision in ("explicitDeny", "implicitDeny"):
        if decision in decisions:
            return decision
    return "allowed"


def answer(request: dict[str, Any], step: Any) -> dict[str, Any]:
    shape = step.get("shape") if isinstance(step, dict) else None
    leak = step.get("leak") if isinstance(step, dict) else None
    resources = request.get("ResourceArns", ["*"])
    results: list[dict[str, Any]] = []
    for action in request["ActionNames"]:
        specifics = [
            {
                "EvalResourceName": resource,
                "EvalResourceDecision": decide(action, resource),
                "MatchedStatements": [STATEMENT]
                if decide(action, resource) != "implicitDeny"
                else [],
                "MissingContextValues": [],
                "EvalDecisionDetails": {},
            }
            for resource in resources
        ]
        if shape == "per-resource":
            # The response before the simulator answered once per action
            for specific in specifics:
                results.append(
                    {
                        "EvalActionName": action,
                        "EvalResourceName": specific["EvalResourceName"],
                        "EvalDecision": specific["EvalResourceDecision"],
                        "MatchedStatements": specific["MatchedStatements"],
                        "MissingContextValues": [],
                    }
                )
            continue
        result: dict[str, Any] = {
            "EvalActionName": action,
            "EvalResourceName": "arn:${Partition}:fake:::${Name}",
            "EvalDecision": aggregate([item["EvalResourceDecision"] for item in specifics]),
            "MatchedStatements": [STATEMENT],
            "MissingContextValues": [],
            "EvalDecisionDetails": {},
            "ResourceSpecificResults": specifics,
        }
        if shape == "aggregate-only":
            del result["ResourceSpecificResults"]
            result["EvalResourceName"] = "*"
        if shape == "boundary":
            detail = {"AllowedByPermissionsBoundary": False}
            result["PermissionsBoundaryDecisionDetail"] = detail
            specifics[0]["PermissionsBoundaryDecisionDetail"] = detail
            specifics[0]["MissingContextValues"] = ["aws:SourceIp", "aws:CurrentTime"]
            specifics[0]["EvalDecisionDetails"] = {"IAM Policy": "allowed"}
        if shape == "organization":
            # A service control policy of the recording account's organization steps in
            denied = {"AllowedByOrganizations": False}
            result["OrganizationsDecisionDetail"] = denied
            result["EvalDecision"] = "explicitDeny"
            specifics[0]["OrganizationsDecisionDetail"] = denied
            specifics[0]["EvalResourceDecision"] = "explicitDeny"
            specifics[1]["OrganizationsDecisionDetail"] = {"AllowedByOrganizations": True}
        if shape == "odd-details":
            # Everything that explains a decision in a shape the reference does not give
            result["MatchedStatements"] = "none"
            result["MissingContextValues"] = None
            result["EvalDecisionDetails"] = ["x"]
            result["PermissionsBoundaryDecisionDetail"] = "no"
            result["OrganizationsDecisionDetail"] = {"AllowedByOrganizations": "no"}
            specifics[0]["MatchedStatements"] = [7, {"SourcePolicyId": 7}, STATEMENT]
            specifics[0]["MissingContextValues"] = [7, "aws:SourceIp"]
            specifics[0]["EvalDecisionDetails"] = {"Identity Policy": 7, "Boundary": "allowed"}
            specifics[0]["PermissionsBoundaryDecisionDetail"] = {
                "AllowedByPermissionsBoundary": "yes"
            }
        if leak == "account":
            specifics[0]["EvalResourceName"] = f"arn:aws:s3:::bucket-{FOREIGN_ACCOUNT}/x"
        if leak == "key":
            specifics[0]["MissingContextValues"] = [FOREIGN_KEY_ID]
        if leak == "caller":
            specifics[0]["MatchedStatements"] = [{**STATEMENT, "SourcePolicyId": FOREIGN_ARN}]
        if isinstance(step, dict) and step.get("unlisted"):
            # One piece of unlisted text in each field of free text the recorder reads
            result["EvalResourceName"] = f"arn:aws:organizations::{ORGANIZATION_ID}:{UNIT_ID}"
            result["MatchedStatements"] = [{**STATEMENT, "SourcePolicyId": SCP_ID}]
            result["MissingContextValues"] = [f"aws:PrincipalTag/{USER_NAME}"]
            result["EvalDecisionDetails"] = {TEAM_NAME: "allowed", "IAM Policy": USER_NAME}
            specifics[0]["EvalResourceName"] = f"arn:aws:s3:::home-{USER_NAME}/x"
            specifics[0]["MatchedStatements"] = [
                {**STATEMENT, "SourcePolicyId": HYPHENATED_ACCOUNT}
            ]
            specifics[0]["MissingContextValues"] = [ORGANIZATION_ID, UNIT_ID]
            specifics[0]["EvalDecisionDetails"] = {SCP_ID: "explicitDeny"}
        results.append(result)
    document: dict[str, Any] = {
        "EvaluationResults": results,
        "IsTruncated": shape == "truncated",
        # Never asked for and never to be kept
        "ResponseMetadata": {"RequestId": "fake", "Caller": IDENTITY},
    }
    if shape == "truncated":
        document["Marker"] = "more"
    return document


def fail(step: dict[str, Any], operation: str) -> int:
    code, message = step["error"], step.get("message", "something went wrong")
    style = step.get("format", "legacy")
    called = "".join(part.capitalize() for part in operation.split("-"))
    line = f"An error occurred ({code}) when calling the {called} operation: {message}"
    if style == "json":
        text = json.dumps({"Code": code, "Message": message}, indent=4)
    elif style == "enhanced":
        text = f"aws: [ERROR]: {line}\n\nAdditional error details:\nType: Sender"
    elif style == "bare":
        text = message
    else:
        text = f"\n{line}"
    print(text, file=sys.stderr)
    return int(step.get("exit", 254))


def started_with() -> dict[str, bool]:
    """What the process was given to talk to, as far as the recorder decides it."""
    null = os.stat(os.devnull)

    def is_null(descriptor: int) -> bool:
        found = os.fstat(descriptor)
        return (found.st_dev, found.st_ino) == (null.st_dev, null.st_ino)

    try:
        os.close(os.open("/dev/tty", os.O_RDWR))
        terminal = True
    except OSError:
        terminal = False
    return {
        # The leader of a session of its own has no controlling terminal
        "own_session": os.getsid(0) == os.getpid(),
        "terminal": terminal,
        "stdin_is_null": is_null(0),
        "stdout_is_null": is_null(1),
    }


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AWS_STATE"])
    environment = {name: value for name, value in os.environ.items() if name not in OWN_ENVIRONMENT}
    with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
        entry = {"argv": argv, "environment": environment, "started": started_with()}
        log.write(json.dumps(entry) + "\n")
    plan = json.loads((state / "plan.json").read_text(encoding="utf-8"))
    operation = argv[:2]
    if operation == ["sts", "get-caller-identity"]:
        step = plan.get("preflight", "ok")
        if isinstance(step, dict) and "error" in step:
            return fail(step, operation[1])
        print(json.dumps(IDENTITY, indent=4))
        return 0
    if operation == ["iam", "simulate-custom-policy"]:
        counter = state / "simulations"
        index = int(counter.read_text(encoding="utf-8")) if counter.exists() else 0
        counter.write_text(str(index + 1), encoding="utf-8")
        steps = plan.get("simulate", [])
        step = steps[index] if index < len(steps) else "ok"
        if isinstance(step, dict) and "error" in step:
            return fail(step, operation[1])
        if isinstance(step, dict) and "raw" in step:
            print(step["raw"])
            return 0
        request = json.loads(argv[argv.index("--cli-input-json") + 1])
        print(json.dumps(answer(request, step), indent=4))
        return 0
    print("fake aws: an operation the recorder must never run", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
