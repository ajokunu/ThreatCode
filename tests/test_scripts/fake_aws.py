"""A stand-in for the ``aws`` executable, used by the recorder's tests.

It is started through a launcher named ``aws`` that the tests put first on
PATH. It never talks to anything: it appends its arguments to
``calls.jsonl`` in the directory named by FAKE_AWS_STATE, and answers as
``plan.json`` in that directory tells it to.

``plan.json`` holds ``{"preflight": step, "simulate": [step, ...]}``. A step is
``"ok"`` or an object: ``{"error": code, "message": text, "format": name}``
fails the call the way the CLI reports a service error, ``{"shape": name}``
answers in another response shape, ``{"raw": text}`` prints that text as the
answer, and ``{"leak": name}`` puts identifying text into a field the recorder
keeps. Simulator calls consume the list in
order; once it is used up every call answers ``"ok"``.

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
WATCHED_ENVIRONMENT = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_MAX_ATTEMPTS",
    "AWS_PAGER",
    "AWS_CLI_ERROR_FORMAT",
    "AWS_EC2_METADATA_DISABLED",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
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
            specifics[0]["EvalDecisionDetails"] = {"Identity Policy": "allowed"}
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


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AWS_STATE"])
    environment = {name: os.environ.get(name) for name in WATCHED_ENVIRONMENT}
    with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({"argv": argv, "environment": environment}) + "\n")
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
        index = int(counter.read_text()) if counter.exists() else 0
        counter.write_text(str(index + 1))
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
