"""A role a plan reads through a data source is known in part, and the report says so.

A plan holds what a data source returns for a role (``data "aws_iam_role"``: its name, its
ARN and its trust policy) and every policy the plan itself attaches to it; it does not hold
what is attached to the role elsewhere. Until ``ce735c32`` such a role read as one the plan
creates: an agent on it was listed with what the plan's policies grant and nothing not
evaluated, so a role without a policy in the plan read as reaching nothing. Decided after
the review of ``d158382a`` (stream FINAL-FIX-B3): the agent stays bound to the role and
every path through the plan's policies is kept, at most conditional, since a policy
attached elsewhere may deny it; the role carries the row ``policy_opaque`` (of the class
``outside_the_input``, a warning) and AGENTCORE_ROLE_NOT_EVALUABLE wherever an entry runs as
it or gains it, once per report. The role itself is still not judged by the role rules
(``test_data_source_roles``), and Terraform source keeps ``role_reference_unknown``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from threatcode.cli import cli

SERVICE = "bedrock-agentcore.amazonaws.com"
_ACCOUNT = "123456789012"
_RUNTIME = "aws_bedrockagentcore_agent_runtime"
_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
_DETAIL = (
    "the role is read through a data source, so the policies attached to it outside this "
    "input are not in it: it may reach more than is listed, and a Deny among them may stop "
    "what is listed"
)


def _trust(principal: dict[str, Any]) -> str:
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _arn(name: str) -> str:
    return f"arn:aws:iam::{_ACCOUNT}:role/{name}"


class _Plan:
    """A plan built entry by entry: what ``planned_values`` holds, the changes of the
    managed entries and the configuration, each reference as an address."""

    def __init__(self) -> None:
        self.planned: list[dict[str, Any]] = []
        self.changes: list[dict[str, Any]] = []
        self.configuration: list[dict[str, Any]] = []

    def add(self, address: str, kind: str, values: dict[str, Any], refs: dict[str, str]) -> None:
        mode = "data" if address.startswith("data.") else "managed"
        entry = {"address": address, "mode": mode, "type": kind, "name": address.split(".")[-1]}
        self.planned.append({**entry, "values": values, "sensitive_values": {}})
        if mode == "managed":
            change = {"actions": ["create"], "before": None, "after": values}
            self.changes.append({**entry, "change": {**change, "after_unknown": {}}})
        expressions: dict[str, Any] = {
            key: {"references": [f"{target}.{key}" if key != "role" else f"{target}.name", target]}
            for key, target in refs.items()
        }
        self.configuration.append({**entry, "expressions": expressions})

    def role(self, address: str, principal: dict[str, Any] | None = None) -> None:
        name = address.split(".")[-1]
        trust = _trust(principal or {"Service": SERVICE})
        values = {"name": name, "arn": _arn(name), "assume_role_policy": trust}
        self.add(address, "aws_iam_role", values, {})

    def agent(self, name: str, role: str) -> None:
        values = {
            "agent_runtime_name": name,
            "network_configuration": [{"network_mode": "PUBLIC"}],
            "role_arn": _arn(role.split(".")[-1]),
        }
        self.add(f"{_RUNTIME}.{name}", _RUNTIME, values, {"role_arn": role})

    def inline(self, name: str, role: str, actions: list[str], resource: str) -> None:
        statement = {"Effect": "Allow", "Action": actions, "Resource": resource}
        policy = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
        values = {"name": name, "role": role.split(".")[-1], "policy": policy}
        self.add(f"aws_iam_role_policy.{name}", "aws_iam_role_policy", values, {"role": role})

    def secret(self, name: str) -> str:
        arn = f"arn:aws:secretsmanager:us-east-1:{_ACCOUNT}:secret:{name}-AbCdEf"
        self.add(
            f"aws_secretsmanager_secret.{name}",
            "aws_secretsmanager_secret",
            {"name": name, "arn": arn},
            {},
        )
        return arn

    def write(self, path: Path) -> Path:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "planned_values": {"root_module": {"resources": self.planned}},
            "resource_changes": self.changes,
            "configuration": {"root_module": {"resources": self.configuration}},
        }
        path.write_text(json.dumps(plan), encoding="utf-8")
        return path


def _scan(path: Path, out: Path, *options: str) -> int:
    result = CliRunner().invoke(
        cli, ["-q", "scan", str(path), "--no-llm", "--no-timestamp", *options, "-o", str(out)]
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code


def _report(path: Path, tmp: Path, *options: str) -> tuple[int, dict[str, Any]]:
    out = tmp / f"{path.stem}.report.json"
    code = _scan(path, out, "-f", "json", *options)
    return code, json.loads(out.read_text(encoding="utf-8"))


def _row(role: str) -> dict[str, str]:
    label = f"{role}#policies attached outside the input"
    return {
        "address": role,
        "kind": "role",
        "reason": "policy_opaque",
        "reason_class": "outside_the_input",
        "detail": f"{label}: {_DETAIL}",
    }


def _not_evaluable(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [(row["address"], row["reason"]) for row in report.get("not_evaluable", [])]


def _reach(radius: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    return sorted(
        (entry["capability"], entry["target"], entry["certainty"], entry["role"])
        for entry in radius["reach"]
    )


def _flagged(report: dict[str, Any]) -> list[str]:
    return sorted(
        threat["resource_address"]
        for threat in report["threats"]
        if threat["rule_id"] == "AGENTCORE_ROLE_NOT_EVALUABLE"
    )


def test_a_data_source_role_without_a_policy_in_the_plan_is_not_an_empty_reach(
    tmp_path: Path,
) -> None:
    plan = _Plan()
    plan.role("data.aws_iam_role.z")
    plan.agent("a", "data.aws_iam_role.z")
    path = plan.write(tmp_path / "direct.json")
    code, report = _report(path, tmp_path)
    assert code == 0
    row = _row("data.aws_iam_role.z")
    assert report["not_evaluable"] == [row]
    (radius,) = report["agent_blast_radius"]
    assert (radius["roles"], radius["reach"], radius["not_evaluable"]) == (
        ["data.aws_iam_role.z"],
        [],
        [row],
    )
    assert _flagged(report) == ["data.aws_iam_role.z"]
    message = f"role data.aws_iam_role.z was not evaluated (policy_opaque): {row['detail']}"
    assert report["coverage"]["errors"] == []
    assert [(gap["code"], gap["level"], gap["message"]) for gap in report["coverage"]["gaps"]] == [
        ("agentcore.policy_opaque", "warning", message)
    ]
    assert _scan(path, tmp_path / "strict.json", "-f", "json", "--strict") == 2
    markdown = tmp_path / "report.md"
    assert _scan(path, markdown, "-f", "markdown") == 0
    # Markdown shortens a long message; its start names the role, the reason and the cause
    assert message[:180] in markdown.read_text(encoding="utf-8")


def _inline_plan(tmp: Path, role: str) -> Path:
    plan = _Plan()
    plan.role(role)
    secret = plan.secret("s")
    plan.inline("read", role, ["secretsmanager:GetSecretValue"], secret)
    plan.agent("a", role)
    return plan.write(tmp / f"inline_{role.split('.')[0]}.json")


def test_what_the_plan_grants_a_data_source_role_is_kept_at_most_conditional(
    tmp_path: Path,
) -> None:
    """The plan's inline policy grants the read of a secret of the plan: the path stays,
    held to conditional by the policies attached elsewhere, and the row says why."""
    code, report = _report(_inline_plan(tmp_path, "data.aws_iam_role.z"), tmp_path)
    assert code == 0
    (radius,) = report["agent_blast_radius"]
    assert _reach(radius) == [
        ("secrets.read", "aws_secretsmanager_secret.s", "conditional", "data.aws_iam_role.z")
    ]
    assert radius["not_evaluable"] == [_row("data.aws_iam_role.z")]
    assert _flagged(report) == ["data.aws_iam_role.z"]


def test_the_managed_twin_is_analyzed_as_at_ce735c32(tmp_path: Path) -> None:
    code, report = _report(_inline_plan(tmp_path, "aws_iam_role.z"), tmp_path)
    assert code == 0
    assert _not_evaluable(report) == []
    (radius,) = report["agent_blast_radius"]
    assert _reach(radius) == [
        ("secrets.read", "aws_secretsmanager_secret.s", "definite", "aws_iam_role.z")
    ]
    assert report["coverage"]["gaps"] == []


def _assume_plan(tmp: Path, target: str) -> Path:
    """Runtime ``a`` runs as ``r``, whose policy may assume ``target``, whose trust lets
    ``r`` in; ``target`` may read a secret through a policy of the plan."""
    plan = _Plan()
    plan.role("aws_iam_role.r")
    plan.inline("hop", "aws_iam_role.r", ["sts:AssumeRole"], _arn("z"))
    plan.role(target, {"AWS": _arn("r")})
    secret = plan.secret("s")
    plan.inline("read", target, ["secretsmanager:GetSecretValue"], secret)
    plan.agent("a", "aws_iam_role.r")
    return plan.write(tmp / f"assume_{target.split('.')[0]}.json")


def test_a_data_source_role_gained_by_sts_assume_role_carries_the_row(tmp_path: Path) -> None:
    code, report = _report(_assume_plan(tmp_path, "data.aws_iam_role.z"), tmp_path)
    assert code == 0
    (radius,) = report["agent_blast_radius"]
    assert "data.aws_iam_role.z" in radius["roles"]
    assert ("data.aws_iam_role.z", "policy_opaque") in _not_evaluable(report)
    assert _flagged(report) == ["data.aws_iam_role.z"]
    _, managed = _report(_assume_plan(tmp_path, "aws_iam_role.z"), tmp_path)
    assert ("aws_iam_role.z", "policy_opaque") not in _not_evaluable(managed)
    assert {entry[0] for entry in _reach(managed["agent_blast_radius"][0])} >= {"secrets.read"}


def test_two_agents_on_one_data_source_role_name_it_once(tmp_path: Path) -> None:
    plan = _Plan()
    plan.role("data.aws_iam_role.z")
    plan.agent("a", "data.aws_iam_role.z")
    plan.agent("b", "data.aws_iam_role.z")
    code, report = _report(plan.write(tmp_path / "two.json"), tmp_path)
    assert code == 0
    assert _not_evaluable(report) == [("data.aws_iam_role.z", "policy_opaque")]
    assert _flagged(report) == ["data.aws_iam_role.z"]
    assert [gap["code"] for gap in report["coverage"]["gaps"]] == ["agentcore.policy_opaque"]
    assert all(radius["not_evaluable"] for radius in report["agent_blast_radius"])


def test_a_data_source_role_gained_through_pass_role_carries_the_row(tmp_path: Path) -> None:
    """The ``passrole_privesc`` plan with its pipeline role read through a data source and
    the plan's policy on it dropped: the role the runtime may pass is named."""
    text = (_FIXTURES / "passrole_privesc" / "plan.json").read_text(encoding="utf-8")
    text = re.sub(r"(?<!data\.)aws_iam_role\.pipeline", "data.aws_iam_role.pipeline", text)
    plan = json.loads(text)

    def kept(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        found = []
        for entry in entries:
            if entry["address"] == "aws_iam_role_policy.pipeline":
                continue
            if entry["address"] == "data.aws_iam_role.pipeline":
                if "change" in entry:
                    continue
                entry["mode"] = "data"
            found.append(entry)
        return found

    root = plan["planned_values"]["root_module"]
    root["resources"] = kept(root["resources"])
    plan["resource_changes"] = kept(plan["resource_changes"])
    config = plan["configuration"]["root_module"]
    config["resources"] = kept(config["resources"])
    path = tmp_path / "passrole.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert code == 0
    (radius,) = report["agent_blast_radius"]
    assert "data.aws_iam_role.pipeline" in radius["roles"]
    assert ("data.aws_iam_role.pipeline", "policy_opaque") in _not_evaluable(report)
    assert "data.aws_iam_role.pipeline" in _flagged(report)


def test_terraform_source_keeps_its_unknown_role_reference(tmp_path: Path) -> None:
    """A raw .tf file evaluates no reference: the role stays unknown, not outside the input."""
    source = tmp_path / "in"
    source.mkdir()
    (source / "main.tf").write_text(
        'data "aws_iam_role" "z" {\n  name = "z"\n}\n\n'
        f'resource "{_RUNTIME}" "a" {{\n'
        '  agent_runtime_name = "a"\n'
        "  role_arn           = data.aws_iam_role.z.arn\n"
        "  network_configuration {\n"
        '    network_mode = "PUBLIC"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    code, report = _report(source, tmp_path)
    assert code == 0
    assert [(row["reason"], row["reason_class"]) for row in report["not_evaluable"]] == [
        ("role_reference_unknown", "outside_the_input")
    ]


def _severities(report: dict[str, Any], rule: str) -> list[str]:
    return [threat["severity"] for threat in report["threats"] if threat["rule_id"] == rule]


def test_a_path_through_a_data_source_role_is_one_severity_lower_and_passes_the_default_gate(
    tmp_path: Path,
) -> None:
    """The read of the secret through the assumed data-source role is conditional, so its
    finding is medium where the managed twin's is high: the plan passes the default gate
    (exit 1 at ce735c32) and fails ``--fail-on medium``."""
    path = _assume_plan(tmp_path, "data.aws_iam_role.z")
    code, report = _report(path, tmp_path)
    assert code == 0
    assert _severities(report, "AGENTCORE_PATH_SECRETS_READ") == ["medium"]
    assert _scan(path, tmp_path / "medium.json", "-f", "json", "--fail-on", "medium") == 1
    code, managed = _report(_assume_plan(tmp_path, "aws_iam_role.z"), tmp_path)
    assert code == 1
    assert _severities(managed, "AGENTCORE_PATH_SECRETS_READ") == ["high"]
