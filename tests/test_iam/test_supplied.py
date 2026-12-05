"""Supplied documents for customer managed policies the input only names.

``threatcode.iam.supplied`` is the key, the file and the matching;
``threatcode.iam.assembly`` puts a match into the role model; ``InfraGraph.from_parsed``
refuses a key that matched nothing. The end-to-end checks take the fixture
``permissions_boundary``, whose boundary is a managed policy of the input, take the
policy out of the input, and give its document back as a file: the scan must then be
what it is with the policy in the input, with the file named in the evidence.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import threatcode
from tests.test_agentcore.scope_support import only_scope
from tests.values_support import parse_resolved
from threatcode.exceptions import ThreatCodeError
from threatcode.iam.policy import Policy
from threatcode.iam.supplied import (
    MAX_FILE_BYTES,
    PolicyKey,
    SuppliedPolicies,
    SuppliedPolicyError,
    parse_key,
)
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableReason
from threatcode.models.threat import PolicyProvenance
from threatcode.parsers import detect_and_parse

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore" / "permissions_boundary"
BOUNDARY = "AgentBoundary560CA9BF"
ROLE = "AgentRoleF4A42D6B"
NAME = "agent-boundary"
NEEDS_FIFO = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
NEEDS_DEV_ZERO = pytest.mark.skipif(
    not Path("/dev/zero").exists(), reason="no /dev/zero device on this platform"
)
ACCOUNT = "123456789012"
PARTITION = ir.PseudoParameter("AWS::Partition")
DEPLOYED_ACCOUNT = ir.PseudoParameter("AWS::AccountId")
ALLOW_ALL = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


def arn(*segments: object) -> ir.Scalar:
    """A scalar of literal text and pseudo parameters."""
    return ir.Scalar(
        tuple(ir.Literal(part) if isinstance(part, str) else part for part in segments)  # type: ignore[misc]
    )


def written(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# -- keys --------------------------------------------------------------------------------------


class TestKeys:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("agent-boundary", PolicyKey("agent-boundary", "/", "agent-boundary")),
            ("/agent-boundary", PolicyKey("/agent-boundary", "/", "agent-boundary")),
            ("/team/agent-boundary", PolicyKey("/team/agent-boundary", "/team/", "agent-boundary")),
            ("/a/b/x+y=z,.@_-", PolicyKey("/a/b/x+y=z,.@_-", "/a/b/", "x+y=z,.@_-")),
            (
                f"arn:aws:iam::{ACCOUNT}:policy/agent-boundary",
                PolicyKey(
                    f"arn:aws:iam::{ACCOUNT}:policy/agent-boundary",
                    "/",
                    "agent-boundary",
                    "aws",
                    ACCOUNT,
                ),
            ),
            (
                f"arn:aws-cn:iam::{ACCOUNT}:policy/team/x",
                PolicyKey(
                    f"arn:aws-cn:iam::{ACCOUNT}:policy/team/x", "/team/", "x", "aws-cn", ACCOUNT
                ),
            ),
        ],
    )
    def test_the_two_forms(self, text: str, expected: PolicyKey) -> None:
        assert parse_key(text) == expected

    def test_an_aws_managed_policy_is_never_overridden(self) -> None:
        with pytest.raises(SuppliedPolicyError, match="never overridden"):
            parse_key("arn:aws:iam::aws:policy/AdministratorAccess")

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "a/b",
            "team/x",
            "has space",
            "x" * 129,
            "arn:aws:iam::12345:policy/x",
            "arn:aws:iam::*:policy/x",
            f"arn:aws:iam::{ACCOUNT}:role/x",
            f"arn:aws:iam::{ACCOUNT}:policy/",
            f"arn:aws:s3:::{ACCOUNT}",
        ],
    )
    def test_anything_else_is_refused(self, text: str) -> None:
        with pytest.raises(SuppliedPolicyError):
            parse_key(text)


# -- files -------------------------------------------------------------------------------------


class TestFiles:
    def test_a_document_is_read_as_a_policy(self, tmp_path: Path) -> None:
        loaded = SuppliedPolicies.load({NAME: written(tmp_path / "b.json", ALLOW_ALL)})
        (entry,) = loaded.entries
        assert entry.source == str(tmp_path / "b.json")
        assert isinstance(entry.document, Policy) and len(entry.document.statements) == 1

    def test_a_byte_order_mark_is_dropped_as_in_an_input_file(self, tmp_path: Path) -> None:
        path = tmp_path / "b.json"
        path.write_text(json.dumps(ALLOW_ALL), encoding="utf-8-sig")
        assert SuppliedPolicies.load({NAME: path}).entries

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            pytest.param("{not json", "not a policy document", id="no JSON"),
            pytest.param(
                '{"Version": "2012-10-17", "Statement": [], "Statement": []}',
                "more than once",
                id="a duplicate key",
            ),
            pytest.param(
                json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Maybe", "Action": "*", "Resource": "*"}],
                    }
                ),
                "not a policy document",
                id="no Effect AWS takes",
            ),
            pytest.param(
                '[{"Effect": "Allow", "Action": "*", "Resource": "*"}]',
                "not a policy document",
                id="statements without a document",
            ),
            pytest.param(
                json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}
                        ],
                    }
                ),
                "principal",
                id="a principal",
            ),
            pytest.param(
                json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "NotPrincipal": {"AWS": "*"},
                                "Action": "*",
                                "Resource": "*",
                            }
                        ],
                    }
                ),
                "principal",
                id="NotPrincipal",
            ),
        ],
    )
    def test_what_is_no_managed_policy_is_refused(
        self, tmp_path: Path, content: str, message: str
    ) -> None:
        path = tmp_path / "b.json"
        path.write_text(content, encoding="utf-8")
        with pytest.raises(SuppliedPolicyError, match=message):
            SuppliedPolicies.load({NAME: path})

    def test_a_file_that_is_missing_too_large_or_not_text_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(SuppliedPolicyError, match="cannot be read"):
            SuppliedPolicies.load({NAME: tmp_path / "missing.json"})
        large = tmp_path / "large.json"
        large.write_text(" " * (MAX_FILE_BYTES + 1), encoding="utf-8")
        with pytest.raises(SuppliedPolicyError, match="bytes"):
            SuppliedPolicies.load({NAME: large})
        binary = tmp_path / "binary.json"
        binary.write_bytes(b"\xff\xfe\x00")
        with pytest.raises(SuppliedPolicyError, match="cannot be read"):
            SuppliedPolicies.load({NAME: binary})

    def test_a_file_at_the_cap_is_read_and_one_byte_over_is_refused(self, tmp_path: Path) -> None:
        text = json.dumps(ALLOW_ALL)
        at_cap = tmp_path / "at-cap.json"
        at_cap.write_text(text + " " * (MAX_FILE_BYTES - len(text)), encoding="utf-8")
        assert at_cap.stat().st_size == MAX_FILE_BYTES
        # Read in full, and then too long for a policy (``load_policy`` has its own cap)
        with pytest.raises(SuppliedPolicyError, match="is not a policy document: policy text"):
            SuppliedPolicies.load({NAME: at_cap})
        over = tmp_path / "over.json"
        over.write_text(text + " " * (MAX_FILE_BYTES + 1 - len(text)), encoding="utf-8")
        with pytest.raises(SuppliedPolicyError, match=f"over {MAX_FILE_BYTES} bytes"):
            SuppliedPolicies.load({NAME: over})

    def test_a_symlink_to_a_file_is_followed(self, tmp_path: Path) -> None:
        link = tmp_path / "link.json"
        link.symlink_to(written(tmp_path / "b.json", ALLOW_ALL))
        (loaded,) = SuppliedPolicies.load({NAME: link}).entries
        assert isinstance(loaded.document, Policy)

    @pytest.mark.parametrize(
        "kind",
        [
            pytest.param("fifo", marks=NEEDS_FIFO),
            pytest.param("device", marks=NEEDS_DEV_ZERO),
            "directory",
            "symlink-loop",
            pytest.param("to-fifo", marks=NEEDS_FIFO),
        ],
    )
    def test_what_is_no_regular_file_is_refused_at_once(self, tmp_path: Path, kind: str) -> None:
        """Without waiting for a writer, and without reading past the cap.

        The size the file system reports for a FIFO or a device is no bound: a FIFO
        was read 3 MB past the cap, and ``/dev/zero`` never ends.
        """
        target = tmp_path / "policy"
        message = "is not a regular file"
        if kind in ("fifo", "to-fifo"):
            os.mkfifo(tmp_path / "fifo")
            target = tmp_path / "fifo"
            if kind == "to-fifo":
                target = tmp_path / "link"
                target.symlink_to(tmp_path / "fifo")
        elif kind == "device":
            target = Path("/dev/zero")
        elif kind == "directory":
            target = tmp_path
        else:
            (tmp_path / "a").symlink_to(tmp_path / "b")
            (tmp_path / "b").symlink_to(tmp_path / "a")
            target, message = tmp_path / "a", "cannot be read"

        # In a child process with a deadline: a reader that blocks or never ends fails
        # the test, and cannot hang the run or fill the memory of the machine
        script = (
            "import sys\n"
            "from threatcode.iam.supplied import SuppliedPolicies, SuppliedPolicyError\n"
            "try:\n"
            "    SuppliedPolicies.load({sys.argv[1]: sys.argv[2]})\n"
            "except SuppliedPolicyError as error:\n"
            "    print(error)\n"
        )
        try:
            done = subprocess.run(
                [sys.executable, "-c", script, NAME, str(target)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10,
                check=False,
            )
        except subprocess.TimeoutExpired:
            pytest.fail(f"reading {kind} did not end")
        assert done.returncode == 0, done.stderr
        assert message in done.stdout, done.stdout

    def test_a_directory_is_refused_the_same_where_opening_it_is_a_refused_permission(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Windows raises ``PermissionError`` from ``os.open`` of a directory, where POSIX opens
        it; the refusal reads the same on both."""
        from threatcode.iam import supplied

        def open_as_windows(path: str, flags: int, *args: object, **kwargs: object) -> int:
            if os.path.isdir(path):
                raise PermissionError(13, "Permission denied", path)
            return real_open(path, flags, *args, **kwargs)

        real_open = os.open
        monkeypatch.setattr(supplied.os, "open", open_as_windows)
        with pytest.raises(SuppliedPolicyError, match="is not a regular file"):
            SuppliedPolicies.load({NAME: str(tmp_path)})

    def test_a_file_that_may_not_be_opened_is_still_one_that_cannot_be_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode.iam import supplied

        target = tmp_path / "policy.json"
        target.write_text("{}", encoding="utf-8")

        def refuse(path: str, flags: int, *args: object, **kwargs: object) -> int:
            raise PermissionError(13, "Permission denied", path)

        monkeypatch.setattr(supplied.os, "open", refuse)
        with pytest.raises(SuppliedPolicyError, match="cannot be read"):
            SuppliedPolicies.load({NAME: str(target)})

    @NEEDS_FIFO
    def test_the_command_line_refuses_it_as_a_usage_error(self, tmp_path: Path) -> None:
        from click.testing import CliRunner

        from threatcode.cli import cli

        os.mkfifo(tmp_path / "fifo")
        template = str(FIXTURE / "template.json")
        done = CliRunner().invoke(
            cli, ["scan", template, "--no-llm", "--managed-policy", f"{NAME}={tmp_path / 'fifo'}"]
        )
        assert done.exit_code == 2, done.output
        assert "is not a regular file" in done.output

    def test_pairs_split_at_the_last_equals_sign(self, tmp_path: Path) -> None:
        path = written(tmp_path / "b.json", ALLOW_ALL)
        loaded = SuppliedPolicies.from_pairs([f"a=b={path}"])
        assert [entry.key.name for entry in loaded.entries] == ["a=b"]
        for wrong in ("agent-boundary", "=x.json", "agent-boundary="):
            with pytest.raises(SuppliedPolicyError, match="KEY=FILE"):
                SuppliedPolicies.from_pairs([wrong])

    def test_a_key_given_twice_is_refused(self, tmp_path: Path) -> None:
        path = written(tmp_path / "b.json", ALLOW_ALL)
        with pytest.raises(SuppliedPolicyError, match="twice"):
            SuppliedPolicies.from_pairs([f"{NAME}={path}", f"{NAME}={path}"])


# -- matching ----------------------------------------------------------------------------------


@pytest.fixture
def two_keys(tmp_path: Path) -> SuppliedPolicies:
    path = written(tmp_path / "b.json", ALLOW_ALL)
    return SuppliedPolicies.load(
        {"agent-boundary": path, f"arn:aws:iam::{ACCOUNT}:policy/team/tools": path}
    )


class TestMatching:
    @pytest.mark.parametrize(
        ("value", "key"),
        [
            pytest.param(
                arn(f"arn:aws:iam::{ACCOUNT}:policy/agent-boundary"), "agent-boundary", id="text"
            ),
            pytest.param(
                arn("arn:", PARTITION, ":iam::", DEPLOYED_ACCOUNT, ":policy/agent-boundary"),
                "agent-boundary",
                id="the deployment's partition and account",
            ),
            pytest.param(
                arn("arn:aws:iam::", DEPLOYED_ACCOUNT, ":policy/agent-boundary"),
                "agent-boundary",
                id="the deployment's account",
            ),
            pytest.param(
                arn("arn:aws-us-gov:iam::111122223333:policy/agent-boundary"),
                "agent-boundary",
                id="another partition and account",
            ),
            pytest.param(
                arn(f"arn:aws:iam::{ACCOUNT}:policy/team/tools"),
                f"arn:aws:iam::{ACCOUNT}:policy/team/tools",
                id="a full ARN",
            ),
        ],
    )
    def test_what_a_key_matches(
        self, two_keys: SuppliedPolicies, value: ir.Scalar, key: str
    ) -> None:
        found = two_keys.match(value)
        assert found is not None and found.key.text == key

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(
                arn("arn:", PARTITION, ":iam::", DEPLOYED_ACCOUNT, ":policy/team/tools"),
                id="a full ARN key and the deployment's account",
            ),
            pytest.param(
                arn("arn:aws:iam::111122223333:policy/team/tools"),
                id="a full ARN key and another account",
            ),
            pytest.param(
                arn("arn:aws-cn:iam::123456789012:policy/team/tools"),
                id="a full ARN key and another partition",
            ),
            pytest.param(
                arn(f"arn:aws:iam::{ACCOUNT}:policy/team/agent-boundary"), id="another path"
            ),
            pytest.param(arn(f"arn:aws:iam::{ACCOUNT}:policy/Agent-Boundary"), id="another case"),
            pytest.param(arn("arn:aws:iam::aws:policy/agent-boundary"), id="an AWS managed policy"),
            pytest.param(
                arn(f"arn:aws:iam::{ACCOUNT}:policy/", ir.PseudoParameter("AWS::Region")),
                id="another parameter",
            ),
            pytest.param(
                ir.Scalar(
                    (
                        ir.Literal(f"arn:aws:iam::{ACCOUNT}:policy/"),
                        ir.Unknown(ir.UnknownReason.PARAMETER),
                    )
                ),
                id="a template parameter",
            ),
            pytest.param(arn("arn:aws:iam::*:policy/agent-boundary"), id="a wildcard account"),
            pytest.param(arn(f"arn:aws:iam::{ACCOUNT}:role/agent-boundary"), id="a role"),
        ],
    )
    def test_what_no_key_matches(self, two_keys: SuppliedPolicies, value: ir.Scalar) -> None:
        assert two_keys.match(value) is None

    def test_two_keys_for_one_policy_are_refused(self, tmp_path: Path) -> None:
        path = written(tmp_path / "b.json", ALLOW_ALL)
        both = SuppliedPolicies.load({NAME: path, f"arn:aws:iam::{ACCOUNT}:policy/{NAME}": path})
        with pytest.raises(SuppliedPolicyError, match="all match"):
            both.match(arn(f"arn:aws:iam::{ACCOUNT}:policy/{NAME}"))

    def test_the_refusal_names_the_policy_as_plain_text(self, tmp_path: Path) -> None:
        """Plan amendment A18: the ARN as the input writes it, never a repr of its value."""
        path = written(tmp_path / "b.json", ALLOW_ALL)
        both = SuppliedPolicies.load({NAME: path, f"/{NAME}": path})
        with pytest.raises(SuppliedPolicyError) as raised:
            both.match(arn("arn:", PARTITION, ":iam::", DEPLOYED_ACCOUNT, f":policy/{NAME}"))
        assert str(raised.value) == (
            f"the keys {NAME}, /{NAME} all match the policy "
            f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:policy/{NAME}"
        )

    def test_after_the_scan(self, two_keys: SuppliedPolicies) -> None:
        with pytest.raises(SuppliedPolicyError, match="team/tools"):
            two_keys.unmatched({"agent-boundary": frozenset({""})})
        with pytest.raises(SuppliedPolicyError, match="111122223333, 123456789012"):
            two_keys.unmatched(
                {
                    "agent-boundary": frozenset({ACCOUNT, "111122223333", ""}),
                    f"arn:aws:iam::{ACCOUNT}:policy/team/tools": frozenset({ACCOUNT}),
                }
            )
        two_keys.unmatched(
            {
                "agent-boundary": frozenset({ACCOUNT, ""}),
                f"arn:aws:iam::{ACCOUNT}:policy/team/tools": frozenset({ACCOUNT}),
            }
        )


# -- in a scan ---------------------------------------------------------------------------------


def _boundary_document() -> dict[str, Any]:
    template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
    return dict(template["Resources"][BOUNDARY]["Properties"]["PolicyDocument"])


def _template_without_the_boundary(tmp_path: Path, boundary: object) -> Path:
    """The fixture with its boundary policy taken out and named by ``boundary``."""
    template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
    del template["Resources"][BOUNDARY]
    template["Resources"][ROLE]["Properties"]["PermissionsBoundary"] = boundary
    return written(tmp_path / "template.json", template)


IN_THE_DEPLOYMENT = {"Fn::Sub": f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:policy/{NAME}"}


def _paths(report: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    return sorted(
        (
            t["rule_id"],
            t["agent_path"]["entry"],
            t["agent_path"]["target"],
            t["agent_path"]["certainty"],
        )
        for t in report["threats"]
        if t.get("agent_path")
    )


def _evidence(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        entry
        for t in report["threats"]
        if t.get("agent_path")
        for hop in t["agent_path"]["hops"]
        for entry in hop["evidence"]
    ]


def _role(path: Path, supplied: SuppliedPolicies) -> Any:
    graph = InfraGraph.from_parsed(parse_resolved(path), managed_policies=supplied)
    return next(role for role in only_scope(graph).roles.roles if role.address == ROLE)


class TestInATemplate:
    def test_the_document_given_back_scans_as_the_policy_in_the_input(self, tmp_path: Path) -> None:
        document = written(tmp_path / "boundary.json", _boundary_document())
        source = _template_without_the_boundary(tmp_path, IN_THE_DEPLOYMENT)
        original = threatcode.scan(FIXTURE / "template.json")
        supplied = threatcode.scan(source, managed_policies={NAME: document})
        assert _paths(supplied) == _paths(original)
        assert {path[3] for path in _paths(supplied)} == {"definite"}
        # Every grant is let through by a statement of the boundary, which names the file
        for entry in _evidence(supplied):
            assert entry["boundary"]["provenance"] == "supplied"
            assert entry["boundary"]["supplied_from"] == str(document)
            assert entry["boundary"]["policy"] == f"{ROLE}#PermissionsBoundary"
        described = [t["description"] for t in supplied["threats"] if t.get("agent_path")]
        assert all(f"as supplied in {document}" in text for text in described)

    def test_without_the_document_the_role_is_not_evaluated_in_full(self, tmp_path: Path) -> None:
        source = _template_without_the_boundary(tmp_path, IN_THE_DEPLOYMENT)
        role = _role(source, SuppliedPolicies())
        assert role.reasons() == (NotEvaluableReason.BOUNDARY_OPAQUE,)

    def test_the_role_model_holds_the_supplied_boundary(self, tmp_path: Path) -> None:
        document = written(tmp_path / "boundary.json", _boundary_document())
        source = _template_without_the_boundary(tmp_path, IN_THE_DEPLOYMENT)
        role = _role(source, SuppliedPolicies.load({NAME: document}))
        assert role.evaluable
        assert role.boundary is not None
        assert role.boundary.provenance is PolicyProvenance.SUPPLIED
        assert role.boundary.supplied_from == str(document)
        assert role.boundary.label == role.boundary.document.source == f"{ROLE}#PermissionsBoundary"

    def test_a_boundary_a_condition_of_the_template_chooses_only_caps(self, tmp_path: Path) -> None:
        document = written(tmp_path / "boundary.json", _boundary_document())
        template = json.loads(
            _template_without_the_boundary(tmp_path, IN_THE_DEPLOYMENT).read_text(encoding="utf-8")
        )
        template.setdefault("Conditions", {})["Bounded"] = {
            "Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]
        }
        template["Resources"][ROLE]["Properties"]["PermissionsBoundary"] = {
            "Fn::If": ["Bounded", IN_THE_DEPLOYMENT, {"Ref": "AWS::NoValue"}]
        }
        source = written(tmp_path / "chosen.json", template)
        role = _role(source, SuppliedPolicies.load({NAME: document}))
        assert role.boundary is not None and role.boundary.provenance is PolicyProvenance.OPAQUE
        assert role.reasons() == (NotEvaluableReason.BOUNDARY_OPAQUE,)

    def test_an_attached_managed_policy_is_supplied_alike(self, tmp_path: Path) -> None:
        template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
        props = template["Resources"]["ReportsInterpreterRole1BD71753"]["Properties"]
        props["ManagedPolicyArns"] = [
            {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/tools"}
        ]
        source = written(tmp_path / "template.json", template)
        tools = {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "Tools", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
            ],
        }
        document = written(tmp_path / "tools.json", tools)
        graph = InfraGraph.from_parsed(
            detect_and_parse(source), managed_policies=SuppliedPolicies.load({"tools": document})
        )
        roles = only_scope(graph).roles.roles
        role = next(r for r in roles if r.address == "ReportsInterpreterRole1BD71753")
        assert role.evaluable
        (attached,) = [p for p in role.identity if p.provenance is PolicyProvenance.SUPPLIED]
        assert attached.supplied_from == str(document)
        assert attached.label.endswith(":policy/tools")
        assert role.managed_capping == () and role.managed_vendored == ()

    def test_a_key_that_matches_nothing_is_an_error(self, tmp_path: Path) -> None:
        document = written(tmp_path / "boundary.json", _boundary_document())
        # Known only once every input was read: an input error of the scan (step 10 of the
        # port), which scan() raises as it raises every input error
        with pytest.raises(ThreatCodeError, match="no role of the input names"):
            threatcode.scan(FIXTURE / "template.json", managed_policies={"other": document})

    def test_a_key_for_a_policy_the_input_defines_is_an_error(self, tmp_path: Path) -> None:
        template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
        template["Resources"][BOUNDARY]["Properties"]["ManagedPolicyName"] = NAME
        template["Resources"][ROLE]["Properties"]["PermissionsBoundary"] = IN_THE_DEPLOYMENT
        source = written(tmp_path / "template.json", template)
        document = written(tmp_path / "boundary.json", _boundary_document())
        with pytest.raises(SuppliedPolicyError, match="defines a managed policy named"):
            threatcode.scan(source, managed_policies={NAME: document})

    @pytest.mark.parametrize("refusal", ["defined", "two_keys"])
    def test_the_command_line_refuses_the_invocation_in_plain_text(
        self, tmp_path: Path, refusal: str
    ) -> None:
        """Plan amendment A18: a key for a policy the input defines, and two keys for one
        ARN, refuse the invocation like a usage error: exit 2, a message, no report."""
        from click.testing import CliRunner

        from threatcode.cli import cli

        template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
        document = written(tmp_path / "boundary.json", _boundary_document())
        keys = [NAME]
        if refusal == "defined":
            template["Resources"][BOUNDARY]["Properties"]["ManagedPolicyName"] = NAME
            template["Resources"][ROLE]["Properties"]["PermissionsBoundary"] = IN_THE_DEPLOYMENT
            message = (
                f"the key {NAME}: the input defines a managed policy named {NAME}; its "
                "document is read from the input"
            )
        else:
            del template["Resources"][BOUNDARY]
            policy = f"arn:aws:iam::{ACCOUNT}:policy/{NAME}"
            template["Resources"][ROLE]["Properties"]["PermissionsBoundary"] = policy
            keys.append(policy)
            message = f"the keys {NAME}, {policy} all match the policy {policy}"
        source = written(tmp_path / "template.json", template)
        options = [part for key in keys for part in ("--managed-policy", f"{key}={document}")]
        done = CliRunner().invoke(cli, ["scan", str(source), "--no-llm", "-f", "json", *options])
        assert done.exit_code == 2, done.output
        assert done.stdout == ""
        assert message in done.stderr
        assert "Scalar(" not in done.stderr


def _plan_without_the_boundary(tmp_path: Path, text: str) -> Path:
    """The plan of the fixture with its boundary policy taken out and named by ``text``."""
    plan = json.loads((FIXTURE / "plan.json").read_text(encoding="utf-8"))
    policy = "aws_iam_policy.agent_boundary"
    role = "aws_iam_role.agent"
    resources = plan["planned_values"]["root_module"]["resources"]
    plan["planned_values"]["root_module"]["resources"] = [
        r for r in resources if r["address"] != policy
    ]
    for r in plan["planned_values"]["root_module"]["resources"]:
        if r["address"] == role:
            r["values"]["permissions_boundary"] = text
    changes = [r for r in plan["resource_changes"] if r["address"] != policy]
    for r in changes:
        if r["address"] == role:
            r["change"]["after"]["permissions_boundary"] = text
            r["change"]["after_unknown"]["permissions_boundary"] = False
    plan["resource_changes"] = changes
    config = plan["configuration"]["root_module"]["resources"]
    config = [r for r in config if r["address"] != policy]
    for r in config:
        if r["address"] == role:
            r["expressions"]["permissions_boundary"] = {"constant_value": text}
    plan["configuration"]["root_module"]["resources"] = config
    plan.pop("relevant_attributes", None)
    return written(tmp_path / "plan.json", copy.deepcopy(plan))


class TestInAPlan:
    def test_a_plan_that_names_the_boundary_by_its_arn(self, tmp_path: Path) -> None:
        document = written(tmp_path / "boundary.json", _boundary_document())
        source = _plan_without_the_boundary(tmp_path, f"arn:aws:iam::{ACCOUNT}:policy/{NAME}")
        for key in (NAME, f"arn:aws:iam::{ACCOUNT}:policy/{NAME}"):
            report = threatcode.scan(source, managed_policies={key: document})
            paths = _paths(report)
            assert len(paths) == 6, paths
            for entry in _evidence(report):
                if entry["role"] == "aws_iam_role.agent" and entry.get("boundary"):
                    assert entry["boundary"]["supplied_from"] == str(document)
        # A full ARN of another account matches nothing
        with pytest.raises(ThreatCodeError, match="no role of the input names"):
            threatcode.scan(
                source, managed_policies={f"arn:aws:iam::111122223333:policy/{NAME}": document}
            )
