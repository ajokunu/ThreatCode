"""scripts/refresh_agentcore_data.py, tested against local files only."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from threatcode.agentcore import snapshots

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "refresh_agentcore_data.py"
WORKFLOW = REPO / ".github" / "workflows" / "agentcore-data-drift.yml"

CFN_HOST = "schema.cloudformation.us-east-1.amazonaws.com"
IAM_HOST = "servicereference.us-east-1.amazonaws.com"
DOCS_HOST = "docs.aws.amazon.com"
GITHUB_HOST = "raw.githubusercontent.com"
PARTITIONS_FILE_PATH = "/boto/botocore/develop/botocore/data/partitions.json"
POLICY_DIR = f"{DOCS_HOST}/aws-managed-policy/latest/reference"
CFN_DOC_DIR = f"{DOCS_HOST}/AWSCloudFormation/latest/TemplateReference"

RUNTIME_SCHEMA = {
    "typeName": "AWS::BedrockAgentCore::Runtime",
    "description": "prose that must not be stored",
    "handlers": {"create": {"permissions": ["bedrock-agentcore:CreateAgentRuntime"]}},
    "definitions": {
        "NetworkMode": {"type": "string", "enum": ["PUBLIC", "VPC"], "description": "prose"},
    },
    "properties": {
        "AgentRuntimeId": {"type": "string", "pattern": "^[a-z]+-[a-z0-9]{10}$"},
        "Description": {"type": "string", "description": "a property named like a keyword"},
        "NetworkMode": {"$ref": "#/definitions/NetworkMode"},
    },
    "required": ["NetworkMode"],
    "primaryIdentifier": ["/properties/AgentRuntimeId"],
    "readOnlyProperties": ["/properties/AgentRuntimeId"],
}
ROLE_SCHEMA = {
    "typeName": "AWS::IAM::Role",
    "properties": {"RoleName": {"type": "string"}, "Arn": {"type": "string"}},
    "primaryIdentifier": ["/properties/RoleName"],
    "readOnlyProperties": ["/properties/Arn"],
}
STS_REFERENCE = {
    "Name": "sts",
    "Version": "v1.0",
    "Actions": [
        {
            "Name": "AssumeRole",
            "Resources": [{"Name": "role"}],
            "Annotations": {"Properties": {"IsWrite": True, "IsList": False}},
            "SupportedBy": {"IAM Action Last Accessed": True},
        },
        {"Name": "GetCallerIdentity"},
    ],
    "Resources": [
        {"Name": "role", "ARNFormats": ["arn:${Partition}:iam::${Account}:role/${RoleName}"]}
    ],
    "ConditionKeys": [{"Name": "sts:ExternalId", "Types": ["String"]}],
    "Operations": [
        {
            "Name": "AssumeRole",
            "AuthorizedActions": [
                {"Name": "AssumeRole", "Service": "sts"},
                {
                    "Name": "PassRole",
                    "Service": "iam",
                    "Context": {"iam:PassedToService": ["sts.amazonaws.com"]},
                },
            ],
            "SDK": [{"Name": "sts", "Method": "assume_role", "Package": "Boto3"}],
        },
        {"Name": "GetCallerIdentity", "SDK": [{"Name": "sts", "Method": "get_caller_identity"}]},
    ],
}
# botocore's partitions.json in its form (format 1.1), with what the reduction drops
PARTITIONS = {
    "version": "1.1",
    "partitions": [
        {
            "id": "aws",
            "regionRegex": r"^(us|eu|ap)\-\w+\-\d+$",
            "regions": {
                "us-east-1": {"description": "US East (N. Virginia)"},
                "eu-west-1": {"description": "Europe (Ireland)"},
                "aws-global": {"description": "AWS Standard global region"},
            },
            "outputs": {"dnsSuffix": "amazonaws.com", "name": "aws", "supportsFIPS": True},
        },
        {
            "id": "aws-cn",
            "regionRegex": r"^cn\-\w+\-\d+$",
            "regions": {"cn-north-1": {"description": "China (Beijing)"}, "aws-cn-global": {}},
            "outputs": {"dnsSuffix": "amazonaws.com.cn", "name": "aws-cn"},
        },
    ],
}
ALLOW_ALL = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
DENY_SOME = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
    ],
}


def _policy_page(name: str, document: dict[str, Any], version: str = "v3") -> str:
    body = json.dumps(document, indent=2).replace('"', "&quot;").replace("{", "<span>{</span>", 1)
    return f"""<html><body><div id="main-col-body">
<h1 class="topictitle" id="{name}">{name}</h1>
<ul><li><p><b>Creation time</b>: February 06, 2015, 18:39 UTC
</p></li><li><p><b>Edited time:</b>  March 01, 2026, 09:05 UTC</p></li>
<li><p><b>ARN</b>:
<code class="code">arn:aws:iam::aws:policy/service-role/{name}</code></p></li></ul>
<h2 id="{name}-version">Policy version</h2><p><b>Policy version:</b> {version} (default)</p>
<h2 id="{name}-json">JSON policy document</h2>
<pre class="programlisting"><code class="json ">{body}</code></pre>
</div><div id="main-col-footer"></div></body></html>"""


def _reference_page(type_name: str, example: str | None, attributes: list[str]) -> str:
    anchor = "aws-resource-" + "-".join(part.lower() for part in type_name.split("::")[1:])
    shown = f'For example:</p><p> <code class="code">{example}</code> </p>' if example else "</p>"
    terms = "".join(
        f'<dt id="{name}-fn::getatt"><span class="term"><code class="code">{name}</code></span>'
        "</dt>"
        for name in attributes
    )
    return f"""<html><body><div id="main-col-body">
<h1 class="topictitle" id="{anchor}">{type_name}</h1>
<h2 id="{anchor}-return-values">Return values</h2><h3 id="{anchor}-return-values-ref">Ref</h3>
<p>Ref returns something. {shown}
<h3 id="{anchor}-return-values-fn--getatt">Fn::GetAtt</h3><dl>{terms}</dl>
</div><div id="main-col-footer"></div></body></html>"""


def _policy_listing(names: list[str]) -> tuple[str, str]:
    toc = {
        "contents": [
            {"title": "About", "href": "about-managed-policy-reference.html"},
            {
                "title": "AWS managed policies",
                "href": "policy-list.html",
                "contents": [{"title": name, "href": f"{name}.html"} for name in names],
            },
        ]
    }
    links = "".join(f'<a href="./{name}.html">{name}</a>' for name in names)
    page = (
        '<a href="./about-managed-policy-reference.html">About</a>'
        f'<div id="main-col-body">{links}</div><div id="main-col-footer"></div>'
    )
    return json.dumps(toc), page


class Upstream:
    """A directory that stands in for the three AWS hosts and botocore's partitions file."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.schemas: dict[str, Any] = {
            "aws-bedrockagentcore-runtime.json": RUNTIME_SCHEMA,
            "aws-iam-role.json": ROLE_SCHEMA,
            "aws-ec2-instance.json": {"typeName": "AWS::EC2::Instance", "properties": {}},
        }
        self.policies: dict[str, dict[str, Any]] = {"PolicyA": ALLOW_ALL, "PolicyB": DENY_SOME}
        self.sts: dict[str, Any] = json.loads(json.dumps(STS_REFERENCE))
        self.partitions: dict[str, Any] = json.loads(json.dumps(PARTITIONS))
        self.write()

    def put(self, relative: str, content: str | bytes) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)

    def write(self) -> None:
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, schema in self.schemas.items():
                bundle.writestr(name, json.dumps(schema, indent=2))
        self.put(f"{CFN_HOST}/CloudformationSchema.zip", archive.getvalue())
        self.put(
            f"{CFN_DOC_DIR}/aws-resource-bedrockagentcore-runtime.html",
            _reference_page(
                "AWS::BedrockAgentCore::Runtime", "arn:aws:x:runtime/abc", ["AgentRuntimeId"]
            ),
        )
        self.put(
            f"{CFN_DOC_DIR}/aws-resource-iam-role.html",
            _reference_page("AWS::IAM::Role", None, ["Arn"]),
        )
        self.put(f"{IAM_HOST}/v1/sts/sts.json", json.dumps(self.sts, indent=1))
        toc, page = _policy_listing(sorted(self.policies))
        self.put(f"{POLICY_DIR}/toc-contents.json", toc)
        self.put(f"{POLICY_DIR}/policy-list.html", page)
        for name, document in self.policies.items():
            self.put(f"{POLICY_DIR}/{name}.html", _policy_page(name, document))
        self.put(f"{GITHUB_HOST}{PARTITIONS_FILE_PATH}", json.dumps(self.partitions, indent=2))


@pytest.fixture
def upstream(tmp_path: Path) -> Upstream:
    return Upstream(tmp_path / "upstream")


@pytest.fixture
def plan(refresh: ModuleType) -> Any:
    return refresh.Plan(
        cloudformation_prefixes=("AWS::BedrockAgentCore::",),
        cloudformation_types=("AWS::IAM::Role",),
        iam_services=("sts",),
        managed_policy_documents=("PolicyA",),
        managed_policy_document_patterns=(),
    )


class Runner:
    def __init__(self, refresh: ModuleType, plan: Any, upstream: Upstream, data_dir: Path) -> None:
        self.refresh, self.plan, self.upstream, self.data_dir = refresh, plan, upstream, data_dir

    def __call__(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        argv = [
            "--offline-from",
            str(self.upstream.root),
            "--data-dir",
            str(self.data_dir),
            *arguments,
        ]
        code = self.refresh.run(argv, plan=self.plan, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def stored(self) -> dict[str, str]:
        return {
            path.relative_to(self.data_dir).as_posix(): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in sorted(self.data_dir.rglob("*"))
            if path.is_file()
        }


@pytest.fixture
def runner(refresh: ModuleType, plan: Any, upstream: Upstream, tmp_path: Path) -> Runner:
    run = Runner(refresh, plan, upstream, tmp_path / "data")
    code, out, err = run("--date", "2026-11-20")
    assert (code, err) == (0, ""), out + err
    return run


class TestHostAllowlist:
    @pytest.mark.parametrize(
        "url",
        [
            "https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip",
            "https://servicereference.us-east-1.amazonaws.com/v1/sts/sts.json",
            "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/toc-contents.json",
            "https://docs.aws.amazon.com:443/x",
        ],
    )
    def test_the_three_aws_hosts_are_allowed(self, refresh: ModuleType, url: str) -> None:
        assert refresh.check_url(url) == url

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com/CloudformationSchema.zip",
            "https://raw.githubusercontent.com/aws/x/main/y.json",
            "https://sts.amazonaws.com/?Action=GetCallerIdentity",
            "https://iam.amazonaws.com/",
            "https://docs.aws.amazon.com.evil.example/x",
            "https://evil.example/docs.aws.amazon.com/x",
            "https://docs.aws.amazon.com@evil.example/x",
            "https://user:secret@docs.aws.amazon.com/x",
            "https://docs.aws.amazon.com:8443/x",
            "https://docs.aws.amazon.com:notaport/x",
            "https://docs.aws.amazon.com./x",
            "http://docs.aws.amazon.com/x",
            "ftp://docs.aws.amazon.com/x",
            "file:///etc/passwd",
            "//docs.aws.amazon.com/x",
            "docs.aws.amazon.com/x",
            "",
        ],
    )
    def test_any_other_url_is_refused(self, refresh: ModuleType, url: str) -> None:
        with pytest.raises(refresh.DisallowedUrlError):
            refresh.check_url(url)

    def test_on_a_host_of_anyone_s_files_only_the_partitions_file_is_allowed(
        self, refresh: ModuleType
    ) -> None:
        url = f"https://{GITHUB_HOST}{PARTITIONS_FILE_PATH}"
        assert refresh.check_url(url) == url == refresh.PARTITIONS_URL
        for other in (
            f"https://{GITHUB_HOST}/boto/botocore/develop/botocore/data/endpoints.json",
            f"https://{GITHUB_HOST}/evil/botocore/develop/botocore/data/partitions.json",
            f"https://{GITHUB_HOST}{PARTITIONS_FILE_PATH}?token=x",
            f"https://{GITHUB_HOST}{PARTITIONS_FILE_PATH}#x",
            f"https://{GITHUB_HOST}/boto/botocore/develop/botocore/data/../../../../x/y/z",
            f"https://{GITHUB_HOST}/boto/botocore/develop/botocore/data/%2e%2e/partitions.json",
            f"https://{GITHUB_HOST}/",
        ):
            with pytest.raises(refresh.DisallowedUrlError, match="only"):
                refresh.check_url(other)
        handler = refresh._AllowlistRedirects()
        request = refresh.urllib.request.Request(url)
        with pytest.raises(refresh.DisallowedUrlError):
            handler.redirect_request(
                request, io.BytesIO(), 302, "Found", {}, f"https://{GITHUB_HOST}/evil/x/y.json"
            )

    def test_nothing_is_sent_to_a_refused_host(
        self, refresh: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_network(*args: object, **kwargs: object) -> None:
            raise AssertionError("a connection was attempted")

        monkeypatch.setattr(refresh.urllib.request.OpenerDirector, "open", no_network)
        with pytest.raises(refresh.DisallowedUrlError, match="example.com"):
            refresh.fetch_https("https://example.com/CloudformationSchema.zip")

    def test_a_redirect_to_another_host_is_refused(self, refresh: ModuleType) -> None:
        handler = refresh._AllowlistRedirects()
        request = refresh.urllib.request.Request("https://docs.aws.amazon.com/a")
        with pytest.raises(refresh.DisallowedUrlError):
            handler.redirect_request(
                request, io.BytesIO(), 302, "Found", {}, "https://evil.example/a"
            )
        with pytest.raises(refresh.DisallowedUrlError):
            handler.redirect_request(
                request, io.BytesIO(), 301, "Moved", {}, "http://docs.aws.amazon.com/a"
            )

    def test_the_offline_reader_keeps_the_allowlist(
        self, refresh: ModuleType, upstream: Upstream
    ) -> None:
        fetch = refresh.offline_fetcher(upstream.root)
        assert fetch(f"https://{IAM_HOST}/v1/sts/sts.json").startswith(b"{")
        upstream.put("example.com/x.json", "{}")
        with pytest.raises(refresh.DisallowedUrlError):
            fetch("https://example.com/x.json")
        with pytest.raises(refresh.RefreshError, match="no offline copy"):
            fetch(f"https://{IAM_HOST}/v1/kms/kms.json")

    def test_the_shipped_manifest_names_only_allowed_hosts(self, refresh: ModuleType) -> None:
        for entry in snapshots.manifest().files:
            refresh.check_url(entry.source_url)
        assert set(refresh.ALLOWED_HOSTS) == {CFN_HOST, IAM_HOST, DOCS_HOST, GITHUB_HOST}
        assert refresh.ALLOWED_PATHS == {GITHUB_HOST: frozenset({PARTITIONS_FILE_PATH})}


class TestWrite:
    def test_the_stored_forms(self, runner: Runner) -> None:
        stored = runner.stored()
        assert sorted(stored) == [
            "cloudformation/aws-bedrockagentcore-runtime.json",
            "cloudformation/aws-iam-role.json",
            "cloudformation/return-values.json",
            "iam/sts.json",
            "managed_policies/documents/PolicyA.json",
            "managed_policies/index.json",
            "manifest.json",
            "partitions/partitions.json",
        ]
        data = runner.data_dir
        schema = json.loads(
            (data / "cloudformation/aws-bedrockagentcore-runtime.json").read_text(encoding="utf-8")
        )
        assert schema == {
            "typeName": "AWS::BedrockAgentCore::Runtime",
            "definitions": {"NetworkMode": {"type": "string", "enum": ["PUBLIC", "VPC"]}},
            "properties": {
                "AgentRuntimeId": {"type": "string", "pattern": "^[a-z]+-[a-z0-9]{10}$"},
                "Description": {"type": "string"},
                "NetworkMode": {"$ref": "#/definitions/NetworkMode"},
            },
            "required": ["NetworkMode"],
            "primaryIdentifier": ["/properties/AgentRuntimeId"],
            "readOnlyProperties": ["/properties/AgentRuntimeId"],
        }
        assert json.loads(
            (data / "cloudformation/return-values.json").read_text(encoding="utf-8")
        ) == {
            "AWS::BedrockAgentCore::Runtime": {
                "ref_example": "arn:aws:x:runtime/abc",
                "getatt": ["AgentRuntimeId"],
            },
            "AWS::IAM::Role": {"ref_example": None, "getatt": ["Arn"]},
        }
        sts = json.loads((data / "iam/sts.json").read_text(encoding="utf-8"))
        assert "SupportedBy" not in sts["Actions"][0]
        assert sts["Actions"][0]["Resources"] == [{"Name": "role"}]
        # Operations keep what authorizes a call and lose the SDK method names
        assert sts["Operations"] == [
            {
                "Name": "AssumeRole",
                "AuthorizedActions": [
                    {"Name": "AssumeRole", "Service": "sts"},
                    {
                        "Name": "PassRole",
                        "Service": "iam",
                        "Context": {"iam:PassedToService": ["sts.amazonaws.com"]},
                    },
                ],
            },
            {"Name": "GetCallerIdentity", "AuthorizedActions": []},
        ]
        assert "SDK" not in (data / "iam/sts.json").read_text(encoding="utf-8")
        assert json.loads((data / "managed_policies/index.json").read_text(encoding="utf-8")) == {
            "allow_only": ["PolicyA"],
            "has_deny": ["PolicyB"],
        }
        # The Regions each partition's own pattern matches, its URL suffix, and nothing else
        assert json.loads((data / "partitions/partitions.json").read_text(encoding="utf-8")) == {
            "aws": {"regions": ["eu-west-1", "us-east-1"], "url_suffix": "amazonaws.com"},
            "aws-cn": {"regions": ["cn-north-1"], "url_suffix": "amazonaws.com.cn"},
        }
        policy = json.loads(
            (data / "managed_policies/documents/PolicyA.json").read_text(encoding="utf-8")
        )
        assert policy == {
            "name": "PolicyA",
            "arn": "arn:aws:iam::aws:policy/service-role/PolicyA",
            "version": "v3",
            "created": "2015-02-06T18:39:00Z",
            "edited": "2026-03-01T09:05:00Z",
            "document": ALLOW_ALL,
        }

    def test_the_manifest(self, runner: Runner) -> None:
        manifest = json.loads((runner.data_dir / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["retrieved"] == "2026-11-20" and manifest["format"] == 1
        stored = runner.stored()
        assert {entry["path"]: entry["sha256"] for entry in manifest["files"]} == {
            path: digest for path, digest in stored.items() if path != "manifest.json"
        }
        for entry in manifest["files"]:
            assert entry["retrieved"] == "2026-11-20" and entry["source_url"].startswith("https://")
            assert entry["transform"] in manifest["transforms"] and entry["describes"]
        by_path = {entry["path"]: entry for entry in manifest["files"]}
        runtime = by_path["cloudformation/aws-bedrockagentcore-runtime.json"]
        assert runtime["source_member"] == "aws-bedrockagentcore-runtime.json"
        assert (
            len(runtime["upstream_sha256"]) == 64
            and runtime["upstream_sha256"] != runtime["sha256"]
        )
        partitions = by_path["partitions/partitions.json"]
        assert partitions["source_url"] == f"https://{GITHUB_HOST}{PARTITIONS_FILE_PATH}"
        upstream = (runner.upstream.root / GITHUB_HOST / PARTITIONS_FILE_PATH[1:]).read_bytes()
        assert partitions["upstream_sha256"] == hashlib.sha256(upstream).hexdigest()
        assert manifest["allowed_paths"] == {GITHUB_HOST: [PARTITIONS_FILE_PATH]}

    def test_writing_twice_gives_the_same_bytes(self, runner: Runner) -> None:
        before = runner.stored()
        assert runner("--date", "2026-11-20")[0] == 0
        assert runner.stored() == before

    def test_a_file_that_left_the_snapshot_is_removed(
        self, runner: Runner, plan: Any, refresh: ModuleType
    ) -> None:
        runner.plan = refresh.Plan(
            cloudformation_prefixes=plan.cloudformation_prefixes,
            cloudformation_types=(),
            iam_services=plan.iam_services,
            managed_policy_documents=(),
            managed_policy_document_patterns=(),
        )
        assert runner("--date", "2026-12-20")[0] == 0
        stored = runner.stored()
        assert "cloudformation/aws-iam-role.json" not in stored
        assert "managed_policies/documents/PolicyA.json" not in stored
        assert "iam/sts.json" in stored


class TestCheck:
    def test_no_drift(self, runner: Runner) -> None:
        before = runner.stored()
        code, out, err = runner("--check")
        assert (code, err) == (0, "") and out.startswith("no drift: 7 files")
        assert runner.stored() == before

    def test_a_changed_byte_upstream_is_drift(self, runner: Runner) -> None:
        runner.upstream.sts["Actions"][1]["Name"] = "GetCallerIdentitz"
        runner.upstream.write()
        before = runner.stored()
        code, out, err = runner("--check")
        assert code == 1 and err == ""
        assert "iam/sts.json: changed upstream since 2026-11-20" in out
        assert (
            "- /Actions[GetCallerIdentity]/Name=" in out
            and "+ /Actions[GetCallerIdentitz]/Name=" in out
        )
        assert "cloudformation/" not in out
        assert runner.stored() == before, "--check must not write"

    def test_a_changed_byte_in_a_stored_file_is_reported(self, runner: Runner) -> None:
        target = runner.data_dir / "cloudformation" / "aws-iam-role.json"
        raw = bytearray(target.read_bytes())
        raw[10] ^= 0x01
        target.write_bytes(bytes(raw))
        code, out, _ = runner("--check")
        assert code == 1
        assert "cloudformation/aws-iam-role.json: the stored bytes do not match the manifest" in out

    def test_stored_files_and_manifest_must_list_the_same_files(self, runner: Runner) -> None:
        (runner.data_dir / "iam" / "extra.json").write_text("{}", encoding="utf-8")
        (runner.data_dir / "managed_policies" / "index.json").unlink()
        code, out, _ = runner("--check")
        assert code == 1
        assert "iam/extra.json: stored but not listed in the manifest" in out
        assert "managed_policies/index.json: listed in the manifest but not stored" in out

    def test_a_new_managed_policy_and_a_new_deny_are_drift(self, runner: Runner) -> None:
        runner.upstream.policies["PolicyC"] = ALLOW_ALL
        runner.upstream.policies["PolicyA"] = DENY_SOME
        runner.upstream.write()
        code, out, _ = runner("--check")
        assert code == 1
        assert "managed_policies/index.json: changed upstream" in out
        assert '+ /allow_only[]="PolicyC"' in out and '+ /has_deny[]="PolicyA"' in out
        assert "managed_policies/documents/PolicyA.json: changed upstream" in out

    def test_a_new_resource_type_is_drift(self, runner: Runner) -> None:
        runner.upstream.schemas["aws-bedrockagentcore-portal.json"] = {
            "typeName": "AWS::BedrockAgentCore::Portal",
            "properties": {"Name": {"type": "string"}},
        }
        runner.upstream.write()
        runner.upstream.put(
            f"{CFN_DOC_DIR}/aws-resource-bedrockagentcore-portal.html",
            _reference_page("AWS::BedrockAgentCore::Portal", None, []),
        )
        code, out, _ = runner("--check")
        assert code == 1
        assert (
            "cloudformation/aws-bedrockagentcore-portal.json: new, CloudFormation resource" in out
        )

    def test_a_new_region_is_drift(self, runner: Runner) -> None:
        runner.upstream.partitions["partitions"][0]["regions"]["ap-new-1"] = {"description": "x"}
        runner.upstream.write()
        code, out, _ = runner("--check")
        assert code == 1
        assert "partitions/partitions.json: changed upstream since 2026-11-20" in out
        assert '+ /aws/regions[]="ap-new-1"' in out

    def test_what_the_reduction_drops_is_no_drift(self, runner: Runner) -> None:
        """A new description, output or global endpoint changes no stored byte."""
        (aws, _) = runner.upstream.partitions["partitions"]
        aws["regions"]["us-east-1"]["description"] = "renamed"
        aws["regions"]["aws-new-global"] = {}
        aws["outputs"]["supportsDualStack"] = True
        runner.upstream.write()
        code, out, _ = runner("--check")
        assert code == 0 and out.startswith("no drift")

    def test_a_missing_manifest_is_reported(self, runner: Runner) -> None:
        (runner.data_dir / "manifest.json").unlink()
        code, out, _ = runner("--check")
        assert code == 1 and "missing or empty manifest" in out


class TestFailures:
    def test_an_upstream_file_that_cannot_be_fetched_is_an_error(self, runner: Runner) -> None:
        (runner.upstream.root / IAM_HOST / "v1" / "sts" / "sts.json").unlink()
        before = runner.stored()
        for arguments in (("--check",), ()):
            code, out, err = runner(*arguments)
            assert code == 2 and out == "" and "sts.json" in err
        assert runner.stored() == before, "a failed refresh must not leave a half-written snapshot"

    def test_an_incomplete_policy_list_is_an_error(self, runner: Runner) -> None:
        toc, _ = _policy_listing(["PolicyA"])
        runner.upstream.put(f"{POLICY_DIR}/toc-contents.json", toc)
        code, _, err = runner("--check")
        assert code == 2 and "would not hold all the reference lists" in err and "PolicyB" in err

    @pytest.mark.parametrize(
        "operations",
        [
            [{"AuthorizedActions": []}],
            [{"Name": "AssumeRole", "AuthorizedActions": [{"Name": "AssumeRole"}]}],
            [{"Name": "AssumeRole", "AuthorizedActions": ["sts:AssumeRole"]}],
            [
                {
                    "Name": "AssumeRole",
                    "AuthorizedActions": [
                        {"Name": "PassRole", "Service": "iam", "Context": {"k": "not a list"}}
                    ],
                }
            ],
            {"AssumeRole": []},
        ],
    )
    def test_operations_in_a_shape_the_script_does_not_read_are_an_error(
        self, runner: Runner, operations: Any
    ) -> None:
        runner.upstream.sts["Operations"] = operations
        runner.upstream.write()
        before = runner.stored()
        code, out, err = runner("--check")
        assert code == 2 and out == "" and "IAM service reference for sts" in err
        assert runner.stored() == before

    def test_a_service_without_operations_stores_an_empty_list(self, runner: Runner) -> None:
        del runner.upstream.sts["Operations"]
        runner.upstream.write()
        assert runner("--date", "2026-11-20")[0] == 0
        sts = json.loads((runner.data_dir / "iam/sts.json").read_text(encoding="utf-8"))
        assert sts["Operations"] == []

    def test_a_policy_page_without_a_document_is_an_error(self, runner: Runner) -> None:
        runner.upstream.put(
            f"{POLICY_DIR}/PolicyB.html", '<h1 class="topictitle" id="PolicyB">PolicyB</h1>'
        )
        code, _, err = runner("--check")
        assert code == 2 and "managed policy page PolicyB" in err

    def test_a_policy_to_store_in_full_must_exist(
        self, runner: Runner, refresh: ModuleType, plan: Any
    ) -> None:
        runner.plan = refresh.Plan(
            cloudformation_prefixes=plan.cloudformation_prefixes,
            cloudformation_types=plan.cloudformation_types,
            iam_services=plan.iam_services,
            managed_policy_documents=("PolicyA", "RetiredPolicy"),
            managed_policy_document_patterns=(),
        )
        code, _, err = runner("--check")
        assert code == 2 and "RetiredPolicy" in err

    @pytest.mark.parametrize(
        ("edit", "message"),
        [
            (lambda data: data.update(version="2.0"), "format version '2.0'"),
            (lambda data: data.update(partitions=[]), "no list of partitions"),
            (
                lambda data: data["partitions"][0]["regions"].update({"us-east2-1": {}}),
                "'us-east2-1' of aws does not have the shape of a Region code",
            ),
            (
                lambda data: data["partitions"][0].update(regionRegex="^(us"),
                "the regionRegex of aws is not one",
            ),
            (lambda data: data["partitions"].pop(0), "no partition aws"),
            (lambda data: data["partitions"][1]["outputs"].pop("dnsSuffix"), "dnsSuffix"),
            (lambda data: data["partitions"].append(data["partitions"][1]), "listed twice"),
        ],
        ids=["format", "empty", "shape", "regex", "no-aws", "suffix", "twice"],
    )
    def test_partitions_in_a_form_the_script_does_not_read_are_an_error(
        self, runner: Runner, edit: Any, message: str
    ) -> None:
        edit(runner.upstream.partitions)
        runner.upstream.write()
        before = runner.stored()
        code, out, err = runner("--check")
        assert code == 2 and out == "" and message in err, err
        assert runner.stored() == before

    def test_a_bad_date_is_a_usage_error(self, runner: Runner) -> None:
        code, _, err = runner("--date", "yesterday")
        assert code == 2 and "--date" in err


class TestScript:
    def test_it_uses_the_standard_library_only_and_starts_no_program(self) -> None:
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0
                imported.add((node.module or "").split(".")[0])
        assert imported <= set(sys.stdlib_module_names), imported - set(sys.stdlib_module_names)
        assert not imported & {
            "subprocess",
            "os",
            "shutil",
            "ctypes",
            "multiprocessing",
            "socket",
            "importlib",
            "runpy",
        }
        # No module is imported by name at run time, so no AWS SDK either
        called = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert not called & {"__import__", "exec", "eval"}
        source = SCRIPT.read_text(encoding="utf-8")
        for needle in (
            "AWS_ACCESS_KEY",
            "AWS_SECRET",
            "AWS_PROFILE",
            "AWS_SESSION",
            "environ",
            ".aws/",
            "boto3",
            "import botocore",
        ):
            assert needle not in source, needle

    def test_the_default_plan_is_what_ships(self, refresh: ModuleType) -> None:
        plan = refresh.DEFAULT_PLAN
        assert set(plan.cloudformation_types) <= set(snapshots.cloudformation_types())
        assert set(plan.iam_services) == set(snapshots.iam_services())
        assert set(plan.managed_policy_documents) <= set(snapshots.vendored_managed_policies())
        assert (
            refresh.default_data_dir()
            == REPO / "src" / "threatcode" / "agentcore" / "data" / "snapshots"
        )
        assert {name for name, _ in snapshots.manifest().transforms} <= set(refresh.TRANSFORMS)

    def test_the_shipped_manifest_says_what_the_script_says(self, refresh: ModuleType) -> None:
        """The manifest is written by the script; its wording may not be edited apart from it."""
        manifest = snapshots.manifest()
        used = {entry.transform for entry in manifest.files}
        assert dict(manifest.transforms) == {name: refresh.TRANSFORMS[name] for name in used}
        assert used == set(refresh.TRANSFORMS), "a transform nothing uses is left in the script"

    def test_what_is_kept_and_what_is_dropped_is_written_down(self, refresh: ModuleType) -> None:
        schema, iam = refresh.TRANSFORMS["cfn-schema-v1"], refresh.TRANSFORMS["iam-service-v2"]
        # dropped, and said so, with the reason
        assert "additionalIdentifiers" in schema and "which the analysis does not read" in schema
        for path in ("cloudformation/aws-bedrockagentcore-browsercustom.json", "iam/sts.json"):
            assert b"additionalIdentifiers" not in snapshots.read_snapshot_file(path)
        # kept: which actions authorize an operation
        assert "Operations (Name, AuthorizedActions" in iam and "SDK" in iam
        for service in snapshots.iam_services():
            stored = json.loads(snapshots.read_snapshot_file(f"iam/{service}.json"))
            assert isinstance(stored["Operations"], list) and stored["Operations"], service
            assert all(set(op) == {"Name", "AuthorizedActions"} for op in stored["Operations"])

    def test_the_managed_policy_index_does_not_claim_to_be_complete(
        self, refresh: ModuleType
    ) -> None:
        (index,) = (
            entry for entry in snapshots.manifest().files if entry.kind == "managed-policy-index"
        )
        transform = refresh.TRANSFORMS["managed-policy-index-v1"]
        for text in (index.describes, transform):
            lowered = text.lower()
            assert "all " not in lowered and "every aws managed policy in" not in lowered, text
        assert "Not every AWS managed policy" in index.describes
        assert "not a list of every AWS managed policy" in transform
        assert "unknown, not customer managed" in transform
        assert (
            f"The {len(snapshots.managed_policy_names())} AWS managed policies" in index.describes
        )

    def test_the_changelog_does_not_claim_the_index_is_complete(self) -> None:
        """The release notes describe the index as the reference's list, as the manifest does."""
        changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
        assert re.search(r"\ball [\d,]+ AWS managed policies", changelog) is None
        assert "AWS managed policies that AWS's managed policy reference lists" in changelog
        assert "is not a list of every AWS managed policy" in changelog
        assert "a policy that is not in the index is unknown" in changelog

    def test_the_shipped_files_are_in_the_scripts_canonical_form(self, refresh: ModuleType) -> None:
        for entry in snapshots.manifest().files:
            raw = snapshots.read_snapshot_file(entry.path)
            assert refresh.canonical_json(json.loads(raw)) == raw, entry.path


class TestWorkflow:
    def test_it_checks_monthly_and_cannot_write(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        triggers = workflow.get("on", workflow.get(True))
        (schedule,) = triggers["schedule"]
        minute, hour, day, month, weekday = schedule["cron"].split()
        assert (
            minute.isdigit() and hour.isdigit() and day.isdigit() and (month, weekday) == ("*", "*")
        )
        assert set(triggers) <= {"schedule", "workflow_dispatch"}
        assert workflow["permissions"] == {"contents": "read"}
        commands: list[str] = []
        for job in workflow["jobs"].values():
            assert "permissions" not in job
            for step in job["steps"]:
                assert not step.get("uses", "").startswith(("peter-evans/", "stefanzweifel/")), step
                if "uses" in step and "checkout" in step["uses"]:
                    assert step["with"]["persist-credentials"] is False
                commands.append(step.get("run", ""))
        assert any("scripts/refresh_agentcore_data.py --check" in command for command in commands)
        joined = "\n".join(commands)
        for forbidden in (
            "git push",
            "git commit",
            "git add",
            "gh pr",
            "gh issue",
            "aws ",
            "secrets.",
        ):
            assert forbidden not in joined and forbidden not in text.replace("# ", ""), forbidden
