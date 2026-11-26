"""Tests for filesystem scanner."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_formatters import agent_reports
from tests.test_parsers.test_input_hardening import UNLOADABLE
from tests.test_parsers.test_lockfile import LOADED_BY_THE_PARSER
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.scanner.fs import _is_dockerfile, _is_iac_candidate, scan_filesystem


class TestHelpers:
    def test_is_dockerfile(self) -> None:
        assert _is_dockerfile("Dockerfile")
        assert _is_dockerfile("dockerfile")
        assert _is_dockerfile("Dockerfile.prod")
        assert _is_dockerfile("app.dockerfile")
        assert not _is_dockerfile("README.md")
        assert not _is_dockerfile("main.py")

    def test_is_iac_candidate(self, tmp_path: Path) -> None:
        tf = tmp_path / "main.tf"
        tf.touch()
        assert _is_iac_candidate(tf)

        yml = tmp_path / "deploy.yml"
        yml.touch()
        assert _is_iac_candidate(yml)

        py = tmp_path / "main.py"
        py.touch()
        assert not _is_iac_candidate(py)


class TestScanFilesystem:
    def test_discovers_lockfiles(self, tmp_path: Path) -> None:
        req = tmp_path / "requirements.txt"
        req.write_text("flask==2.3.0\n")

        # Only run vuln scanner (will warn about missing DB but still returns structure)
        result = scan_filesystem(tmp_path, scanners=("vuln",))
        assert result["lockfiles_found"] == 1
        assert result["target"] == str(tmp_path.resolve())

    def test_discovers_iac_files(self, tmp_path: Path) -> None:
        tf = tmp_path / "main.tf"
        tf.write_text('resource "aws_s3_bucket" "b" { bucket = "test" }\n')

        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["iac_files_found"] >= 1

    def test_skips_configured_dirs(self, tmp_path: Path) -> None:
        # Create a file inside node_modules — should be skipped
        nm = tmp_path / "node_modules" / "pkg"
        nm.mkdir(parents=True)
        (nm / "package-lock.json").write_text("{}")

        # Create a file outside — should be found
        (tmp_path / "requirements.txt").write_text("flask==2.3.0\n")

        result = scan_filesystem(tmp_path, scanners=("vuln",))
        assert result["lockfiles_found"] == 1  # only requirements.txt

    def test_not_a_directory_raises(self, tmp_path: Path) -> None:
        f = tmp_path / "file.txt"
        f.write_text("hello")
        with pytest.raises(Exception, match="not a directory"):
            scan_filesystem(f)

    def test_empty_directory(self, tmp_path: Path) -> None:
        result = scan_filesystem(tmp_path, scanners=("vuln",))
        assert result["files_scanned"] == 0
        assert result["lockfiles_found"] == 0

    def test_secret_scanner_runs(self, tmp_path: Path) -> None:
        # Create a file with a potential secret
        f = tmp_path / "config.py"
        f.write_text('AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scan_filesystem(tmp_path, scanners=("secret",))
        assert "secret" in result
        assert isinstance(result["secret"]["findings"], list)

    def test_multiple_scanners(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text("flask==2.3.0\n")
        result = scan_filesystem(tmp_path, scanners=("vuln", "secret"))
        assert "vuln" in result
        assert "secret" in result


class TestMcpConfigDiscovery:
    def test_same_pass_as_iac_threat_model(self) -> None:
        """A Cursor MCP config inside a dot-directory is scanned with the Kubernetes manifest."""
        project = Path(__file__).parent.parent / "fixtures" / "mcp" / "project"
        result = scan_filesystem(project, scanners=("misconfig",))
        findings = result["misconfig"]["findings"]
        rule_ids = {f["rule_id"] for f in findings}
        assert {"MCP_PLAINTEXT_TRANSPORT", "MCP_SECRET_IN_CONFIG"} <= rule_ids
        assert any(f["resource_type"].startswith("kubernetes_") for f in findings)
        assert result["iac_files_found"] == 2

    @pytest.mark.parametrize("client_dir", [".cursor", ".vscode"])
    def test_discovers_project_mcp_json(self, tmp_path: Path, client_dir: str) -> None:
        (tmp_path / client_dir).mkdir()
        (tmp_path / client_dir / "mcp.json").write_text(
            '{"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}}'
        )
        # Other files in the client directory are not treated as IaC
        (tmp_path / client_dir / "settings.json").write_text('{"editor.tabSize": 2}')
        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["iac_files_found"] == 1
        assert [f["rule_id"] for f in result["misconfig"]["findings"]] == ["MCP_UNPINNED_PACKAGE"]

    def test_other_dot_directories_still_skipped(self, tmp_path: Path) -> None:
        (tmp_path / ".idea").mkdir()
        (tmp_path / ".idea" / "mcp.json").write_text('{"mcpServers": {"a": {"command": "x"}}}')
        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["iac_files_found"] == 0


class TestMultiDocumentManifests:
    def test_fs_reports_findings_in_multi_document_manifest(self, tmp_path: Path) -> None:
        """Regression: a multi-document manifest was skipped and the scan reported no issues."""
        fixture = Path(__file__).parent.parent / "fixtures" / "kubernetes" / "multi_resource.yml"
        (tmp_path / "multi_resource.yml").write_text(fixture.read_text())
        result = scan_filesystem(tmp_path, scanners=("misconfig",), no_llm=True)
        assert result["misconfig"]["total_threats"] > 0
        rule_ids = {f["rule_id"] for f in result["misconfig"]["findings"]}
        assert {"K8S_CLUSTER_ADMIN_BINDING", "K8S_WILDCARD_RBAC_VERBS"} <= rule_ids


INSECURE_STACK = Path(__file__).parent.parent / "fixtures" / "cloudformation" / "insecure_stack.yml"

# Recognized as CloudFormation and parsed without complaint; building the graph for it
# raises, which the fixture below arranges. No input does that by itself any more: a
# resource whose Properties are a list is reported as unknown, not as a crash. The
# scanner must still count and name a file on which a stage after parsing fails.
UNANALYZABLE_RESOURCE = "GraphBuildingFailsOnThis"
UNANALYZABLE_TEMPLATE = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    f"  {UNANALYZABLE_RESOURCE}:\n"
    "    Type: AWS::S3::Bucket\n"
    "    Properties:\n"
    "      BucketName: example-uploads\n"
)


@pytest.fixture(autouse=True)
def _graph_building_fails_on_the_unanalyzable_template(monkeypatch: pytest.MonkeyPatch) -> None:
    from threatcode.ir.graph import InfraGraph
    from threatcode.parsers.base import ParsedOutput

    build = InfraGraph.from_parsed

    def from_parsed(parsed: ParsedOutput) -> InfraGraph:
        if any(resource.address == UNANALYZABLE_RESOURCE for resource in parsed.resources):
            raise AttributeError("'list' object has no attribute 'get'")
        return build(parsed)

    monkeypatch.setattr(InfraGraph, "from_parsed", staticmethod(from_parsed))


RAW_TERRAFORM_STATE = '{"version": 4, "serial": 1, "lineage": "abc", "resources": []}'


def _run_fs(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    """Run ``threatcode fs`` in-process and return (exit code, stdout, stderr)."""
    from threatcode.cli import cli

    code = 0
    try:
        cli.main(args=["fs", *args], prog_name="threatcode", standalone_mode=False)
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestUnanalyzableFiles:
    """A file the misconfig scanner fails on is counted and named, never passed over."""

    def test_failed_file_is_in_the_structured_result(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.yml"
        bad.write_text(UNANALYZABLE_TEMPLATE)

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert misconfig["iac_files_failed"] == 1
        assert misconfig["failed_files"] == [
            {
                "source_file": str(bad.resolve()),
                "error": "AttributeError: 'list' object has no attribute 'get'",
            }
        ]
        assert misconfig["total_threats"] == 0 and misconfig["findings"] == []

    def test_other_files_are_still_analyzed(self, tmp_path: Path) -> None:
        (tmp_path / "a_bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        (tmp_path / "b_good.yml").write_text(INSECURE_STACK.read_text())
        (tmp_path / "c_bad.yml").write_text(UNANALYZABLE_TEMPLATE)

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert [Path(f["source_file"]).name for f in misconfig["failed_files"]] == [
            "a_bad.yml",
            "c_bad.yml",
        ]
        assert misconfig["iac_files_failed"] == 2
        assert misconfig["total_threats"] > 0
        assert {Path(f["source_file"]).name for f in misconfig["findings"]} == {"b_good.yml"}
        assert misconfig["resources_scanned"] == 5

    def test_clean_run_reports_no_failures(self, tmp_path: Path) -> None:
        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert misconfig["iac_files_failed"] == 0
        assert misconfig["failed_files"] == []

    def test_failure_at_each_stage_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode.engine.hybrid import HybridEngine

        # Parsing fails: a recognized input that ThreatCode refuses
        (tmp_path / "state.json").write_text(RAW_TERRAFORM_STATE)
        # Building the graph fails
        (tmp_path / "template.yml").write_text(UNANALYZABLE_TEMPLATE)
        # Analysis fails, for this one file only
        (tmp_path / "crash.yml").write_text(INSECURE_STACK.read_text())
        (tmp_path / "fine.yml").write_text(INSECURE_STACK.read_text())
        analyze = HybridEngine.analyze
        calls: list[str] = []

        def crash_on_one_file(self: HybridEngine, graph: object, input_file: str = "") -> object:
            calls.append(Path(input_file).name)
            if Path(input_file).name == "crash.yml":
                raise RuntimeError("simulated analysis crash")
            return analyze(self, graph, input_file=input_file)  # type: ignore[arg-type]

        monkeypatch.setattr(HybridEngine, "analyze", crash_on_one_file)
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert sorted(calls) == ["crash.yml", "fine.yml"]
        errors = {Path(f["source_file"]).name: f["error"] for f in misconfig["failed_files"]}
        assert sorted(errors) == ["crash.yml", "state.json", "template.yml"]
        assert errors["crash.yml"] == "RuntimeError: simulated analysis crash"
        assert errors["template.yml"].startswith("AttributeError: ")
        assert errors["state.json"].startswith("ParseError: state.json is a Terraform state file.")
        assert "not supported yet" in errors["state.json"]
        assert {Path(f["source_file"]).name for f in misconfig["findings"]} == {"fine.yml"}

    def test_hostile_yaml_is_reported(self, tmp_path: Path) -> None:
        (tmp_path / "loop.yml").write_text("a: &a [*a]\n")
        (tmp_path / "deep.json").write_text("[" * 300 + "]" * 300)
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        errors = {Path(f["source_file"]).name: f["error"] for f in misconfig["failed_files"]}
        assert sorted(errors) == ["deep.json", "loop.yml"]
        assert "contains itself" in errors["loop.yml"]
        assert "levels deep" in errors["deep.json"]

    def test_files_that_are_not_iac_are_not_failures(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text('{"name": "app", "version": "1.0.0"}')
        (tmp_path / "tsconfig.json").write_text("{\n  // comments make this invalid JSON\n}\n")
        (tmp_path / "ci.yml").write_text("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n")
        (tmp_path / "pipeline.yml").write_text("job:\n  script: !reference [.setup, script]\n")
        (tmp_path / "broken.yaml").write_text("key: [unclosed\n")
        (tmp_path / "variables.tf").write_text('variable "region" {}\n')

        result = scan_filesystem(tmp_path, scanners=("misconfig",))

        assert result["iac_files_found"] == 6
        assert result["misconfig"]["failed_files"] == []
        assert result["misconfig"]["iac_files_failed"] == 0

    def test_error_text_is_one_bounded_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode.engine.hybrid import HybridEngine

        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())

        def crash(self: HybridEngine, graph: object, input_file: str = "") -> None:
            raise RuntimeError("first line\nsecond line\t" + "x" * 2000)

        monkeypatch.setattr(HybridEngine, "analyze", crash)
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        error = misconfig["failed_files"][0]["error"]
        assert error.startswith("RuntimeError: first line second line xxx")
        assert len(error) == 500 and error.endswith("...")
        assert len(error.splitlines()) == 1

    def test_has_issues_is_decided_by_findings_alone(self, tmp_path: Path) -> None:
        """A failed file is not a finding; the CLI gives it an exit code of its own."""
        (tmp_path / "bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["misconfig"]["iac_files_failed"] == 1
        assert result["has_issues"] is False


class TestUnanalyzableFilesInCli:
    def test_one_stderr_line_names_the_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "infra").mkdir()
        bad = tmp_path / "infra" / "bad.yml"
        bad.write_text(UNANALYZABLE_TEMPLATE)

        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")

        lines = [line for line in stderr.splitlines() if "could not be analyzed" in line]
        assert lines == [
            f"[misconfig] 1 IaC file could not be analyzed: {Path('infra') / 'bad.yml'} "
            "(see failed_files in the output)"
        ]
        # The JSON on stdout carries the file and the error
        misconfig = json.loads(stdout)["misconfig"]
        assert misconfig["iac_files_failed"] == 1
        assert misconfig["failed_files"][0]["source_file"] == str(bad.resolve())
        assert misconfig["failed_files"][0]["error"].startswith("AttributeError")
        # No findings, but the scan left a file out
        assert code == 3

    def test_output_file_carries_the_failures(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        (project / "good.yml").write_text(INSECURE_STACK.read_text())
        out = tmp_path / "result.json"

        code, _stdout, stderr = _run_fs(
            capsys, str(project), "--scanners", "misconfig", "--output", str(out)
        )

        written = json.loads(out.read_text())
        assert [Path(f["source_file"]).name for f in written["misconfig"]["failed_files"]] == [
            "bad.yml"
        ]
        assert "[misconfig] 1 IaC file could not be analyzed: bad.yml" in stderr
        assert code == 3  # good.yml has findings, and bad.yml was left out

    def test_no_line_when_nothing_failed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        _code, _stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")
        assert "could not be analyzed" not in stderr

    def test_long_list_is_cut_short(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for index in range(13):
            (tmp_path / f"bad_{index:02}.yml").write_text(UNANALYZABLE_TEMPLATE)

        _code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")

        lines = [line for line in stderr.splitlines() if "could not be analyzed" in line]
        assert len(lines) == 1
        assert lines[0].startswith("[misconfig] 13 IaC files could not be analyzed: bad_00.yml, ")
        assert "bad_09.yml and 3 more (see failed_files in the output)" in lines[0]
        assert "bad_10.yml" not in lines[0]
        # The output still lists every one of them
        assert len(json.loads(stdout)["misconfig"]["failed_files"]) == 13

    def test_file_name_cannot_break_the_line(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        try:
            (tmp_path / "bad\nname\x1b[31m.yml").write_text(UNANALYZABLE_TEMPLATE)
        except OSError:
            pytest.skip("this file system does not allow control characters in file names")

        _code, _stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")

        lines = [line for line in stderr.split("\n") if "could not be analyzed" in line]
        assert lines == [
            "[misconfig] 1 IaC file could not be analyzed: bad?name?[31m.yml "
            "(see failed_files in the output)"
        ]

    def test_repository_scan_names_files_without_the_clone_directory(self) -> None:
        """``threatcode repo`` reports the URL as its target; the clone directory is gone."""
        from threatcode.cli import _unanalyzed_files_line

        result = {
            "target": "https://example.com/acme/infra.git",
            "misconfig": {
                "failed_files": [
                    {"source_file": "/tmp/threatcode-repo-x1/stacks/bad.yml", "error": "E: x"},
                    {"source_file": "/tmp/threatcode-repo-x1/state.json", "error": "E: y"},
                ]
            },
        }
        assert _unanalyzed_files_line(result, "misconfig") == (
            "[misconfig] 2 IaC files could not be analyzed: bad.yml, state.json "
            "(see failed_files in the output)"
        )

    def test_no_line_without_a_misconfig_section(self) -> None:
        from threatcode.cli import _unanalyzed_files_line

        without = {"target": "/x", "secret": {"total_secrets": 0}}
        assert _unanalyzed_files_line(without, "misconfig") is None
        assert (
            _unanalyzed_files_line({"target": "/x", "misconfig": {"findings": []}}, "misconfig")
            is None
        )

    def test_no_line_for_a_scanner_that_lists_no_files(self) -> None:
        """Only the scanners that analyze files one at a time have files to name."""
        from threatcode.cli import _unanalyzed_files_line

        failed = [{"source_file": "/x/a.py", "error": "E: x"}]
        result = {"target": "/x", "secret": {"total_secrets": 0, "failed_files": failed}}
        assert _unanalyzed_files_line(result, "secret") is None


# -- Files that cannot be loaded --------------------------------------------------------

PUBLIC_BUCKET = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  PublicBucket:\n"
    "    Type: AWS::S3::Bucket\n"
    "    Properties:\n"
    "      AccessControl: PublicRead\n"
)

# The template of the review: a Rules section that uses a rule-specific intrinsic
RULES_SECTION = (
    "Rules:\n"
    "  StageIsKnown:\n"
    "    Assertions:\n"
    "      - Assert: !Contains [[dev, prod], !Ref Stage]\n"
)

HELM_TEMPLATE = (
    "apiVersion: apps/v1\n"
    "kind: Deployment\n"
    "metadata:\n"
    '  name: {{ include "demo.fullname" . }}\n'
    "spec:\n"
    "  template:\n"
    "    spec:\n"
    "      hostNetwork: true\n"
    "      containers:\n"
    "        - name: app\n"
    '          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"\n'
    "          securityContext:\n"
    "            privileged: true\n"
)


def _misconfig(target: Path) -> dict[str, Any]:
    result: dict[str, Any] = scan_filesystem(target, scanners=("misconfig",))["misconfig"]
    return result


def _failed(misconfig: dict[str, Any], root: Path) -> dict[str, str]:
    """Each failed file, by its path below ``root``, with its error."""
    return {
        Path(f["source_file"]).relative_to(root.resolve()).as_posix(): f["error"]
        for f in misconfig["failed_files"]
    }


@pytest.fixture
def no_helm_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """Render charts with the built-in fallback, whether or not Helm is installed."""
    monkeypatch.setattr("threatcode.parsers.helm.shutil.which", lambda name: None)


class TestUnloadableFiles:
    """A file fs would have analyzed, had it loaded, is named as failed.

    A file that does not load never reaches a detector, so what decides is its text.
    """

    def test_template_with_an_unknown_tag_is_named(self, tmp_path: Path) -> None:
        (tmp_path / "stack.yml").write_text(PUBLIC_BUCKET + "      BucketName: !Frobnicate x\n")
        misconfig = _misconfig(tmp_path)
        assert misconfig["iac_files_failed"] == 1
        errors = _failed(misconfig, tmp_path)
        assert list(errors) == ["stack.yml"]
        assert errors["stack.yml"].startswith(
            "MalformedInputError: Invalid YAML: unsupported YAML tag '!Frobnicate'"
        )
        assert 'in "stack.yml", line 7' in errors["stack.yml"]
        assert misconfig["total_threats"] == 0

    @pytest.mark.parametrize(
        ("name", "content"),
        [
            ("tab.yml", PUBLIC_BUCKET.replace("      Access", "\tAccess")),
            ("tab_after_key.yaml", PUBLIC_BUCKET + "Outputs:\n\tName: {Value: x}\n"),
            ("trailing_comma.json", '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {},}'),
            ("pod.yml", "apiVersion: v1\nkind: Pod\nspec:\n\thostNetwork: true\n"),
        ],
        ids=["tab_indent", "tab_later", "json_trailing_comma", "kubernetes_tab"],
    )
    def test_file_with_a_syntax_error_is_named(
        self, tmp_path: Path, name: str, content: str
    ) -> None:
        (tmp_path / name).write_text(content)
        misconfig = _misconfig(tmp_path)
        errors = _failed(misconfig, tmp_path)
        assert list(errors) == [name]
        assert errors[name].startswith("MalformedInputError: Invalid ")

    def test_rules_section_template_is_analyzed(self, tmp_path: Path) -> None:
        (tmp_path / "stack.yml").write_text(PUBLIC_BUCKET + RULES_SECTION)
        misconfig = _misconfig(tmp_path)
        assert misconfig["failed_files"] == []
        assert misconfig["resources_scanned"] == 1
        assert {f["resource_address"] for f in misconfig["findings"]} == {"PublicBucket"}

    def test_template_with_a_byte_order_mark_is_analyzed(self, tmp_path: Path) -> None:
        template = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "PublicBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"AccessControl": "PublicRead"},
                }
            },
        }
        (tmp_path / "stack.json").write_text(json.dumps(template), encoding="utf-8-sig")
        (tmp_path / "stack.yml").write_text(PUBLIC_BUCKET, encoding="utf-8-sig")
        misconfig = _misconfig(tmp_path)
        assert misconfig["failed_files"] == []
        assert misconfig["resources_scanned"] == 2
        assert {Path(f["source_file"]).name for f in misconfig["findings"]} == {
            "stack.json",
            "stack.yml",
        }

    def test_unloadable_file_is_named_exactly_when_it_looks_like_iac(self, tmp_path: Path) -> None:
        """The rule, over every unloadable file the parser tests know."""
        expected = []
        for name, content, looks_like in UNLOADABLE:
            # A directory each: several of the files are known by their name
            folder = tmp_path / Path(name).stem.lstrip(".")
            folder.mkdir()
            (folder / name).write_text(content)
            # Lockfiles are not IaC: the vuln and license scanners read them
            if looks_like not in (None, "lockfile"):
                expected.append(f"{folder.name}/{name}")

        result = scan_filesystem(tmp_path, scanners=("misconfig",))

        assert sorted(_failed(result["misconfig"], tmp_path)) == sorted(expected)
        assert result["lockfiles_found"] == 2
        assert result["iac_files_found"] + result["helm_charts_found"] == len(UNLOADABLE) - 2

    def test_cli_exits_with_code_3_for_the_template_of_the_review(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Before: "[misconfig] 0 threats", exit code 0 and an empty failed_files."""
        (tmp_path / "stack.yml").write_text(
            PUBLIC_BUCKET + "Rules:\n  R:\n    Assertions:\n      - Assert: !NotAFunction [a]\n"
        )
        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")
        assert code == 3
        assert "[misconfig] 1 IaC file could not be analyzed: stack.yml" in stderr
        assert json.loads(stdout)["misconfig"]["iac_files_failed"] == 1


@pytest.mark.usefixtures("no_helm_cli")
class TestHelmTemplates:
    """A chart's templates are analyzed through the chart, not as files of their own."""

    def _chart(self, root: Path, templates: dict[str, str]) -> None:
        root.mkdir(parents=True)
        (root / "Chart.yaml").write_text("apiVersion: v2\nname: demo\nversion: 0.1.0\n")
        for name, content in templates.items():
            path = root / "templates" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    def test_templates_of_a_chart_are_not_failed_files(self, tmp_path: Path) -> None:
        self._chart(
            tmp_path / "demo",
            {
                "deployment.yaml": HELM_TEMPLATE,
                "jobs/daemon.yaml": HELM_TEMPLATE.replace("Deployment", "DaemonSet"),
            },
        )
        misconfig = _misconfig(tmp_path)
        assert misconfig["failed_files"] == []
        # Both templates were analyzed, through Chart.yaml
        sources = {Path(f["source_file"]).name for f in misconfig["findings"]}
        assert sources == {"Chart.yaml"}
        assert misconfig["resources_scanned"] == 2

    def test_template_text_outside_a_chart_is_a_failed_file(self, tmp_path: Path) -> None:
        # The same text, but no Chart.yaml says how to render it: nothing analyzes it
        (tmp_path / "deploy").mkdir()
        (tmp_path / "deploy" / "deployment.yaml").write_text(HELM_TEMPLATE)
        (tmp_path / "templates").mkdir()
        (tmp_path / "templates" / "deployment.yaml").write_text(HELM_TEMPLATE)
        errors = _failed(_misconfig(tmp_path), tmp_path)
        assert sorted(errors) == ["deploy/deployment.yaml", "templates/deployment.yaml"]

    def test_chart_whose_templates_cannot_be_read_is_named_once(self, tmp_path: Path) -> None:
        self._chart(tmp_path / "demo", {"pod.yaml": "apiVersion: v1\nkind: Pod\n\tspec: {}\n"})
        errors = _failed(_misconfig(tmp_path), tmp_path)
        # The chart, not the template a second time
        assert list(errors) == ["demo/Chart.yaml"]
        assert "Cannot read the rendered templates of demo" in errors["demo/Chart.yaml"]

    def test_templates_of_a_chart_that_was_passed_over_are_named(self, tmp_path: Path) -> None:
        """Nothing renders a chart whose Chart.yaml is not one, so nothing covers its templates."""
        self._chart(tmp_path / "demo", {"deployment.yaml": HELM_TEMPLATE})
        (tmp_path / "demo" / "Chart.yaml").write_text("description: no apiVersion, no name\n")
        errors = _failed(_misconfig(tmp_path), tmp_path)
        assert list(errors) == ["demo/templates/deployment.yaml"]

    def test_templates_of_a_chart_file_that_does_not_load_are_not_named(
        self, tmp_path: Path
    ) -> None:
        self._chart(tmp_path / "demo", {"deployment.yaml": HELM_TEMPLATE})
        (tmp_path / "demo" / "Chart.yaml").write_text("apiVersion: v2\nname: [unclosed\n")
        errors = _failed(_misconfig(tmp_path), tmp_path)
        # The chart is named; it stands for its templates
        assert list(errors) == ["demo/Chart.yaml"]
        assert errors["demo/Chart.yaml"].startswith("MalformedInputError: Invalid YAML")

    def test_unloadable_file_next_to_the_templates_is_still_named(self, tmp_path: Path) -> None:
        self._chart(tmp_path / "demo", {"deployment.yaml": HELM_TEMPLATE})
        (tmp_path / "demo" / "crds").mkdir()
        (tmp_path / "demo" / "crds" / "crd.yaml").write_text(
            "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n\tspec: {}\n"
        )
        errors = _failed(_misconfig(tmp_path), tmp_path)
        assert list(errors) == ["demo/crds/crd.yaml"]


# -- Order of the output ----------------------------------------------------------------


@pytest.fixture
def scrambled_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make os.walk list every directory in reverse, as a file system is free to."""
    real_walk = os.walk

    def walk(top: Any, *args: Any, **kwargs: Any) -> Iterator[tuple[Any, list[Any], list[Any]]]:
        for root, dirs, files in real_walk(top, *args, **kwargs):
            dirs.sort(reverse=True)
            files.sort(reverse=True)
            yield root, dirs, files

    monkeypatch.setattr(os, "walk", walk)


def _ordered_tree(root: Path) -> None:
    for folder in ("a", "b", "c"):
        (root / folder).mkdir()
        for name in ("1.yml", "2.yml", "3.yml"):
            (root / folder / name).write_text(INSECURE_STACK.read_text())
        (root / folder / "bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        (root / folder / "config.py").write_text('AWS_KEY = "AKIA1234567890123456"\n')
    (root / "top.yml").write_text(INSECURE_STACK.read_text())


class TestOutputOrder:
    def test_findings_follow_the_sorted_tree(self, tmp_path: Path) -> None:
        _ordered_tree(tmp_path)
        misconfig = _misconfig(tmp_path)
        sources = [
            Path(f["source_file"]).relative_to(tmp_path.resolve()).as_posix()
            for f in misconfig["findings"]
        ]
        # Each directory's files in name order, then its subdirectories in name order
        assert list(dict.fromkeys(sources)) == [
            "top.yml",
            "a/1.yml",
            "a/2.yml",
            "a/3.yml",
            "b/1.yml",
            "b/2.yml",
            "b/3.yml",
            "c/1.yml",
            "c/2.yml",
            "c/3.yml",
        ]

    @pytest.mark.usefixtures("scrambled_walk")
    def test_order_does_not_depend_on_the_file_system(self, tmp_path: Path) -> None:
        _ordered_tree(tmp_path)
        result = scan_filesystem(tmp_path, scanners=("misconfig", "secret"))

        sources = [
            Path(f["source_file"]).relative_to(tmp_path.resolve()).as_posix()
            for f in result["misconfig"]["findings"]
        ]
        assert list(dict.fromkeys(sources)) == [
            "top.yml",
            *(f"{folder}/{n}.yml" for folder in "abc" for n in (1, 2, 3)),
        ]
        assert list(_failed(result["misconfig"], tmp_path)) == [
            "a/bad.yml",
            "b/bad.yml",
            "c/bad.yml",
        ]
        secret_files = [Path(f["file_path"]).parent.name for f in result["secret"]["findings"]]
        assert secret_files and secret_files == sorted(secret_files)


# -- Lockfiles that cannot be analyzed --------------------------------------------------

BROKEN_PACKAGE_LOCK = '{"packages": {"node_modules/lodash": {"version": "4.17.20"'
PACKAGE_LOCK = json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}})


@pytest.fixture
def vuln_db(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """A vulnerability database with one advisory, where ``threatcode fs`` looks for it."""
    from threatcode.engine.vulns.db import VulnDB

    path = tmp_path_factory.mktemp("vulndb") / "vulndb.sqlite3"
    db = VulnDB(db_path=path)
    db.init_db()
    db.insert_vulnerability(
        vuln_id="CVE-2020-28500",
        ecosystem="npm",
        package="lodash",
        version_introduced="",
        version_fixed="4.17.21",
        severity="high",
        cvss_score=7.5,
        summary="Prototype pollution in lodash",
    )
    monkeypatch.setattr("threatcode.engine.vulns.db.DEFAULT_DB_PATH", path)


@pytest.fixture
def no_vuln_db(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """No vulnerability database, whatever this machine has in its cache."""
    missing = tmp_path_factory.mktemp("vulndb") / "missing.sqlite3"
    monkeypatch.setattr("threatcode.engine.vulns.db.DEFAULT_DB_PATH", missing)


def _lockfile_tree(root: Path) -> Path:
    """A project with one lockfile that loads and one that does not; returns the broken one."""
    (root / "good").mkdir()
    (root / "good" / "package-lock.json").write_text(PACKAGE_LOCK)
    (root / "bad").mkdir()
    broken = root / "bad" / "package-lock.json"
    broken.write_text(BROKEN_PACKAGE_LOCK)
    return broken


class TestLockfilesThatFail:
    """A lockfile the vuln or license scanner fails on is counted and named like an IaC file."""

    @pytest.mark.usefixtures("vuln_db")
    def test_failed_lockfile_is_in_the_vuln_result(self, tmp_path: Path) -> None:
        broken = _lockfile_tree(tmp_path)

        result = scan_filesystem(tmp_path, scanners=("vuln",))
        vuln = result["vuln"]

        assert vuln["lockfiles_failed"] == 1
        assert [f["source_file"] for f in vuln["failed_files"]] == [str(broken.resolve())]
        assert vuln["failed_files"][0]["error"].startswith("MalformedInputError: Invalid JSON: ")
        # The existing fields keep their meaning, and the lockfile that loads is scanned
        assert vuln["lockfiles_scanned"] == 2
        assert vuln["dependencies_scanned"] == 1
        assert [f["cve_id"] for f in vuln["findings"]] == ["CVE-2020-28500"]

    def test_failed_lockfile_is_in_the_license_result(self, tmp_path: Path) -> None:
        broken = _lockfile_tree(tmp_path)

        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 1
        assert [f["source_file"] for f in license_["failed_files"]] == [str(broken.resolve())]
        assert license_["failed_files"][0]["error"].startswith(
            "MalformedInputError: Invalid JSON: "
        )
        assert license_["dependencies_scanned"] == 1

    def test_nothing_failed(self, tmp_path: Path) -> None:
        (tmp_path / "package-lock.json").write_text(PACKAGE_LOCK)
        # A lockfile without dependencies loads; it is not a failure
        (tmp_path / "requirements.txt").write_text("# nothing yet\n")

        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 0
        assert license_["failed_files"] == []

    def test_lockfile_refused_as_hostile_is_listed(self, tmp_path: Path) -> None:
        """Not only syntax errors: an alias bomb is refused by the loader, not analyzed."""
        levels = ["l0: &l0 [" + ", ".join(["lol"] * 12) + "]"]
        for level in range(1, 5):
            levels.append(f"l{level}: &l{level} [" + ", ".join([f"*l{level - 1}"] * 12) + "]")
        (tmp_path / "pnpm-lock.yaml").write_text("\n".join(levels) + "\n")

        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 1
        assert license_["failed_files"][0]["error"].startswith(
            "ParseError: Cannot analyze pnpm-lock.yaml: "
        )

    @pytest.mark.parametrize("name", sorted(LOADED_BY_THE_PARSER))
    def test_lockfile_the_parser_loads_itself_is_listed(self, tmp_path: Path, name: str) -> None:
        """Before: no error and no dependencies, so not even a line in the log.

        ``Pipfile.lock``, ``composer.lock`` and ``conan.lock`` are JSON, ``poetry.lock``
        and ``Cargo.lock`` TOML and ``pubspec.lock`` YAML, under names that the loader
        of ``detect_and_parse`` does not know.
        """
        content, _address = LOADED_BY_THE_PARSER[name]
        (tmp_path / name).write_text(content[: content.rindex('"')])

        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 1
        assert [Path(f["source_file"]).name for f in license_["failed_files"]] == [name]
        assert license_["failed_files"][0]["error"].startswith(
            f"ParseError: Cannot read {name}: Invalid "
        )
        assert license_["dependencies_scanned"] == 0

    @pytest.mark.parametrize("name", sorted(LOADED_BY_THE_PARSER))
    def test_lockfile_the_parser_loads_itself_is_scanned(self, tmp_path: Path, name: str) -> None:
        """Before: ``Pipfile.lock`` and ``composer.lock`` were found and never read."""
        content, _address = LOADED_BY_THE_PARSER[name]
        (tmp_path / name).write_text(content)

        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 0
        assert license_["dependencies_scanned"] == 1

    def test_lockfile_the_scanner_fails_on_is_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode.engine.licenses.scanner import LicenseScanner

        (tmp_path / "package-lock.json").write_text(PACKAGE_LOCK)

        def crash(self: LicenseScanner, deps: object) -> None:
            raise RuntimeError("first line\nsecond line " + "x" * 2000)

        monkeypatch.setattr(LicenseScanner, "scan_dependencies", crash)
        license_ = scan_filesystem(tmp_path, scanners=("license",))["license"]

        assert license_["lockfiles_failed"] == 1
        error = license_["failed_files"][0]["error"]
        # One bounded line, as for an IaC file
        assert error.startswith("RuntimeError: first line second line xxx")
        assert len(error) == 500 and len(error.splitlines()) == 1

    @pytest.mark.usefixtures("no_vuln_db")
    def test_without_a_vuln_database_no_lockfile_is_loaded(self, tmp_path: Path) -> None:
        _lockfile_tree(tmp_path)

        vuln = scan_filesystem(tmp_path, scanners=("vuln",))["vuln"]

        assert "database not found" in vuln["warning"]
        assert vuln["lockfiles_failed"] == 0
        assert vuln["failed_files"] == []

    def test_has_issues_is_decided_by_findings_alone(self, tmp_path: Path) -> None:
        (tmp_path / "package-lock.json").write_text(BROKEN_PACKAGE_LOCK)
        result = scan_filesystem(tmp_path, scanners=("license",))
        assert result["license"]["lockfiles_failed"] == 1
        assert result["has_issues"] is False

    def test_misconfig_scanner_leaves_lockfiles_to_the_other_scanners(self, tmp_path: Path) -> None:
        _lockfile_tree(tmp_path)
        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["lockfiles_found"] == 2
        assert result["misconfig"]["failed_files"] == []


class TestLockfilesThatFailInCli:
    @pytest.mark.parametrize(
        ("flags", "expected"),
        [([], 3), (["--allow-unanalyzed"], 0)],
        ids=["incomplete", "allowed"],
    )
    def test_one_stderr_line_names_the_lockfile(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        flags: list[str],
        expected: int,
    ) -> None:
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "package-lock.json").write_text(BROKEN_PACKAGE_LOCK)

        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "license", *flags)

        lines = stderr.splitlines()
        assert lines[1:3] == [
            "[license] 0 license issues",
            f"[license] 1 lockfile could not be analyzed: {Path('app') / 'package-lock.json'} "
            "(see failed_files in the output)",
        ]
        assert json.loads(stdout)["license"]["lockfiles_failed"] == 1
        assert code == expected
        said = "The scan is incomplete, so the exit code is 3. Pass --allow-unanalyzed" in stderr
        assert said == (expected == 3)

    @pytest.mark.usefixtures("vuln_db")
    def test_each_scanner_names_the_lockfiles_it_left_out(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _lockfile_tree(tmp_path)
        (tmp_path / "stack.yml").write_text(UNANALYZABLE_TEMPLATE)

        code, stdout, stderr = _run_fs(capsys, str(tmp_path))

        named = [line for line in stderr.splitlines() if "could not be analyzed" in line]
        lockfile = Path("bad") / "package-lock.json"
        assert named == [
            f"[vuln] 1 lockfile could not be analyzed: {lockfile} (see failed_files in the output)",
            "[misconfig] 1 IaC file could not be analyzed: stack.yml "
            "(see failed_files in the output)",
            f"[license] 1 lockfile could not be analyzed: {lockfile} "
            "(see failed_files in the output)",
        ]
        # Said once, after the last scanner
        assert stderr.count("The scan is incomplete") == 1
        assert stderr.splitlines()[-1].startswith("The scan is incomplete, so the exit code is 3.")
        # The lockfile that loads has a vulnerability, and the incomplete scan still decides
        assert json.loads(stdout)["vuln"]["total_vulnerabilities"] == 1
        assert code == 3

    def test_long_list_of_lockfiles_is_cut_short(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for index in range(12):
            (tmp_path / f"app_{index:02}").mkdir()
            (tmp_path / f"app_{index:02}" / "package-lock.json").write_text(BROKEN_PACKAGE_LOCK)

        _code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "license")

        (line,) = [line for line in stderr.splitlines() if "could not be analyzed" in line]
        assert line.startswith("[license] 12 lockfiles could not be analyzed: ")
        assert line.endswith(
            f"{Path('app_09') / 'package-lock.json'} and 2 more (see failed_files in the output)"
        )
        assert len(json.loads(stdout)["license"]["failed_files"]) == 12


# -- Exit codes -------------------------------------------------------------------------


class TestExitCodes:
    """0: nothing found. 1: findings. 2: usage error. 3: a file could not be analyzed."""

    def test_incomplete_scan_has_a_code_of_its_own(self) -> None:
        """Pipelines branch on the number, so it is pinned here; 0, 1 and 2 are taken."""
        from threatcode.cli import EXIT_INCOMPLETE_SCAN

        assert EXIT_INCOMPLETE_SCAN == 3

    @pytest.mark.parametrize("command", ["fs", "repo"])
    def test_usage_error_is_exit_code_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
    ) -> None:
        """What Click does with an unknown option, which is why 2 cannot mean anything else."""
        from threatcode.cli import EXIT_INCOMPLETE_SCAN, cli

        with pytest.raises(SystemExit) as excinfo:
            cli.main(args=[command, str(tmp_path), "--no-such-option"], prog_name="threatcode")
        assert excinfo.value.code == 2 != EXIT_INCOMPLETE_SCAN
        assert "No such option" in capsys.readouterr().err

    @pytest.mark.parametrize(
        ("files", "flags", "expected"),
        [
            ({}, [], 0),
            ({"good.yml": "findings"}, [], 1),
            ({"bad.yml": "unanalyzable"}, [], 3),
            ({"bad.yml": "unanalyzable", "good.yml": "findings"}, [], 3),
            ({"bad.yml": "unloadable"}, [], 3),
            ({}, ["--allow-unanalyzed"], 0),
            ({"good.yml": "findings"}, ["--allow-unanalyzed"], 1),
            ({"bad.yml": "unanalyzable"}, ["--allow-unanalyzed"], 0),
            ({"bad.yml": "unanalyzable", "good.yml": "findings"}, ["--allow-unanalyzed"], 1),
            ({"bad.yml": "unloadable"}, ["--allow-unanalyzed"], 0),
        ],
        ids=[
            "clean",
            "findings",
            "failed_file",
            "failed_file_and_findings",
            "unloadable_file",
            "allowed_clean",
            "allowed_findings",
            "allowed_failed_file",
            "allowed_failed_file_and_findings",
            "allowed_unloadable_file",
        ],
    )
    def test_fs_exit_code(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        files: dict[str, str],
        flags: list[str],
        expected: int,
    ) -> None:
        contents = {
            "findings": INSECURE_STACK.read_text(),
            "unanalyzable": UNANALYZABLE_TEMPLATE,
            "unloadable": PUBLIC_BUCKET + "      BucketName: !Frobnicate x\n",
        }
        for name, kind in files.items():
            (tmp_path / name).write_text(contents[kind])

        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig", *flags)

        assert code == expected
        # With or without the flag, the files are reported in both places
        failed = json.loads(stdout)["misconfig"]["failed_files"]
        assert [Path(f["source_file"]).name for f in failed] == sorted(
            name for name in files if name.startswith("bad")
        )
        assert ("could not be analyzed: bad.yml" in stderr) == ("bad.yml" in files)
        # Only an exit code of 3 is explained
        assert ("the exit code is 3" in stderr) == (expected == 3)

    def test_not_a_directory_is_still_exit_code_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        target = tmp_path / "stack.yml"
        target.write_text(INSECURE_STACK.read_text())
        code, _stdout, stderr = _run_fs(capsys, str(target))
        assert code == 1 and "not a directory" in stderr

    def test_failed_file_decides_over_findings_of_other_scanners(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        (tmp_path / "config.py").write_text('AWS_KEY = "AKIA1234567890123456"\n')
        code, stdout, _stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig,secret")
        assert json.loads(stdout)["secret"]["total_secrets"] > 0
        assert code == 3

    def test_scan_without_the_misconfig_scanner_does_not_fail_on_an_iac_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "bad.yml").write_text(UNANALYZABLE_TEMPLATE)
        code, _stdout, _stderr = _run_fs(capsys, str(tmp_path), "--scanners", "secret")
        assert code == 0

    @pytest.mark.parametrize("command", ["fs", "repo"])
    def test_help_documents_the_exit_codes_and_the_flag(
        self, capsys: pytest.CaptureFixture[str], command: str
    ) -> None:
        from threatcode.cli import cli

        with pytest.raises(SystemExit):
            cli.main(args=[command, "--help"], prog_name="threatcode")
        text = " ".join(capsys.readouterr().out.split())
        assert "Exit codes:" in text
        assert "0 nothing was found" in text
        assert "1 findings, or an error before the scan could run" in text
        assert "2 usage error, such as an unknown option" in text
        assert (
            "3 the scan is incomplete: an IaC file or a lockfile could not be analyzed, "
            "or a resource or a role in an IaC file could not be evaluated, "
            "with or without findings" in text
        )
        assert "--allow-unanalyzed" in text
        assert (
            "Do not exit with code 3 when an IaC file or a lockfile could not be analyzed, "
            "or a resource or a role in an IaC file could not be evaluated" in text
        )


# -- Resources and roles that were not evaluated inside a file that was analyzed ---------------

# Recognized as CloudFormation and analyzed; the queue has properties that cannot be read
UNREADABLE_PROPERTIES = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  Queue:\n"
    "    Type: AWS::SQS::Queue\n"
    "    Properties:\n"
    "      - QueueName: jobs\n"
)


class TestResourcesNotEvaluable:
    """A resource that was not evaluated is counted and named, whatever the severity filter."""

    def test_the_file_is_analyzed_and_the_resource_is_listed(self, tmp_path: Path) -> None:
        stack = tmp_path / "stack.yml"
        stack.write_text(UNREADABLE_PROPERTIES)

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert misconfig["iac_files_failed"] == 0 and misconfig["failed_files"] == []
        assert misconfig["resources_not_evaluable"] == 1
        assert misconfig["not_evaluable"] == [
            {
                "address": "Queue",
                "kind": "resource",
                "reason": "properties_unreadable",
                "reason_class": "input_not_analyzed",
                "detail": "Properties is not a mapping",
                "scan_incomplete": True,
                "source_file": str(stack.resolve()),
            }
        ]

    def test_a_severity_filter_does_not_hide_it(self, tmp_path: Path) -> None:
        (tmp_path / "stack.yml").write_text(UNREADABLE_PROPERTIES)

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",), min_severity="critical")[
            "misconfig"
        ]

        assert misconfig["findings"] == []
        assert misconfig["resources_not_evaluable"] == 1
        assert [entry["address"] for entry in misconfig["not_evaluable"]] == ["Queue"]

    def test_a_file_without_gaps_lists_nothing(self, tmp_path: Path) -> None:
        """The keys are written only when they hold something, as a report writes them."""
        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert list(misconfig) == [
            "total_threats",
            "resources_scanned",
            "iac_files_scanned",
            "iac_files_failed",
            "failed_files",
            "findings",
        ]

    def test_has_issues_is_decided_by_findings_alone(self, tmp_path: Path) -> None:
        (tmp_path / "stack.yml").write_text(UNREADABLE_PROPERTIES)
        result = scan_filesystem(tmp_path, scanners=("misconfig",), min_severity="critical")
        assert result["has_issues"] is False

    def test_a_gap_outside_the_input_is_listed_and_not_counted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A managed policy that is not vendored: reported, and no reason for exit code 3."""
        from threatcode.engine.hybrid import HybridEngine

        stack = tmp_path / "stack.yml"
        stack.write_text(INSECURE_STACK.read_text())
        monkeypatch.setattr(
            HybridEngine,
            "analyze",
            lambda self, graph, input_file="": agent_reports.agent_report(resource_gap=True),
        )

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert misconfig["resources_not_evaluable"] == 1
        assert [
            (entry["address"], entry["reason"], entry["scan_incomplete"], entry["source_file"])
            for entry in misconfig["not_evaluable"]
        ] == [
            ("InterpreterRole", "managed_policy_not_vendored", False, str(stack.resolve())),
            ("Queue", "properties_unreadable", True, str(stack.resolve())),
        ]

    @pytest.mark.parametrize("reason", list(NotEvaluableReason), ids=lambda r: r.value)
    def test_the_class_of_the_reason_decides_what_is_counted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: NotEvaluableReason
    ) -> None:
        """One place says which reasons leave a scan incomplete: the reason itself."""
        from threatcode.engine.hybrid import HybridEngine

        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        entry = NotEvaluable("Thing", NotEvaluableKind.ROLE, reason)
        monkeypatch.setattr(
            HybridEngine,
            "analyze",
            lambda self, graph, input_file="": ThreatReport(not_evaluable=[entry]),
        )

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        (listed,) = misconfig["not_evaluable"]
        assert listed["scan_incomplete"] is reason.leaves_scan_incomplete
        assert listed["reason_class"] == reason.reason_class.value
        assert misconfig["resources_not_evaluable"] == int(reason.leaves_scan_incomplete)


class TestResourcesNotEvaluableInCli:
    @pytest.mark.parametrize(
        ("files", "flags", "expected"),
        [
            ({"stack.yml": "unreadable"}, [], 3),
            ({"stack.yml": "unreadable"}, ["--severity", "critical"], 3),
            ({"stack.yml": "unreadable", "good.yml": "findings"}, [], 3),
            ({"stack.yml": "unreadable"}, ["--allow-unanalyzed"], 1),
            ({"stack.yml": "unreadable"}, ["--allow-unanalyzed", "--severity", "critical"], 0),
        ],
        ids=["gap", "gap_filtered", "gap_and_findings", "allowed", "allowed_filtered"],
    )
    def test_fs_exit_code(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        files: dict[str, str],
        flags: list[str],
        expected: int,
    ) -> None:
        contents = {"findings": INSECURE_STACK.read_text(), "unreadable": UNREADABLE_PROPERTIES}
        for name, kind in files.items():
            (tmp_path / name).write_text(contents[kind])

        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig", *flags)

        assert code == expected
        # With or without the flag and the filter, the resource is named in both places
        assert json.loads(stdout)["misconfig"]["resources_not_evaluable"] == 1
        assert (
            "[misconfig] 1 resource could not be evaluated: stack.yml: Queue "
            "(properties_unreadable) (see not_evaluable in the output)"
        ) in stderr.splitlines()
        assert ("the exit code is 3" in stderr) == (expected == 3)

    def test_a_gap_outside_the_input_does_not_end_the_scan(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from threatcode.engine.hybrid import HybridEngine

        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        monkeypatch.setattr(
            HybridEngine, "analyze", lambda self, graph, input_file="": agent_reports.agent_report()
        )

        code, stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")

        assert code == 1
        assert len(json.loads(stdout)["misconfig"]["not_evaluable"]) == 1
        assert "could not be evaluated" not in stderr and "the exit code is 3" not in stderr

    def test_no_line_when_everything_was_evaluated(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "stack.yml").write_text(INSECURE_STACK.read_text())
        _code, _stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")
        assert "could not be evaluated" not in stderr

    def test_a_result_without_the_fields_is_complete(self) -> None:
        """A result of an older shape, or of a scan without the misconfig scanner."""
        from threatcode.cli import _scan_is_incomplete, _unanalyzed_in_result

        assert not _scan_is_incomplete({"misconfig": {"total_threats": 0}})
        assert not _scan_is_incomplete({"secret": {"total_secrets": 0}})
        assert _scan_is_incomplete({"misconfig": {"resources_not_evaluable": 2}})
        assert _unanalyzed_in_result({"misconfig": {"not_evaluable": "nonsense"}}) == []
        assert _unanalyzed_in_result({"misconfig": {"not_evaluable": ["nonsense"]}}) == []


class TestLargeFiles:
    """``fs`` reads a file as ``threatcode scan`` does, whatever its size: a snapshot of the
    AgentCore collector up to the limit of a snapshot, and any other input up to the input
    limit, past which it names the file as failed (COLLECTOR-FIX-10 left it to skip every
    file over 50 MB without a word; COLLECTOR-FIX-11, L-3)."""

    def test_a_snapshot_over_the_input_limit_is_scanned(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Just over 50 MB, as ``scan`` reads it (tests/test_collector/test_snapshot_size.py).
        The file is deleted at the end."""
        from tests.test_collector.test_snapshot_size import MIB, _write_large
        from threatcode import parsers
        from threatcode.agentcore.collector import snapshot as snapshot_module

        path = tmp_path / "agentcore-us-east-1.json"
        try:
            size = _write_large(path, parsers.MAX_INPUT_SIZE_BYTES + MIB // 2)
            assert parsers.MAX_INPUT_SIZE_BYTES < size < snapshot_module.MAX_SNAPSHOT_BYTES
            misconfig = _misconfig(tmp_path)
            assert misconfig["iac_files_scanned"] == 1
            assert misconfig["failed_files"] == []
            assert misconfig["resources_scanned"] > 2_700
            code, _stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")
            assert code == 1, stderr
            assert "Scanned 1 files (0 lockfiles, 1 IaC files)" in stderr
        finally:
            path.unlink(missing_ok=True)
        assert not path.exists()

    def test_another_input_over_the_limit_is_named_as_failed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """The limit is lowered for it, so that the file stays small."""
        from threatcode import parsers

        (tmp_path / "plan.json").write_text(json.dumps({"format_version": "1.2", "x": "y" * 400}))
        monkeypatch.setattr(parsers, "MAX_INPUT_SIZE_BYTES", 100)
        misconfig = _misconfig(tmp_path)
        assert misconfig["iac_files_scanned"] == 1
        failed = _failed(misconfig, tmp_path)
        assert list(failed) == ["plan.json"]
        assert "exceeding the 0 MB limit" in failed["plan.json"]
        code, _stdout, stderr = _run_fs(capsys, str(tmp_path), "--scanners", "misconfig")
        assert code == 3
        assert "1 IaC file could not be analyzed: plan.json" in stderr

    def test_a_snapshot_over_its_own_limit_is_named_as_failed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both limits are lowered for it: a snapshot past the limit of a snapshot is refused
        with that limit named, as the scan refuses it."""
        from tests.test_collector import snapshot_cases as cases
        from threatcode import parsers
        from threatcode.agentcore.collector import snapshot as snapshot_module

        raw = cases.path_of("deployed_stack").read_bytes()
        (tmp_path / "snapshot.json").write_bytes(raw)
        monkeypatch.setattr(parsers, "MAX_INPUT_SIZE_BYTES", 100)
        monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", len(raw) - 1)
        failed = _failed(_misconfig(tmp_path), tmp_path)
        assert list(failed) == ["snapshot.json"]
        assert "more than the limit of a snapshot" in failed["snapshot.json"]

    def test_a_lockfile_over_the_limit_is_named_as_failed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode import parsers

        (tmp_path / "package-lock.json").write_text(
            json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "x" * 400}}})
        )
        monkeypatch.setattr(parsers, "MAX_INPUT_SIZE_BYTES", 100)
        result = scan_filesystem(tmp_path, scanners=("license",))
        assert result["lockfiles_found"] == 1
        (failure,) = result["license"]["failed_files"]
        assert failure["source_file"].endswith("package-lock.json")
        assert "exceeding the 0 MB limit" in failure["error"]

    def test_a_file_no_scanner_reads_is_counted_only_within_the_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode import parsers

        (tmp_path / "small.bin").write_bytes(b"x" * 10)
        (tmp_path / "large.bin").write_bytes(b"x" * 400)
        monkeypatch.setattr(parsers, "MAX_INPUT_SIZE_BYTES", 100)
        assert scan_filesystem(tmp_path, scanners=("misconfig",))["files_scanned"] == 1
