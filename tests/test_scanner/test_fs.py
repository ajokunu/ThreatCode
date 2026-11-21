"""Tests for filesystem scanner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatcode.scanner.fs import (
    _is_dockerfile,
    _is_iac_candidate,
    scan_filesystem,
)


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
        """The exit-code policy is unchanged: a failed file by itself is not an issue."""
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
        # Unchanged exit-code policy: no findings, so the exit code is 0
        assert code == 0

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
        assert code == 1  # the findings in good.yml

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
        assert _unanalyzed_files_line(result) == (
            "[misconfig] 2 IaC files could not be analyzed: bad.yml, state.json "
            "(see failed_files in the output)"
        )

    def test_no_line_without_a_misconfig_section(self) -> None:
        from threatcode.cli import _unanalyzed_files_line

        assert _unanalyzed_files_line({"target": "/x", "secret": {"total_secrets": 0}}) is None
        assert _unanalyzed_files_line({"target": "/x", "misconfig": {"findings": []}}) is None
