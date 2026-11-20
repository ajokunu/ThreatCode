"""Tests for Helm chart parser."""

from __future__ import annotations

import random
import re
import time
from pathlib import Path

import pytest

from tests.test_parsers.test_loading import MAX_GROWTH, SCALE, least_cpu_seconds
from threatcode.parsers.helm import HelmParser, strip_template_directives


@pytest.fixture
def parser() -> HelmParser:
    return HelmParser()


@pytest.fixture
def chart_dir() -> Path:
    return Path(__file__).parent.parent / "fixtures" / "helm" / "test-chart"


class TestHelmParser:
    def test_raw_template_scan(self, parser: HelmParser, chart_dir: Path) -> None:
        rendered = parser._raw_template_scan(chart_dir)
        assert "Deployment" in rendered
        assert "apiVersion" in rendered
        # Go template directives should be stripped
        assert "{{" not in rendered

    def test_parse_chart_yaml(self, parser: HelmParser, chart_dir: Path) -> None:
        chart_yaml = chart_dir / "Chart.yaml"
        content = chart_yaml.read_text()
        result = parser.parse(content, source_path=str(chart_yaml))
        assert result.format_type == "helm"

    def test_raw_template_preserves_k8s_structure(
        self, parser: HelmParser, chart_dir: Path
    ) -> None:
        rendered = parser._raw_template_scan(chart_dir)
        # Should preserve YAML structure
        assert "kind:" in rendered
        assert "spec:" in rendered

    def test_raw_template_handles_missing_dir(self, parser: HelmParser) -> None:
        result = parser._raw_template_scan(Path("/nonexistent/chart"))
        assert result == ""

    def test_helm_template_fallback(self, parser: HelmParser, chart_dir: Path) -> None:
        # When helm is not on PATH, _helm_template returns None
        # _render_chart should fall back to raw scan
        rendered = parser._render_chart(chart_dir)
        assert rendered  # Should produce some output via fallback


class TestHelmDetection:
    def test_chart_yaml_detected(self) -> None:
        from threatcode.parsers import _detect_helm_chart

        path = Path("Chart.yaml")
        data = {"apiVersion": "v2", "name": "test", "version": "0.1.0"}
        assert _detect_helm_chart(path, "", data)

    def test_non_chart_yaml_not_detected(self) -> None:
        from threatcode.parsers import _detect_helm_chart

        path = Path("values.yaml")
        data = {"replicaCount": 1}
        assert not _detect_helm_chart(path, "", data)

    def test_chart_yaml_without_api_version(self) -> None:
        from threatcode.parsers import _detect_helm_chart

        path = Path("Chart.yaml")
        data = {"name": "test"}
        assert not _detect_helm_chart(path, "", data)


# -- Hostile and unreadable templates ---------------------------------------------------
#
# The parser loads what a chart renders to itself, so that text must get the same
# hardened load as a file read by detect_and_parse. The bombs are sized so that a test
# costs a fraction of a second even when the limit it tests is gone (about 300,000
# values and about 260,000 merged pairs); then nothing is raised and the test fails.

POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\nspec:\n  hostNetwork: true\n"

ALIAS_BOMB = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bomb\ndata:\n"
    "  l0: &l0 ["
    + ", ".join(["lol"] * 12)
    + "]\n"
    + "".join(
        f"  l{level}: &l{level} [" + ", ".join([f"*l{level - 1}"] * 12) + "]\n"
        for level in range(1, 5)
    )
)

MERGE_BOMB = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bomb\ndata:\n"
    "  m0: &m0 {k: v}\n"
    + "".join(
        f"  m{level}: &m{level} {{<<: [*m{level - 1}, *m{level - 1}]}}\n" for level in range(1, 18)
    )
)

SELF_REFERENCE = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: loop\ndata: &d\n  self: *d\n"


def _chart(root: Path, templates: dict[str, str]) -> Path:
    """Write a chart with the given template files and return its Chart.yaml."""
    chart_yaml = root / "Chart.yaml"
    root.mkdir(parents=True, exist_ok=True)
    chart_yaml.write_text("apiVersion: v2\nname: demo\nversion: 0.1.0\n", encoding="utf-8")
    for name, content in templates.items():
        path = root / "templates" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return chart_yaml


@pytest.fixture
def no_helm_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """Render with the built-in fallback, whether or not this machine has the Helm CLI."""
    monkeypatch.setattr("threatcode.parsers.helm.shutil.which", lambda name: None)


@pytest.mark.usefixtures("no_helm_cli")
class TestHostileTemplates:
    @pytest.mark.parametrize(
        ("template", "message"),
        [
            (ALIAS_BOMB, "aliases are followed.*alias bombs"),
            (MERGE_BOMB, "merge keys are resolved.*alias bombs"),
            (SELF_REFERENCE, "contains itself"),
        ],
        ids=["alias_bomb", "merge_key_bomb", "self_reference"],
    )
    def test_hostile_template_is_rejected(
        self, tmp_path: Path, template: str, message: str
    ) -> None:
        from threatcode.exceptions import ParseError, UnsupportedFormatError
        from threatcode.parsers import detect_and_parse

        chart_yaml = _chart(tmp_path / "demo", {"bomb.yaml": template})

        started = time.process_time()
        with pytest.raises(ParseError, match=message) as excinfo:
            detect_and_parse(chart_yaml)
        cpu_seconds = time.process_time() - started

        # A chart that could not be analyzed, not a file in an unknown format
        assert not isinstance(excinfo.value, UnsupportedFormatError)
        assert "the rendered templates of demo" in str(excinfo.value)
        assert cpu_seconds < 1.0

    def test_output_of_the_helm_cli_gets_the_same_load(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from threatcode.exceptions import ParseError

        chart_yaml = _chart(tmp_path / "demo", {"pod.yaml": POD.format(name="web")})
        monkeypatch.setattr(HelmParser, "_helm_template", lambda self, chart_dir: MERGE_BOMB)
        with pytest.raises(ParseError, match="merge keys are resolved"):
            HelmParser().parse("", source_path=str(chart_yaml))

    def test_templates_that_are_not_yaml_fail_the_chart(self, tmp_path: Path) -> None:
        from threatcode.exceptions import ParseError
        from threatcode.parsers import detect_and_parse

        chart_yaml = _chart(tmp_path / "demo", {"pod.yaml": POD.format(name="web") + "\tbad: 1\n"})
        with pytest.raises(ParseError, match="Cannot read the rendered templates of demo") as info:
            detect_and_parse(chart_yaml)
        # ParseError itself: threatcode fs passes over UnsupportedFormatError as "not IaC"
        assert type(info.value) is ParseError
        assert 'in "the rendered templates of demo", line 7' in str(info.value)

    def test_rendered_values_are_plain(self, tmp_path: Path) -> None:
        template = (
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dates\n"
            "  labels: &labels {released: 2024-01-31}\n  annotations: *labels\n"
        )
        chart_yaml = _chart(tmp_path / "demo", {"config.yaml": template})
        result = HelmParser().parse("", source_path=str(chart_yaml))
        (resource,) = result.resources
        assert resource.properties["labels"] == {"released": "2024-01-31"}
        assert resource.properties["annotations"] == {"released": "2024-01-31"}
        assert resource.properties["annotations"] is not resource.properties["labels"]

    def test_template_with_a_byte_order_mark_is_read(self, tmp_path: Path) -> None:
        chart_yaml = _chart(tmp_path / "demo", {"a.yaml": POD.format(name="a")})
        marked = tmp_path / "demo" / "templates" / "b.yaml"
        marked.write_text(POD.format(name="b"), encoding="utf-8-sig")
        result = HelmParser().parse("", source_path=str(chart_yaml))
        assert sorted(r.name for r in result.resources) == ["a", "b"]


@pytest.mark.usefixtures("no_helm_cli")
class TestTemplateTree:
    def test_templates_in_subdirectories_are_read(self, tmp_path: Path) -> None:
        """Helm renders the whole tree below templates/; so does the fallback."""
        chart_yaml = _chart(
            tmp_path / "demo",
            {
                "pod.yaml": POD.format(name="top"),
                "tests/connection.yaml": POD.format(name="nested"),
                "jobs/deep/job.yml": POD.format(name="deep"),
                "_helpers.yaml": "not: a manifest\n",
                "jobs/_partial.yaml": POD.format(name="partial"),
                "NOTES.txt": "not YAML at all: [\n",
            },
        )
        result = HelmParser().parse("", source_path=str(chart_yaml))
        assert sorted(r.name for r in result.resources) == ["deep", "nested", "top"]

    def test_directory_named_like_a_template_is_not_read(self, tmp_path: Path) -> None:
        chart_yaml = _chart(tmp_path / "demo", {"pod.yaml": POD.format(name="top")})
        (tmp_path / "demo" / "templates" / "folder.yaml").mkdir()
        result = HelmParser().parse("", source_path=str(chart_yaml))
        assert [r.name for r in result.resources] == ["top"]


# -- Template directives ----------------------------------------------------------------
#
# The fallback replaces Go template directives by placeholders. Its patterns were made
# linear in the length of the text; what they produce must not have changed.


def _plain_substitutions(content: str) -> str:
    """The six substitutions as the fallback applied them before, quadratic and all."""
    cleaned = re.sub(r"\{\{-?\s*\.Values\.\S+\s*-?\}\}", "placeholder", content)
    cleaned = re.sub(r"\{\{-?\s*\.Release\.\S+\s*-?\}\}", "release", cleaned)
    cleaned = re.sub(r"\{\{-?\s*\.Chart\.\S+\s*-?\}\}", "chart", cleaned)
    cleaned = re.sub(
        r"\{\{-?\s*(if|else|end|range|define|template|block|with).*?-?\}\}", "", cleaned
    )
    cleaned = re.sub(
        r"\{\{-?\s*(include|toYaml|toJson|indent|nindent|trim).*?-?\}\}", "placeholder", cleaned
    )
    return re.sub(r"\{\{.*?\}\}", "placeholder", cleaned)


# What templates are made of, for the generated ones: braces in every combination, the
# names and keywords the patterns look for, and every kind of white space between them
DIRECTIVE_TOKENS = [
    "{{",
    "{{",
    "{{-",
    "}}",
    "}}",
    "-}}",
    "{",
    "}",
    "-",
    " ",
    " ",
    "\n",
    "\n",
    "\t",
    "\r",
    "\u2028",
    ".Values.",
    ".Values.",
    ".Release.",
    ".Chart.",
    "if",
    "end",
    "with",
    "include",
    "toYaml",
    "name",
    "a.b",
    ": ",
]


class TestTemplateDirectives:
    @pytest.mark.parametrize(
        ("template", "expected"),
        [
            ("name: {{ .Values.name }}\n", "name: placeholder\n"),
            ("name: {{- .Values.name -}}\n", "name: placeholder\n"),
            ("app: {{ .Release.Name }}-{{ .Chart.Name }}\n", "app: release-chart\n"),
            ("{{- if .Values.enabled }}\nkind: Pod\n{{- end }}\n", "\nkind: Pod\n\n"),
            ('labels: {{ include "demo.labels" . | nindent 4 }}\n', "labels: placeholder\n"),
            ('image: {{ printf "%s" .Values.image }}\n', "image: placeholder\n"),
            ("{{/* a comment */}}\nkind: Pod\n", "placeholder\nkind: Pod\n"),
            # A directive that is never closed stays as it is
            ("name: {{ .Values.name\n", "name: {{ .Values.name\n"),
            ("name: {{ if .Values.name\n", "name: {{ if .Values.name\n"),
            ("name: {{ quote .x\n", "name: {{ quote .x\n"),
            # One that is closed on a later line is closed only when it is white space
            # that the line break stands in
            ("name: {{\n  .Values.name\n}}\n", "name: placeholder\n"),
            ("name: {{\n  end }}\n", "name: \n"),
            ('name: {{ quote\n  "x" }}\n', 'name: {{ quote\n  "x" }}\n'),
            # An unclosed directive in front of one that is closed
            ("a: {{ if x {{\n  end }}\n", "a: {{ if x \n"),
            ("a: {{.Values.b{{ .Values.c }}\n", "a: {{.Values.bplaceholder\n"),
            ("a: {{ b {{ c }}\n", "a: placeholder\n"),
        ],
    )
    def test_directives_become_placeholders(self, template: str, expected: str) -> None:
        assert strip_template_directives(template) == expected
        assert _plain_substitutions(template) == expected

    def test_fixture_templates_are_stripped_as_before(self, chart_dir: Path) -> None:
        templates = sorted((chart_dir / "templates").rglob("*.yaml"))
        assert templates
        for template in templates:
            content = template.read_text(encoding="utf-8")
            assert strip_template_directives(content) == _plain_substitutions(content)

    def test_generated_templates_are_stripped_as_before(self) -> None:
        """30,000 templates of random tokens, the same ones on every run."""
        generator = random.Random(20261119)
        for index in range(30_000):
            length = generator.randint(0, 40 if index % 3 == 0 else 14)
            template = "".join(generator.choice(DIRECTIVE_TOKENS) for _ in range(length))
            assert strip_template_directives(template) == _plain_substitutions(template), repr(
                template
            )

    @pytest.mark.parametrize(
        "opened",
        ["{{", "{{if ", "{{.Values.", "{{ .Release.a{{ ", "{{include x{{ "],
        ids=["any", "keyword", "value", "value_then_opener", "helper_then_opener"],
    )
    def test_unclosed_directives_take_linear_time(self, opened: str) -> None:
        """A long line that opens directives and closes none.

        With the plain substitutions the larger template takes up to a second, sixteen
        times as long as the smaller; the test then fails and has nothing to wait for.
        """
        small = "a: " + opened * (5_000 // len(opened)) + "\n"
        large = "a: " + opened * (5_000 * SCALE // len(opened)) + "\n"
        assert strip_template_directives(large) == large

        small_seconds = least_cpu_seconds(lambda: strip_template_directives(small))
        large_seconds = least_cpu_seconds(lambda: strip_template_directives(large))

        assert large_seconds < MAX_GROWTH * small_seconds

    @pytest.mark.usefixtures("no_helm_cli")
    def test_chart_with_a_line_of_unclosed_directives_is_read_quickly(self, tmp_path: Path) -> None:
        """Through the parser: stripping this template of 30 KB took two seconds."""
        chart_yaml = _chart(
            tmp_path / "chart",
            {"pod.yaml": POD.format(name="web"), "notes.yaml": "# " + "{{" * 15_000 + "\n"},
        )

        started = time.process_time()
        result = HelmParser().parse(chart_yaml.read_text(), source_path=str(chart_yaml))
        cpu_seconds = time.process_time() - started

        assert [r.name for r in result.resources] == ["web"]
        assert cpu_seconds < 0.5
