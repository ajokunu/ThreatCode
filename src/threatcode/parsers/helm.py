"""Helm chart parser for ThreatCode.

Renders Helm chart templates to Kubernetes YAML and delegates
to the Kubernetes parser for security analysis.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Final

from threatcode.exceptions import MalformedInputError, ParseError
from threatcode.parsers.base import BaseParser, ParsedOutput
from threatcode.parsers.loading import load_yaml

logger = logging.getLogger(__name__)

# -- Go template directives ----------------------------------------------------------------
#
# The fallback used when the Helm CLI is not installed replaces each directive
# ({{ ... }}) of a template by a placeholder, so that what is left is YAML. It does so
# with six substitutions, applied in the order of _DIRECTIVES.
#
# Each pattern is two alternatives. The first is the directive, opened and closed. The
# second, in a capturing group, is a directive that is opened and never closed, which
# is put back as it was. Without the second, a search that finds no closing braces
# starts again at the next pair of opening braces and reads the same text once more:
# on a line of 40,000 characters that opens directives and closes none, that took
# seconds, and four times as long for every doubling. What the second alternative
# takes holds no directive the first could match, so the result is the same:
#
# - A value directive is closed inside the run of characters without white space that
#   follows its name, or by white space and closing braces after that run. When neither
#   closes it, they close no directive that is opened further on in the same run
#   either. The one directive that can still be closed is one opened at the very end of
#   the run, with white space before its own name, so the second alternative stops
#   before it.
# - A keyword or helper directive is closed on the line of its keyword. When that line
#   has no closing braces after the keyword, it has none after anything opened further
#   on. The one directive that can still be closed is one opened at the very end of the
#   line, with its keyword on a later line, so the second alternative stops before it.
# - Any other directive is closed on the line that opens it, or not at all.
#
# tests/test_parsers/test_helm.py compares the result with that of the six plain
# substitutions over generated templates.
_OPEN: Final = r"\{\{-?\s*"
_KEYWORDS: Final = "if|else|end|range|define|template|block|with"
_HELPERS: Final = "include|toYaml|toJson|indent|nindent|trim"
# A run of characters without white space, up to a directive that is opened at its end
_REST_OF_RUN: Final = r"(?:(?!\{\{-?\s)\S)+"
# The rest of a line, up to a directive that is opened at its end
_REST_OF_LINE: Final = r"(?:(?!\{\{-?[^\S\n]*$).)*"


def _value_directive(namespace: str) -> re.Pattern[str]:
    """``{{ .Values.name }}``, for one of the namespaces Values, Release and Chart."""
    name = rf"{_OPEN}\.{namespace}\."
    return re.compile(rf"{name}\S+\s*-?\}}\}}|({name}{_REST_OF_RUN})")


def _named_directive(names: str) -> re.Pattern[str]:
    """``{{ if ... }}`` and the like: a directive that starts with one of ``names``."""
    named = rf"{_OPEN}(?:{names})"
    return re.compile(rf"{named}.*?-?\}}\}}|({named}{_REST_OF_LINE})", re.MULTILINE)


# Each kind of directive with what replaces it, in the order they are replaced in
_DIRECTIVES: Final = (
    (_value_directive("Values"), "placeholder"),
    (_value_directive("Release"), "release"),
    (_value_directive("Chart"), "chart"),
    # Control structures leave nothing behind
    (_named_directive(_KEYWORDS), ""),
    (_named_directive(_HELPERS), "placeholder"),
    # Whatever directive is left
    (re.compile(r"\{\{.*?\}\}|(\{\{.*)"), "placeholder"),
)


def strip_template_directives(content: str) -> str:
    """Replace the Go template directives of a Helm template by placeholders.

    The time this takes is proportional to the length of the text.
    """
    for pattern, replacement in _DIRECTIVES:

        def substitute(match: re.Match[str], replacement: str = replacement) -> str:
            unclosed = match.group(1)
            return replacement if unclosed is None else unclosed

        content = pattern.sub(substitute, content)
    return content


class HelmParser(BaseParser):
    """Parse Helm charts by rendering templates to Kubernetes YAML."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        chart_dir = Path(source_path).parent if source_path else Path(".")
        rendered = self._render_chart(chart_dir)
        if not rendered.strip():
            return ParsedOutput(resources=[], source_path=source_path, format_type="helm")

        from threatcode.parsers.kubernetes import KubernetesParser

        # What the chart renders to is input like any other: it comes from the template
        # files, and with the Helm CLI from whatever the chart pulls in
        rendered_name = f"the rendered templates of {chart_dir.name or 'the chart'}"
        try:
            documents = load_yaml(rendered, source_name=rendered_name)
        except MalformedInputError as e:
            # Chart.yaml was recognized, so this is a chart that could not be analyzed,
            # not a file in a format ThreatCode does not read
            raise ParseError(f"Cannot read {rendered_name}: {e}") from e
        except ParseError as e:
            raise ParseError(f"Cannot analyze {rendered_name}: {e}") from e

        result = KubernetesParser().parse(documents, source_path=source_path)
        result.format_type = "helm"
        return result

    def _render_chart(self, chart_dir: Path) -> str:
        """Render a Helm chart to Kubernetes YAML.

        Tries `helm template` first for accurate rendering.
        Falls back to raw template scanning if helm CLI is not available.
        """
        rendered = self._helm_template(chart_dir)
        if rendered is not None:
            return rendered
        return self._raw_template_scan(chart_dir)

    def _helm_template(self, chart_dir: Path) -> str | None:
        """Try to render using the helm CLI."""
        if not shutil.which("helm"):
            logger.debug("helm CLI not found on PATH, falling back to raw template scan")
            return None

        try:
            result = subprocess.run(
                ["helm", "template", "scan", str(chart_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode == 0:
                return result.stdout
            logger.debug("helm template failed: %s", result.stderr[:500])
        except (subprocess.TimeoutExpired, OSError) as e:
            logger.debug("helm template error: %s", e)
        return None

    def _raw_template_scan(self, chart_dir: Path) -> str:
        """Fallback: read template files and strip Go template directives."""
        templates_dir = chart_dir / "templates"
        if not templates_dir.is_dir():
            return ""

        parts: list[str] = []
        # Helm renders the whole tree below templates/, so the fallback reads all of it
        for tmpl_file in sorted(templates_dir.rglob("*")):
            if tmpl_file.suffix not in (".yaml", ".yml") or not tmpl_file.is_file():
                continue
            if tmpl_file.name.startswith("_"):
                continue

            try:
                # utf-8-sig drops a byte order mark, which is only valid at the very
                # start of a YAML stream and these files are joined into one
                content = tmpl_file.read_text(encoding="utf-8-sig")
            except OSError:
                continue

            parts.append(strip_template_directives(content))

        return "\n---\n".join(parts)
