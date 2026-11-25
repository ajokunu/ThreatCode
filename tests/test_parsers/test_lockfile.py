"""Tests for lockfile parser."""

import json
import sys
from pathlib import Path

import pytest

from threatcode.exceptions import ParseError
from threatcode.parsers import detect_and_parse
from threatcode.parsers.lockfile import LockfileParser


@pytest.fixture
def parser() -> LockfileParser:
    return LockfileParser()


class TestNpmParser:
    def test_parse_package_lock_v3(self, parser: LockfileParser) -> None:
        import json

        data = json.loads(Path("tests/fixtures/lockfiles/package-lock.json").read_text())
        result = parser.parse(data, source_path="package-lock.json")
        assert result.format_type == "lockfile"
        names = {r.properties["name"] for r in result.resources}
        assert "lodash" in names
        assert "express" in names
        assert "axios" in names

    def test_npm_resource_type(self, parser: LockfileParser) -> None:
        import json

        data = json.loads(Path("tests/fixtures/lockfiles/package-lock.json").read_text())
        result = parser.parse(data, source_path="package-lock.json")
        for r in result.resources:
            assert r.resource_type == "dependency_npm"
            assert r.provider == "npm"


class TestRequirementsParser:
    def test_parse_requirements(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/requirements.txt").read_text()
        result = parser.parse(content, source_path="requirements.txt")
        names = {r.properties["name"] for r in result.resources}
        assert "flask" in names
        assert "requests" in names
        assert len(result.resources) == 5

    def test_pypi_ecosystem(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/requirements.txt").read_text()
        result = parser.parse(content, source_path="requirements.txt")
        for r in result.resources:
            assert r.properties["ecosystem"] == "pypi"


class TestCargoParser:
    def test_parse_cargo_lock(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/Cargo.lock").read_text()
        result = parser.parse(content, source_path="Cargo.lock")
        names = {r.properties["name"] for r in result.resources}
        assert "serde" in names
        assert "tokio" in names

    def test_crates_ecosystem(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/Cargo.lock").read_text()
        result = parser.parse(content, source_path="Cargo.lock")
        for r in result.resources:
            assert r.properties["ecosystem"] == "crates.io"


class TestGoSumParser:
    def test_parse_go_sum(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/go.sum").read_text()
        result = parser.parse(content, source_path="go.sum")
        names = {r.properties["name"] for r in result.resources}
        assert "github.com/gin-gonic/gin" in names
        assert "golang.org/x/crypto" in names

    def test_dedup_go_versions(self, parser: LockfileParser) -> None:
        content = Path("tests/fixtures/lockfiles/go.sum").read_text()
        result = parser.parse(content, source_path="go.sum")
        # go.sum has h1: and go.mod entries, should be deduped
        versions = {(r.properties["name"], r.properties["version"]) for r in result.resources}
        assert len(versions) == len(result.resources)


class TestNpmDepthLimit:
    def test_deeply_nested_npm_deps_capped(self, parser: LockfileParser) -> None:
        """npm v1 recursive dependencies stop at _MAX_NPM_DEPTH."""
        from threatcode.parsers.lockfile import _MAX_NPM_DEPTH

        # Build a chain of nested deps deeper than the limit
        depth = _MAX_NPM_DEPTH + 10
        inner: dict = {"version": "1.0.0"}
        for i in range(depth):
            inner = {"version": "1.0.0", "dependencies": {f"pkg-{i}": inner}}
        data = {"dependencies": {"root-pkg": inner}}
        result = parser.parse(data, source_path="package-lock.json")
        # Should have parsed some deps but not infinitely deep
        assert len(result.resources) <= _MAX_NPM_DEPTH + 1


# -- Lockfiles the parser loads itself --------------------------------------------------
#
# JSON, YAML and TOML lockfiles whose name does not end in .json or .yaml reach the
# parser as text. Each of these with content that loads and with content that does not.

LOADED_BY_THE_PARSER = {
    "Pipfile.lock": (
        json.dumps({"_meta": {}, "default": {"requests": {"version": "==2.31.0"}}}),
        "pypi/requests@2.31.0",
    ),
    "composer.lock": (
        json.dumps({"packages": [{"name": "monolog/monolog", "version": "v3.5.0"}]}),
        "packagist/monolog/monolog@3.5.0",
    ),
    "conan.lock": (json.dumps({"requires": ["zlib/1.3.1#f52e03ae"]}), "conan/zlib@1.3.1"),
    "poetry.lock": ('[[package]]\nname = "requests"\nversion = "2.31.0"\n', "pypi/requests@2.31.0"),
    "Cargo.lock": ('[[package]]\nname = "serde"\nversion = "1.0.197"\n', "crates.io/serde@1.0.197"),
    "pubspec.lock": ('packages:\n  http:\n    version: "1.2.0"\n', "pub/http@1.2.0"),
}

# The kind of text each is, as the error names it
LOCKFILE_SYNTAX = {
    "Pipfile.lock": "JSON",
    "composer.lock": "JSON",
    "conan.lock": "JSON",
    "poetry.lock": "TOML",
    "Cargo.lock": "TOML",
    "pubspec.lock": "YAML",
}


class TestLockfilesTheParserLoads:
    @pytest.mark.parametrize("name", sorted(LOADED_BY_THE_PARSER))
    def test_lockfile_is_read_through_detect_and_parse(self, tmp_path: Path, name: str) -> None:
        """Pipfile.lock and composer.lock held no dependencies, whatever was in them."""
        content, address = LOADED_BY_THE_PARSER[name]
        lockfile = tmp_path / name
        lockfile.write_text(content, encoding="utf-8")
        parsed = detect_and_parse(lockfile)
        assert parsed.format_type == "lockfile"
        assert [r.address for r in parsed.resources] == [address]

    @pytest.mark.parametrize("name", sorted(LOADED_BY_THE_PARSER))
    def test_lockfile_that_does_not_load_is_an_error(
        self, parser: LockfileParser, tmp_path: Path, name: str
    ) -> None:
        """Before: no error and no dependencies, like a lockfile that is empty."""
        content, _address = LOADED_BY_THE_PARSER[name]
        # Cut off in the middle of a string, as an interrupted write leaves it
        broken = content[: content.rindex('"')]
        expected = f"Cannot read {name}: Invalid {LOCKFILE_SYNTAX[name]}: "

        with pytest.raises(ParseError) as excinfo:
            parser.parse(broken, source_path=name)
        assert str(excinfo.value).startswith(expected)

        # And through the entry point every scanner uses
        lockfile = tmp_path / name
        lockfile.write_text(broken, encoding="utf-8")
        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(lockfile)
        assert str(excinfo.value).startswith(expected)

    @pytest.mark.parametrize("name", ["poetry.lock", "Cargo.lock"])
    def test_malformed_toml_is_an_error(self, parser: LockfileParser, name: str) -> None:
        """Before: read line by line for what could be found, or for nothing at all."""
        content = 'invalid toml {{{\nname = "fallback-pkg"\nversion = "1.0.0"\n'
        with pytest.raises(ParseError) as excinfo:
            parser.parse(content, source_path=f"app/{name}")
        assert str(excinfo.value).startswith(f"Cannot read {name}: Invalid TOML: ")

    @pytest.mark.parametrize("name", ["poetry.lock", "Cargo.lock"])
    def test_without_a_toml_library_the_lockfile_is_an_error(
        self,
        parser: LockfileParser,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        name: str,
    ) -> None:
        """Review 14, item 14-4. Before: the text was read line by line, a way the module's
        rule that a lockfile which does not load is an error had no place for. The path is
        unreachable as installed (``tomllib`` is built in from Python 3.11, ``tomli`` a
        dependency below it), and a broken install is now said to be one."""
        # A None entry in sys.modules makes the import fail
        monkeypatch.setitem(sys.modules, "tomllib", None)
        monkeypatch.setitem(sys.modules, "tomli", None)
        content = '[[package]]\nname = "fallback-pkg"\nversion = "1.0.0"\n'
        expected = f"Cannot read {name}: a TOML library is missing"

        with pytest.raises(ParseError) as excinfo:
            parser.parse(content, source_path=name)
        assert str(excinfo.value).startswith(expected)
        assert isinstance(excinfo.value.__cause__, ImportError)

        lockfile = tmp_path / name
        lockfile.write_text(content, encoding="utf-8")
        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(lockfile)
        assert str(excinfo.value).startswith(expected)

    @pytest.mark.parametrize("name", ["Pipfile.lock", "composer.lock", "conan.lock"])
    def test_json_lockfile_nested_too_deeply_is_an_error(
        self, parser: LockfileParser, name: str
    ) -> None:
        """The JSON the parser loads has the depth limit of every other input."""
        content = '{"default": ' + "[" * 300 + "]" * 300 + "}"
        with pytest.raises(ParseError, match=f"Cannot analyze {name}: input is nested more than"):
            parser.parse(content, source_path=name)

    @pytest.mark.parametrize("name", ["Pipfile.lock", "composer.lock", "conan.lock"])
    def test_json_lockfile_too_deep_to_load_is_an_error(
        self, parser: LockfileParser, name: str
    ) -> None:
        content = "[" * 100_000 + "]" * 100_000
        with pytest.raises(ParseError, match=f"Cannot analyze {name}: JSON input is nested too"):
            parser.parse(content, source_path=name)

    @pytest.mark.parametrize("name", ["poetry.lock", "Cargo.lock"])
    def test_toml_lockfile_too_deep_to_load_is_an_error(
        self, parser: LockfileParser, name: str
    ) -> None:
        """The TOML library gives up on it, by one error or another; no crash either way."""
        content = "a = " + "[" * 100_000 + "]" * 100_000 + "\n"
        with pytest.raises(ParseError, match=f"Cannot (analyze|read) {name}: "):
            parser.parse(content, source_path=name)

    @pytest.mark.parametrize("name", ["Pipfile.lock", "composer.lock", "conan.lock"])
    def test_json_lockfile_that_is_loaded_already_is_used_as_it_is(
        self, parser: LockfileParser, name: str
    ) -> None:
        content, address = LOADED_BY_THE_PARSER[name]
        result = parser.parse(json.loads(content), source_path=name)
        assert [r.address for r in result.resources] == [address]
