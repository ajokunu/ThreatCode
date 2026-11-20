"""Tests for secret scanner."""

from pathlib import Path

import pytest

from threatcode.engine.secrets.scanner import SecretScanner


@pytest.fixture
def scanner() -> SecretScanner:
    return SecretScanner()


_FIXTURES = Path(__file__).parent.parent / "fixtures" / "secrets"


class TestSecretScanner:
    def test_scan_file_with_secrets(self, scanner: SecretScanner) -> None:
        findings = scanner.scan(str(_FIXTURES / "has_secrets.py"))
        assert len(findings) > 0
        rule_ids = {f.rule_id for f in findings}
        # Should detect AWS key, GitHub token, private key, etc.
        assert "SECRET_AWS_ACCESS_KEY" in rule_ids
        assert "SECRET_GITHUB_PAT" in rule_ids
        assert "SECRET_PRIVATE_KEY" in rule_ids

    def test_scan_clean_file(self, scanner: SecretScanner) -> None:
        findings = scanner.scan(str(_FIXTURES / "clean_file.py"))
        # Clean file should have zero or very few findings
        # (allow-list should catch placeholder/example values)
        assert len(findings) == 0

    def test_scan_directory(self, scanner: SecretScanner) -> None:
        findings = scanner.scan(str(_FIXTURES))
        # Should find secrets in has_secrets.py
        assert len(findings) > 0
        files = {f.file_path for f in findings}
        assert any("has_secrets" in f for f in files)

    def test_finding_has_redacted_match(self, scanner: SecretScanner) -> None:
        findings = scanner.scan(str(_FIXTURES / "has_secrets.py"))
        for f in findings:
            # Redacted match should contain asterisks
            assert "****" in f.match

    def test_finding_has_line_number(self, scanner: SecretScanner) -> None:
        findings = scanner.scan(str(_FIXTURES / "has_secrets.py"))
        for f in findings:
            assert f.line_number > 0

    def test_binary_files_skipped(self, scanner: SecretScanner, tmp_path: Path) -> None:
        binary_file = tmp_path / "test.bin"
        binary_file.write_bytes(b"\x00\x01\x02AKIA1234567890123456\x00")
        findings = scanner.scan(str(binary_file))
        assert len(findings) == 0

    def test_findings_follow_the_sorted_tree(
        self, scanner: SecretScanner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The order of the findings must not depend on how the file system lists files."""
        import os

        names = ["b/2.py", "a/2.py", "c.py", "a/1.py", "b/1.py", "a/x/3.py"]
        for name in names:
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('key = "AKIA1234567890123456"\n')
        real_walk = os.walk

        def reversed_walk(top, *args, **kwargs):  # type: ignore[no-untyped-def]
            for root, dirs, files in real_walk(top, *args, **kwargs):
                dirs.sort(reverse=True)
                files.sort(reverse=True)
                yield root, dirs, files

        monkeypatch.setattr(os, "walk", reversed_walk)
        findings = scanner.scan(str(tmp_path))

        found = [Path(f.file_path).relative_to(tmp_path).as_posix() for f in findings]
        # A directory's files in name order, then its subdirectories in name order
        assert found == ["c.py", "a/1.py", "a/2.py", "a/x/3.py", "b/1.py", "b/2.py"]

    def test_large_files_skipped(self, scanner: SecretScanner, tmp_path: Path) -> None:
        large_file = tmp_path / "large.txt"
        large_file.write_text("AKIA1234567890123456\n" * 100000)
        findings = scanner.scan(str(large_file))
        assert len(findings) == 0  # File exceeds 1MB limit


class TestSecretScannerConfig:
    def test_custom_skip_paths(self) -> None:
        from threatcode.engine.secrets.config import SecretScanConfig

        config = SecretScanConfig(skip_paths=["*has_secrets*"])
        scanner = SecretScanner(config=config)
        findings = scanner.scan(str(Path(__file__).parent.parent / "fixtures" / "secrets"))
        assert len(findings) == 0


class TestSecretScannerEdgeCases:
    def test_long_allow_pattern_skipped(self) -> None:
        """ReDoS: patterns exceeding max length are rejected."""
        from threatcode.engine.secrets.config import SecretScanConfig

        long_pattern = "a" * 600
        config = SecretScanConfig(allow_patterns=[long_pattern])
        scanner = SecretScanner(config=config)
        # Should not raise and should have empty allow list
        assert len(scanner._global_allow) == 0

    def test_invalid_allow_pattern_skipped(self) -> None:
        """Invalid regex patterns are gracefully skipped."""
        from threatcode.engine.secrets.config import SecretScanConfig

        config = SecretScanConfig(allow_patterns=["[invalid"])
        scanner = SecretScanner(config=config)
        assert len(scanner._global_allow) == 0

    def test_glob_skip_patterns_use_fnmatch(self) -> None:
        """Skip patterns should use fnmatch.translate, not naive replace."""
        from threatcode.engine.secrets.config import SecretScanConfig

        config = SecretScanConfig(skip_paths=["*.min.js", "vendor/*"])
        scanner = SecretScanner(config=config)
        assert scanner._should_skip("bundle.min.js")
        assert scanner._should_skip("vendor/lib.py")
        assert not scanner._should_skip("app/main.py")
