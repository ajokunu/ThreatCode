"""Tests for what keeps a sample in its container: the firewall of the entry script, the
install flags, the unit path check, the docker client and how output is read back.

The entry script is run here, on the host, with stand-ins for ``id``, ``iptables``,
``ip6tables`` and ``setpriv`` that only write down how they were called. It is this
project's own script; no sample code runs in these tests and no container starts.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import CONTAINER_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
synthesize = load_corpus_script("corpus_synthesize")
driver = load_corpus_script("unit_driver", CONTAINER_DIR)

RESOLV_LINE = "resolv_conf=/etc/resolv.conf"
STUB = """#!/bin/sh
count=$(($(cat "$STUB_DIR/count") + 1))
echo "$count" > "$STUB_DIR/count"
{ printf '%s' "NAME"; for word in "$@"; do printf ' %s' "$word"; done; printf '\\n'; } \\
    >> "$STUB_DIR/log"
if [ "$count" = "${STUB_FAIL_AT:-0}" ]; then exit 1; fi
exit 0
"""
SETPRIV = """#!/bin/sh
{ printf '%s' setpriv; for word in "$@"; do printf ' %s' "$word"; done; printf '\\n'; } \\
    >> "$STUB_DIR/setpriv"
"""

PRIVATE_RANGES = (
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
    "192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4"
).split()
RESOLVERS = ("192.0.2.53", "198.51.100.7")

EXPECTED_FIREWALL = [
    "iptables -F OUTPUT",
    "iptables -A OUTPUT -o lo -j ACCEPT",
    "iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    *[
        f"iptables -A OUTPUT -d {resolver} -p {protocol} --dport 53 -j ACCEPT"
        for resolver in RESOLVERS
        for protocol in ("udp", "tcp")
    ],
    *[
        f"iptables -A OUTPUT -d {block} -j REJECT --reject-with icmp-admin-prohibited"
        for block in PRIVATE_RANGES
    ],
    "iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT",
    "iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited",
    "iptables -P OUTPUT DROP",
    "ip6tables -F OUTPUT",
    "ip6tables -A OUTPUT -o lo -j ACCEPT",
    "ip6tables -A OUTPUT -j REJECT",
    "ip6tables -P OUTPUT DROP",
]
EXPECTED_SETPRIV = (
    "setpriv --reuid 10001 --regid 10001 --clear-groups --inh-caps=-all --ambient-caps=-all "
    "--bounding-set=-all --no-new-privs -- python3 /opt/threatcode-corpus/unit_driver.py deps"
)


class EntryScript:
    """A copy of entry.sh that reads a resolver file of the test, and its stand-ins."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.stubs = root / "bin"
        self.stubs.mkdir()
        for name in ("iptables", "ip6tables"):
            self._write(self.stubs / name, STUB.replace("NAME", name))
        self._write(self.stubs / "setpriv", SETPRIV)
        self._write(self.stubs / "id", '#!/bin/sh\necho "${STUB_UID:-0}"\n')
        self.resolv = root / "resolv.conf"
        self.resolv.write_text(
            "# a comment\nnameserver 192.0.2.53\nnameserver fe80::1\n"
            "nameserver 198.51.100.7\noptions ndots:0\n",
            encoding="utf-8",
        )
        text = (CONTAINER_DIR / "entry.sh").read_text(encoding="utf-8")
        assert text.count(RESOLV_LINE) == 1
        self.script = root / "entry.sh"
        self.script.write_text(text.replace(RESOLV_LINE, f"resolv_conf={self.resolv}"), "utf-8")

    @staticmethod
    def _write(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def run(self, **environment: str) -> tuple[int, list[str], list[str]]:
        (self.root / "count").write_text("0", encoding="utf-8")
        for name in ("log", "setpriv"):
            (self.root / name).write_text("", encoding="utf-8")
        done = subprocess.run(
            ["bash", str(self.script), "python3", "/opt/threatcode-corpus/unit_driver.py", "deps"],
            env={"PATH": f"{self.stubs}:/usr/bin:/bin", "STUB_DIR": str(self.root), **environment},
            capture_output=True,
            check=False,
            timeout=60,
        )
        log = (self.root / "log").read_text(encoding="utf-8").splitlines()
        setpriv = (self.root / "setpriv").read_text(encoding="utf-8").splitlines()
        return done.returncode, log, setpriv


@pytest.fixture
def entry(tmp_path: Path) -> EntryScript:
    if shutil.which("bash") is None or shutil.which("awk") is None:
        pytest.skip("bash and awk are needed to run the entry script")
    return EntryScript(tmp_path)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="entry.sh runs only inside the Linux container, and its stand-ins are POSIX "
    "shell scripts started through PATH",
)
class TestEntryScript:
    def test_the_firewall_is_exactly_this_sequence_and_then_root_is_dropped(
        self, entry: EntryScript
    ) -> None:
        code, log, setpriv = entry.run()
        assert code == 0
        assert log == EXPECTED_FIREWALL
        assert setpriv == [EXPECTED_SETPRIV]

    def test_private_ranges_are_refused_before_port_443_is_opened(self) -> None:
        accept = EXPECTED_FIREWALL.index("iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT")
        rejects = [
            i for i, rule in enumerate(EXPECTED_FIREWALL) if "-d " in rule and "REJECT" in rule
        ]
        assert len(rejects) == len(PRIVATE_RANGES) and max(rejects) < accept

    @pytest.mark.parametrize("position", range(1, len(EXPECTED_FIREWALL) + 1))
    def test_a_failing_firewall_command_stops_everything(
        self, entry: EntryScript, position: int
    ) -> None:
        code, log, setpriv = entry.run(STUB_FAIL_AT=str(position))
        assert code != 0
        assert log == EXPECTED_FIREWALL[:position]
        assert setpriv == []

    def test_without_root_nothing_runs(self, entry: EntryScript) -> None:
        code, log, setpriv = entry.run(STUB_UID="10001")
        assert code == 96 and log == [] and setpriv == []

    def test_without_a_resolver_file_nothing_runs(self, entry: EntryScript) -> None:
        entry.resolv.unlink()
        code, log, setpriv = entry.run()
        assert code != 0 and log == [] and setpriv == []


class RecordedRuns:
    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.fail: set[int] = set()

    def __call__(self, command: Any, cwd: Path, extra: Any = None) -> tuple[int, str]:
        self.commands.append(list(command))
        return (1, "ERESOLVE could not resolve") if len(self.commands) in self.fail else (0, "")


@pytest.fixture
def sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "src"
    root.mkdir()
    monkeypatch.setattr(driver, "SOURCE", root)
    monkeypatch.setattr(driver, "WORK", tmp_path)
    return root


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def installs(commands: list[list[str]]) -> list[list[str]]:
    """The npm and pnpm commands that install packages."""
    return [
        command
        for command in commands
        if command[0] in ("npm", "pnpm") and command[1] in ("install", "ci")
    ]


class TestInstallFlags:
    def test_pnpm_runs_no_script_and_no_pnpmfile(
        self, sample: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write(sample, {"pnpm-lock.yaml": "", "package.json": "{}", "infra/package.json": "{}"})
        runs = RecordedRuns()
        runs.fail = {1}  # the frozen lock file fails: the fallback runs too
        monkeypatch.setattr(driver, "run", runs)
        driver.install_node(sample / "infra", [])
        found = installs(runs.commands)
        assert [command[:2] for command in found] == [["pnpm", "install"], ["pnpm", "install"]]
        for command in found:
            assert "--ignore-scripts" in command and "--ignore-pnpmfile" in command

    def test_npm_runs_no_script_in_any_attempt(
        self, sample: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write(sample, {"package.json": "{}", "package-lock.json": "{}"})
        runs = RecordedRuns()
        runs.fail = {1, 2}  # ci fails, install fails on peer dependencies, legacy works
        monkeypatch.setattr(driver, "run", runs)
        driver.install_node(sample, [])
        found = installs(runs.commands)
        assert [command[1] for command in found] == ["ci", "install", "install"]
        assert "--legacy-peer-deps" in found[2]
        for command in found:
            assert "--ignore-scripts" in command

    def test_tools_started_through_npx_are_installed_without_scripts(
        self, sample: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runs = RecordedRuns()
        monkeypatch.setattr(driver, "run", runs)
        driver.install_npx_tools("npx ts-node bin/app.ts && npx -y tsx x", sample, str(sample), [])
        found = installs(runs.commands)
        assert len(found) == 2
        for command in found:
            assert "--ignore-scripts" in command

    def test_agent_code_of_an_agentcore_project_is_installed_without_scripts(
        self, sample: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write(
            sample,
            {
                "agentcore/agentcore.json": '{"runtime": "PYTHON_3_12"}',
                "agentcore/cdk/cdk.json": "{}",
                "app/one/package.json": "{}",
                "app/two/package.json": "{}",
                "app/three/pyproject.toml": "[project]\nname = 'x'\n",
            },
        )
        runs = RecordedRuns()
        monkeypatch.setattr(driver, "run", runs)
        driver.install_packaged_code(sample / "agentcore" / "cdk", [])
        found = installs(runs.commands)
        assert len(found) == 2
        for command in found:
            assert "--ignore-scripts" in command
        wheels = [command for command in runs.commands if command[:3] == ["uv", "pip", "install"]]
        assert wheels and all("--only-binary" in command for command in wheels)


class TestUnitPath:
    def test_a_unit_path_that_leaves_the_sample_is_refused(
        self, sample: Path, tmp_path: Path
    ) -> None:
        (tmp_path / "outside").mkdir()
        (sample / "infra").mkdir()
        os.symlink(tmp_path / "outside", sample / "link")
        assert driver.unit_directory("infra") == (sample / "infra").resolve()
        for unit in ("../outside", "link", "infra/../../outside", str(tmp_path / "outside")):
            with pytest.raises(driver.Finished, match="leaves the sample") as raised:
                driver.unit_directory(unit)
            assert raised.value.state == driver.FAILED

    def test_a_missing_directory_is_a_failure_of_its_own(self, sample: Path) -> None:
        with pytest.raises(driver.Finished, match="has no directory"):
            driver.unit_directory("absent")


def tar_of(entries: list[tuple[str, Any]]) -> io.BytesIO:
    """A tar stream: ``(name, bytes)`` is a file, ``(name, None)`` a directory,
    ``(name, ("link", target))`` a symbolic link, ``(name, ("hard", target))`` a hard
    link and ``(name, ("device", 0))`` a character device."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(content, tuple):
                kind, target = content
                info.type = {
                    "link": tarfile.SYMTYPE,
                    "hard": tarfile.LNKTYPE,
                    "device": tarfile.CHRTYPE,
                }[kind]
                info.linkname = str(target)
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    buffer.seek(0)
    return buffer


def files_under(root: Path) -> list[str]:
    return sorted(
        path.relative_to(root).as_posix() for path in root.rglob("*") if not path.is_dir()
    )


class TestExtraction:
    limits = synthesize.Limits()

    def test_only_regular_files_at_safe_paths_are_written(self, tmp_path: Path) -> None:
        stream = tar_of(
            [
                ("out", None),
                ("out/plan.json", b"{}"),
                ("out/cdk.out", None),
                ("out/cdk.out/A.template.json", b"{}"),
                ("out/link", ("link", "/etc/passwd")),
                ("out/hard", ("hard", "out/plan.json")),
                ("out/device", ("device", 0)),
                ("out/../escape", b"x"),
                ("/abs", b"x"),
                ("out/a/../../b", b"x"),
                ("other/x", b"x"),
            ]
        )
        destination = tmp_path / "dest" / "synth"
        assert synthesize.extract_output(stream, destination, self.limits) is None
        assert files_under(tmp_path) == [
            "dest/synth/cdk.out/A.template.json",
            "dest/synth/plan.json",
        ]
        assert not any(path.is_symlink() for path in tmp_path.rglob("*"))

    def test_output_over_the_size_limit_is_refused(self, tmp_path: Path) -> None:
        limits = synthesize.Limits(output_bytes=50_000)
        stream = tar_of([("out", None), ("out/big", b"x" * 100_000)])
        problem = synthesize.extract_output(stream, tmp_path / "d", limits)
        assert problem is not None and "larger than 50000 bytes" in problem

    def test_output_with_too_many_entries_is_refused(self, tmp_path: Path) -> None:
        limits = synthesize.Limits(output_entries=10)
        stream = tar_of([("out", None)] + [(f"out/{n}", b"") for n in range(20)])
        problem = synthesize.extract_output(stream, tmp_path / "d", limits)
        assert problem is not None and "more than 10 entries" in problem

    def test_no_output_directory_is_no_output_and_garbage_is_refused(self, tmp_path: Path) -> None:
        assert synthesize.extract_output(io.BytesIO(b""), tmp_path / "a", self.limits) is None
        problem = synthesize.extract_output(io.BytesIO(b"x" * 5000), tmp_path / "b", self.limits)
        assert problem is not None and "could not be read" in problem

    def test_a_file_where_a_directory_should_be_is_refused(self, tmp_path: Path) -> None:
        stream = tar_of([("out", None), ("out/a", b"x"), ("out/a/b", b"y")])
        problem = synthesize.extract_output(stream, tmp_path / "d", self.limits)
        assert problem is not None and "could not be read" in problem

    def test_a_file_over_the_per_file_cap_is_left_out_and_the_rest_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(synthesize, "MAX_INPUT_BYTES", 100)
        stream = tar_of([("out", None), ("out/big", b"x" * 101), ("out/small", b"y" * 100)])
        destination = tmp_path / "d"
        assert synthesize.extract_output(stream, destination, self.limits) is None
        assert files_under(destination) == ["small"]

    def test_every_file_is_written_new_and_through_no_link(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside.txt"
        outside.write_text("host", encoding="utf-8")
        destination = tmp_path / "d"
        destination.mkdir()
        os.symlink(outside, destination / "plan.json")
        os.symlink(tmp_path / "nowhere", destination / "dangling.json")
        stream = tar_of(
            [
                ("out", None),
                ("out/plan.json", b"container"),
                ("out/dangling.json", b"container"),
                ("out/twice", b"first"),
                ("out/twice", b"second, longer"),
            ]
        )
        assert synthesize.extract_output(stream, destination, self.limits) is None
        assert outside.read_text(encoding="utf-8") == "host"
        assert not (tmp_path / "nowhere").exists()
        assert (destination / "twice").read_bytes() == b"first"

    def test_files_are_opened_exclusive_and_without_following_a_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        opened: list[int] = []
        real_open = os.open

        def recording_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if flags & os.O_WRONLY:
                opened.append(flags)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(synthesize.os, "open", recording_open)
        stream = tar_of([("out", None), ("out/a", b"x"), ("out/b/c", b"y")])
        assert synthesize.extract_output(stream, tmp_path / "d", self.limits) is None
        assert len(opened) == 2
        for flags in opened:
            assert flags & os.O_CREAT and flags & os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):  # Windows has none: see the test below
                assert flags & os.O_NOFOLLOW

    def test_without_o_nofollow_a_name_that_is_already_there_is_never_opened(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Windows has no ``O_NOFOLLOW``, and there ``O_EXCL`` follows a dangling link and
        creates its target; so a name that is already there, as a link or anything
        else, is left alone before anything is opened."""
        monkeypatch.setattr(synthesize, "_NOFOLLOW", 0)
        opened: list[str] = []
        real_open = os.open

        def recording_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if flags & os.O_WRONLY:
                opened.append(Path(path).name)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(synthesize.os, "open", recording_open)
        destination = tmp_path / "d"
        destination.mkdir()
        (destination / "plan.json").write_bytes(b"host")
        os.symlink(tmp_path / "nowhere", destination / "dangling.json")
        stream = tar_of(
            [
                ("out", None),
                ("out/plan.json", b"container"),
                ("out/dangling.json", b"container"),
                ("out/new.json", b"container"),
            ]
        )
        assert synthesize.extract_output(stream, destination, self.limits) is None
        assert opened == ["new.json"]
        assert (destination / "plan.json").read_bytes() == b"host"
        assert not (tmp_path / "nowhere").exists()
        assert (destination / "new.json").read_bytes() == b"container"

    def test_without_o_nofollow_a_directory_that_was_there_is_listed_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The link is in a directory below the destination, which was there before; the
        directory is listed once for all its files, and one that the extraction made not
        at all."""
        monkeypatch.setattr(synthesize, "_NOFOLLOW", 0)
        listed: list[str] = []
        real_listdir = os.listdir

        def recording_listdir(path: Any = ".") -> list[str]:
            listed.append(Path(path).name)
            return real_listdir(path)

        monkeypatch.setattr(synthesize.os, "listdir", recording_listdir)
        destination = tmp_path / "d"
        (destination / "old").mkdir(parents=True)
        os.symlink(tmp_path / "nowhere", destination / "old" / "dangling.json")
        entries: list[tuple[str, Any]] = [("out", None), ("out/old/dangling.json", b"container")]
        entries += [(f"out/old/f{number}", b"x") for number in range(200)]
        entries += [(f"out/fresh/f{number}", b"x") for number in range(200)]
        assert synthesize.extract_output(tar_of(entries), destination, self.limits) is None
        assert not (tmp_path / "nowhere").exists()
        assert len(files_under(destination / "old")) == 201  # 200 files and the link
        assert (destination / "old" / "dangling.json").is_symlink()
        assert listed == ["old"]
        assert len(files_under(destination / "fresh")) == 200

    @pytest.mark.parametrize("member", ["x.", "x ", "x. .", "x"])
    def test_where_the_system_drops_trailing_dots_and_spaces_a_link_is_still_found(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str
    ) -> None:
        """Windows resolves ``x.`` and ``x `` to ``x``, so a link ``x`` in the listing is
        what a member of either name would open through."""
        monkeypatch.setattr(synthesize, "_NOFOLLOW", 0)
        monkeypatch.setattr(synthesize, "_TRAILING_STRIPPED", True)
        directory = tmp_path / "d"
        directory.mkdir()
        os.symlink(tmp_path / "nowhere", directory / "x")
        assert synthesize._Directory(directory, made=False).holds(member)
        assert not synthesize._Directory(directory, made=False).holds("y.")

    @pytest.mark.parametrize("nofollow", [True, False], ids=["o_nofollow", "no_o_nofollow"])
    def test_a_deep_tree_costs_one_check_per_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nofollow: bool
    ) -> None:
        """Also where there is no ``O_NOFOLLOW`` (Windows), which checks each name for a
        link before it creates the file: that check was one ``lstat`` per file."""
        if not nofollow:
            monkeypatch.setattr(synthesize, "_NOFOLLOW", 0)
        depth = synthesize.MAX_MEMBER_DEPTH - 1
        chain = ["out/" + "/".join(["d"] * level) for level in range(1, depth + 1)]
        entries: list[tuple[str, Any]] = [("out", None), *((name, None) for name in chain)]
        entries += [(f"{chain[number % depth]}/f{number}", b"") for number in range(5000)]
        calls = {"lstat": 0, "mkdir": 0}
        real_lstat, real_mkdir = os.lstat, os.mkdir

        def counting_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            calls["lstat"] += 1
            return real_lstat(path, *args, **kwargs)

        def counting_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
            calls["mkdir"] += 1
            real_mkdir(path, *args, **kwargs)

        monkeypatch.setattr(synthesize.os, "lstat", counting_lstat)
        monkeypatch.setattr(synthesize.os, "mkdir", counting_mkdir)
        destination = tmp_path / "d"
        limits = synthesize.Limits(output_entries=10_000)
        started = time.monotonic()
        assert synthesize.extract_output(tar_of(entries), destination, limits) is None
        elapsed = time.monotonic() - started
        # one lstat and one mkdir per directory, not one per directory per file; the
        # destination itself is made through pathlib, which reaches os.mkdir by this name
        # only from Python 3.11 on, so its one call is counted there and not on 3.10
        assert calls["lstat"] == depth
        assert calls["mkdir"] in (depth, depth + 1)
        assert len(files_under(destination)) == 5000
        assert elapsed < 60, elapsed

    def test_a_member_deeper_than_the_cap_is_left_out(self, tmp_path: Path) -> None:
        cap = synthesize.MAX_MEMBER_DEPTH
        deepest = "out/" + "/".join(["d"] * (cap - 1)) + "/kept"
        deeper = "out/" + "/".join(["d"] * cap) + "/left-out"
        reviewer = "out/" + "/".join(["e"] * 400) + "/left-out"
        stream = tar_of([("out", None), (deepest, b"x"), (deeper, b"x"), (reviewer, b"x")])
        started = time.monotonic()
        assert synthesize.extract_output(stream, tmp_path / "d", self.limits) is None
        assert time.monotonic() - started < 60
        assert [name.rsplit("/", 1)[1] for name in files_under(tmp_path / "d")] == ["kept"]
        assert not (tmp_path / "d" / "e").exists()


class FakeProcess:
    def __init__(self, output: bytes, code: int = 0) -> None:
        self.stdout = io.BytesIO(output)
        self.code = code
        self.killed = False

    def wait(self, timeout: float | None = None) -> int:
        return self.code

    def kill(self) -> None:
        self.killed = True


class TestDockerClient:
    @pytest.fixture
    def docker(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        config = tmp_path / "config"
        config.mkdir()
        # what a user's configuration may hold, proxies included, never reaches docker
        (config / "config.json").write_text(
            '{"proxies": {"default": {"httpProxy": "x"}}}', encoding="utf-8"
        )
        (config / "contexts").mkdir()
        self.calls: list[list[str]] = []
        self.started: list[list[str]] = []

        def run(command: Any, *args: Any, **kwargs: Any) -> Any:
            self.calls.append(list(command))
            out = (
                b"unix:///Users/someone/.docker/run/docker.sock\n" if "context" in command else b""
            )
            return subprocess.CompletedProcess(command, 0, out, b"")

        def popen(command: Any, *args: Any, **kwargs: Any) -> FakeProcess:
            self.started.append(list(command))
            return FakeProcess(self.output)

        self.output = b"done\n"
        monkeypatch.setattr(synthesize.subprocess, "run", run)
        monkeypatch.setattr(synthesize.subprocess, "Popen", popen)
        return synthesize.Docker(config)

    def test_every_container_command_has_an_empty_configuration_and_the_endpoint(
        self, docker: Any, tmp_path: Path
    ) -> None:
        finished = docker.run(["docker", "run", "--name", "n", "IMAGE", "true"], 60, 1000)
        assert finished.code == 0 and finished.text == "done\n"
        (started,) = self.started
        config = str(tmp_path / "config")
        assert started[:6] == [
            "docker", "--config", config, "--host",
            "unix:///Users/someone/.docker/run/docker.sock", "run",
        ]  # fmt: skip
        assert list((tmp_path / "config").iterdir()) == []
        # the endpoint is read once, with the user's own configuration
        assert self.calls[0][:3] == ["docker", "context", "inspect"]
        docker.remove_volume("v")
        assert self.calls[-1][:5] == ["docker", "--config", config, "--host", started[4]]

    def test_a_container_that_writes_too_much_is_stopped(self, docker: Any) -> None:
        self.output = b"y" * 5_000_000
        finished = docker.run(["docker", "run", "--name", "noisy", "IMAGE"], 60, 1_000_000)
        assert finished.too_much_output and finished.code is None
        assert "bytes left out" in finished.text and len(finished.text) < 300_000
        assert any(call[-3:] == ["rm", "--force", "noisy"] for call in self.calls)

    def test_a_docker_command_is_required(self, docker: Any) -> None:
        with pytest.raises(common.CorpusError, match="not a docker command"):
            docker.command(["sh", "-c", "x"])
