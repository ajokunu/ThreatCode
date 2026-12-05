#!/usr/bin/env python3
"""Clone every repository of the manifest at its pinned commit into the cache.

Usage::

    python corpus/agentcore/corpus_fetch.py                  # every repository
    python corpus/agentcore/corpus_fetch.py --only awslabs/agentcore-samples
    python corpus/agentcore/corpus_fetch.py --url https://github.com/aws-ia/terraform-aws-agentcore

What a fetch does, for one repository:

- refuses the URL unless it is, character for character, a URL of the manifest, and
  refuses any host other than github.com;
- fetches exactly the pinned commit, shallow (depth 1) and without blobs, then checks
  out only the paths the units of the manifest need, so only those files are
  downloaded;
- verifies that the commit it holds is the pinned one, and that every unit path
  exists there;
- records sizes in ``fetch.json`` at the root of the cache.

What it never does: run a hook, fetch a submodule the manifest does not pin, follow a
redirect, use a credential or ask for one. git runs with an empty home directory, no
global or system configuration, no credential helper and ``GIT_TERMINAL_PROMPT=0``;
only the https transport is allowed; symbolic links are written as plain files.

Nothing a repository holds is executed, imported or interpreted by this script. It
uses the standard library and the ``git`` program.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Final

import corpus_common as common
from corpus_common import Cache, CorpusError, Manifest, Repository

# The cache holds clones and synthesized output; past this many bytes a fetch stops.
MAX_CACHE_BYTES: Final = 3_000_000_000
GIT_TIMEOUT_SECONDS: Final = 900

# Root files that say under which licence a repository is published. They are always
# checked out, so that the licence recorded in the manifest can be read next to the code.
LICENCE_PATTERNS: Final = ("/LICENSE*", "/LICENCE*", "/COPYING*", "/NOTICE*")

# Environment variables of the caller that git may keep: where programs are, and how
# to reach the network through a proxy. Nothing else is passed on.
_PASSED_ON: Final = (
    "PATH",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
)

# Configuration given on every git command line. It outranks any configuration file.
GIT_CONFIG: Final[tuple[str, ...]] = (
    # no hook of any kind runs
    "core.hooksPath=" + os.devnull,
    # no credential is looked up, stored or asked for
    "credential.helper=",
    "core.askPass=",
    # https only: no ssh, git, file or external transport
    "protocol.allow=never",
    "protocol.https.allow=always",
    # a renamed or moved repository fails loudly instead of being followed elsewhere
    "http.followRedirects=false",
    # a symbolic link in a repository becomes a plain file that holds the target
    "core.symlinks=false",
    # no submodule is fetched unless the manifest pins it
    "submodule.recurse=false",
    "fetch.recurseSubmodules=false",
    # no filter program (for example git-lfs) rewrites files
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.required=false",
    "core.fsmonitor=false",
    "core.autocrlf=false",
    "advice.detachedHead=false",
    "gc.auto=0",
)


def git_environment(home: Path) -> dict[str, str]:
    """The whole environment git runs in.

    ``home`` is an empty directory: git and the HTTP library under it find no
    ``.gitconfig``, no ``.netrc`` and no credential store there.
    """
    environment = {name: os.environ[name] for name in _PASSED_ON if name in os.environ}
    environment.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GCM_INTERACTIVE": "never",
            "LC_ALL": "C",
        }
    )
    return environment


def git_command(
    *arguments: str, git_dir: Path | None = None, work_tree: Path | None = None
) -> list[str]:
    """A git command line with the fixed configuration in front of ``arguments``."""
    command = ["git"]
    for setting in GIT_CONFIG:
        command += ["-c", setting]
    if git_dir is not None:
        command += ["--git-dir", str(git_dir)]
    if work_tree is not None:
        command += ["--work-tree", str(work_tree)]
    return [*command, *arguments]


def sparse_pattern(path: str) -> str:
    """The sparse-checkout pattern for one path of the manifest: that file, or that
    directory and everything below it, and nothing that merely looks like it."""
    escaped = "".join("\\" + char if char in "\\*?[]" else char for char in path)
    return "/" + escaped


def sparse_patterns(checkout: Sequence[str]) -> list[str] | None:
    """The sparse-checkout patterns for a repository, or ``None`` for all of it."""
    if "." in checkout:
        return None
    return [*LICENCE_PATTERNS, *(sparse_pattern(path) for path in sorted(set(checkout)))]


class Fetcher:
    """Fetches repositories of one manifest into one cache."""

    def __init__(self, manifest: Manifest, cache: Cache, *, verbose: bool = False) -> None:
        self.manifest = manifest
        self.cache = cache
        self.verbose = verbose
        self.home = cache.root / ".empty-home"

    # -- git ---------------------------------------------------------------------------

    def _git(self, *arguments: str, git_dir: Path, work_tree: Path | None = None) -> str:
        command = git_command(*arguments, git_dir=git_dir, work_tree=work_tree)
        if self.verbose:
            print("  $ git " + " ".join(arguments), file=sys.stderr)
        self.home.mkdir(parents=True, exist_ok=True)
        try:
            finished = subprocess.run(  # noqa: S603 - git with an argument list, no shell
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=git_environment(self.home),
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise CorpusError(f"git {arguments[0]} ran longer than {error.timeout}s") from error
        except OSError as error:
            raise CorpusError(f"git could not be started: {error}") from error
        if finished.returncode != 0:
            text = common.safe_text(finished.stderr.decode("utf-8", "replace")).strip()
            raise CorpusError(f"git {arguments[0]} failed: {common.tail(text, 600)}")
        return finished.stdout.decode("utf-8", "replace").strip()

    # -- one repository ------------------------------------------------------------------

    def fetch(self, url: str, *, force: bool = False) -> dict[str, Any]:
        """Fetch the repository ``url`` stands for and return its record.

        Raises:
            RefusedError: when ``url`` is not a GitHub URL of the manifest.
            CorpusError: when the fetch fails or the result is not the pinned commit.
        """
        repo = common.check_fetchable(url, self.manifest)
        git_dir = self.cache.git_dir(repo)
        worktree = self.cache.worktree(repo)
        patterns = sparse_patterns(repo.checkout)
        if not force and self._is_current(repo, git_dir, worktree, patterns):
            return self._record(repo, git_dir, worktree, fetched=False)

        for stale in (git_dir, worktree):
            if stale.exists():
                shutil.rmtree(stale)
        worktree.mkdir(parents=True)
        git_dir.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._clone(repo.url, repo.commit, git_dir, worktree, patterns)
            for submodule in repo.data["submodules"]:
                self._fetch_submodule(repo, submodule, worktree)
            self._verify(repo, git_dir, worktree)
        except CorpusError:
            # a half-made clone is never left behind to be taken for a good one
            shutil.rmtree(worktree, ignore_errors=True)
            shutil.rmtree(git_dir, ignore_errors=True)
            raise
        (git_dir / "threatcode-sparse.json").write_text(
            json.dumps(patterns), encoding="utf-8", newline="\n"
        )
        return self._record(repo, git_dir, worktree, fetched=True)

    def _clone(
        self, url: str, commit: str, git_dir: Path, worktree: Path, patterns: list[str] | None
    ) -> None:
        self._git("init", "--quiet", git_dir=git_dir, work_tree=worktree)
        for name, value in (
            ("remote.origin.url", url + ".git"),
            ("remote.origin.promisor", "true"),
            ("remote.origin.partialclonefilter", "blob:none"),
            ("core.worktree", str(worktree)),
        ):
            self._git("config", name, value, git_dir=git_dir)
        if patterns is not None:
            self._git("config", "core.sparseCheckout", "true", git_dir=git_dir)
            self._git("config", "core.sparseCheckoutCone", "false", git_dir=git_dir)
            (git_dir / "info").mkdir(exist_ok=True)
            (git_dir / "info" / "sparse-checkout").write_text(
                "\n".join(patterns) + "\n", encoding="utf-8", newline="\n"
            )
        self._git(
            "fetch",
            "--quiet",
            "--depth=1",
            "--filter=blob:none",
            "--no-tags",
            "--no-recurse-submodules",
            "origin",
            commit,
            git_dir=git_dir,
        )
        fetched = self._git("rev-parse", "--verify", "FETCH_HEAD^{commit}", git_dir=git_dir)
        if fetched != commit:
            raise CorpusError(f"{url}: asked for {commit} and was given {fetched}")
        self._git("checkout", "--quiet", "--detach", commit, git_dir=git_dir, work_tree=worktree)

    def _fetch_submodule(
        self, repo: Repository, submodule: Mapping[str, Any], worktree: Path
    ) -> None:
        errors = common.url_errors(submodule["url"])
        if errors or not common.is_safe_relative_path(submodule["path"]):
            raise common.RefusedError(
                f"{repo.id}: pinned submodule {submodule['path']!r} is not fetched: "
                + "; ".join(errors or ["its path is not inside the repository"])
            )
        target = worktree.joinpath(*PurePosixPath(submodule["path"]).parts)
        git_dir = self.cache.git_dir(repo).with_suffix(".submodules") / common.unit_id(
            "submodule", submodule["path"]
        )
        shutil.rmtree(git_dir, ignore_errors=True)
        shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True)
        git_dir.parent.mkdir(parents=True, exist_ok=True)
        self._clone(submodule["url"], submodule["commit"], git_dir, target, None)

    def _is_current(
        self, repo: Repository, git_dir: Path, worktree: Path, patterns: list[str] | None
    ) -> bool:
        marker = git_dir / "threatcode-sparse.json"
        if not (worktree.is_dir() and marker.is_file()):
            return False
        try:
            if json.loads(marker.read_text(encoding="utf-8")) != patterns:
                return False
            self._verify(repo, git_dir, worktree)
        except (CorpusError, ValueError, OSError):
            return False
        return True

    def _verify(self, repo: Repository, git_dir: Path, worktree: Path) -> None:
        head = self._git("rev-parse", "--verify", "HEAD^{commit}", git_dir=git_dir)
        if head != repo.commit:
            raise CorpusError(f"{repo.id}: the clone is at {head}, the pin is {repo.commit}")
        for unit in repo.units:
            path = worktree.joinpath(*PurePosixPath(unit.path).parts)
            is_file = unit.method == common.METHOD_AS_IS
            if not (path.is_file() if is_file else path.is_dir()) or path.is_symlink():
                kind = "file" if is_file else "directory"
                raise CorpusError(f"{repo.id}: the pin holds no {kind} {unit.path!r}")

    def _record(
        self, repo: Repository, git_dir: Path, worktree: Path, *, fetched: bool
    ) -> dict[str, Any]:
        files = sum(len(names) for _dir, _dirs, names in os.walk(worktree))
        return {
            "url": repo.url,
            "commit": repo.commit,
            "verified": True,
            "fetched_now": fetched,
            "date": common.utc_date(),
            "checkout": list(repo.checkout),
            "files": files,
            "worktree_bytes": common.directory_size(worktree),
            "git_bytes": common.directory_size(git_dir)
            + common.directory_size(git_dir.with_suffix(".submodules")),
        }


def fetch_all(
    manifest: Manifest,
    cache: Cache,
    urls: Sequence[str],
    *,
    force: bool = False,
    verbose: bool = False,
    max_bytes: int = MAX_CACHE_BYTES,
) -> tuple[dict[str, Any], list[str]]:
    """Fetch ``urls`` one after another; return the record and what went wrong."""
    fetcher = Fetcher(manifest, cache, verbose=verbose)
    record_path = cache.fetch_record
    record: dict[str, Any] = {"repositories": {}}
    if record_path.is_file():
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except ValueError:
            record = {"repositories": {}}
    known = {repo.url: repo.id for repo in manifest.repositories}
    record["repositories"] = {
        repo_id: entry
        for repo_id, entry in record.get("repositories", {}).items()
        if repo_id in known.values()
    }
    problems: list[str] = []
    for url in urls:
        size = common.directory_size(cache.root)
        if size > max_bytes:
            problems.append(f"the cache holds {size} bytes, more than {max_bytes}: stopped")
            break
        try:
            entry = fetcher.fetch(url, force=force)
        except CorpusError as error:
            problems.append(f"{url}: {error}")
            print(f"FAILED  {url}: {error}", file=sys.stderr)
            continue
        record["repositories"][known[url]] = entry
        state = "fetched" if entry["fetched_now"] else "current"
        megabytes = (entry["worktree_bytes"] + entry["git_bytes"]) / 1e6
        print(f"{state:8}{known[url]}  {entry['commit'][:12]}  {megabytes:.1f} MB")
        cache.root.mkdir(parents=True, exist_ok=True)
        record["cache_bytes"] = common.directory_size(cache.root)
        record_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n", "utf-8", newline="\n"
        )
    return record, problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
    parser.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    parser.add_argument("--only", action="append", default=[], metavar="OWNER/NAME")
    parser.add_argument("--url", action="append", default=[], help="fetch this manifest URL")
    parser.add_argument("--force", action="store_true", help="fetch again what is current")
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args(argv)

    try:
        manifest = common.load_manifest(arguments.manifest)
        cache = common.cache_from(arguments.cache)
        urls = list(arguments.url)
        urls += [manifest.repository(repo_id).url for repo_id in arguments.only]
        if not urls:
            urls = [repo.url for repo in manifest.repositories]
        # every URL is checked before the first byte is fetched
        for url in urls:
            common.check_fetchable(url, manifest)
        record, problems = fetch_all(
            manifest, cache, urls, force=arguments.force, verbose=arguments.verbose
        )
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    total = record.get("cache_bytes", 0) / 1e6
    print(f"{len(record['repositories'])} repositories in {cache.root}, {total:.1f} MB in all")
    for problem in problems:
        print(f"problem: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
