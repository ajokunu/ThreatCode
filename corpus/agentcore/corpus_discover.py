#!/usr/bin/env python3
"""Find the repositories the corpus is drawn from: the search behind ``manifest.json``.

Usage::

    python corpus/agentcore/corpus_discover.py search     # stage A: candidates
    python corpus/agentcore/corpus_discover.py test       # stage B: content test
    python corpus/agentcore/corpus_discover.py draw       # stage C: who is selected
    python corpus/agentcore/corpus_discover.py compare    # against population.json
    python corpus/agentcore/corpus_discover.py units OWNER/NAME   # stage D: its units

The method, the query, the organizations, the patterns and the seed are read from the
``search`` block of the manifest, so this script and the manifest cannot drift apart.

- ``search`` asks the GitHub repository search, without authentication, for every
  repository of each organization that mentions the search term, and writes
  ``candidates.json``.
- ``test`` reads, for every candidate, the files that can hold infrastructure as code
  at the head of the default branch and matches them against the patterns. It lists
  the tree with a shallow fetch without blobs, fetches only the blobs of candidate
  files, and reads them with ``git cat-file``: nothing is checked out, and nothing a
  repository holds is executed. It writes ``probe.jsonl`` and can be interrupted and
  run again.
- ``draw`` prints the qualifying repositories and the seeded order of the draw.
- ``compare`` says what changed since ``population.json`` was written.
- ``units OWNER/NAME`` prints the manifest entry that the rules of ``corpus_units.py``
  give for one repository, for a person to review before it goes into the manifest.

Results go to ``discovery/`` in the cache, outside git. GitHub moves on, so a later
run finds other head commits and other repositories; ``population.json`` records what
this search found on the date the manifest states.

The script talks to ``api.github.com`` and ``github.com`` and to nothing else, sends
no credential and uses the standard library and the ``git`` program.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Final

import corpus_common as common
import corpus_fetch
import corpus_units
from corpus_common import CorpusError

SEARCH_HOST: Final = "api.github.com"
SECONDS_BETWEEN_SEARCHES: Final = 7.0
RESULTS_PER_PAGE: Final = 100
USER_AGENT: Final = "threatcode-corpus-discovery"

TEMPLATE_SUFFIXES: Final = (".yaml", ".yml", ".json", ".template", ".cfn", ".cform")
TERRAFORM_SUFFIXES: Final = (".tf", ".tf.json")
CODE_SUFFIXES: Final = (".ts", ".py", ".js", ".mjs", ".cjs", ".java", ".cs", ".go", ".mts")
SKIPPED_DIRECTORIES: Final = frozenset(
    {"node_modules", ".git", "cdk.out", ".terraform", "dist", "site-packages"}
)
SKIPPED_FILES: Final = frozenset(
    {"package-lock.json", "tsconfig.json", "yarn.lock", "pnpm-lock.yaml", "cdk.context.json"}
)
_RESOURCES_KEY: Final = re.compile(rb'(^|\n)\s*"?Resources"?\s*:')
_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")


# -- Stage A: the repository search -----------------------------------------------------------


def search_url(api: str, query: str, organization: str, page: int) -> str:
    """The URL of one page of the repository search for one organization.

    Raises:
        CorpusError: when ``api`` is not on the one host this script searches.
    """
    parts = urllib.parse.urlsplit(api)
    if parts.scheme != "https" or parts.netloc != SEARCH_HOST:
        raise CorpusError(f"the search is only ever sent to https://{SEARCH_HOST}, not {api!r}")
    parameters = {
        "q": query.replace("{organization}", organization),
        "per_page": RESULTS_PER_PAGE,
        "page": page,
        "sort": "updated",
    }
    return f"{api}?{urllib.parse.urlencode(parameters)}"


def search(search_block: Mapping[str, Any]) -> dict[str, Any]:
    """Run the repository search for every organization; return the candidates by name."""
    candidates: dict[str, Any] = {}
    for organization in search_block["organizations"]:
        page = 1
        while True:
            url = search_url(search_block["api"], search_block["query"], organization, page)
            request = urllib.request.Request(  # noqa: S310 - search_url allows https to one host
                url, headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
            )
            for attempt in range(5):
                try:
                    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                        found = json.load(response)
                    break
                except urllib.error.HTTPError as error:
                    if error.code not in (403, 429) or attempt == 4:
                        raise CorpusError(
                            f"the search failed for {organization}: {error}"
                        ) from error
                    time.sleep(65)
                except (urllib.error.URLError, TimeoutError, ValueError) as error:
                    raise CorpusError(f"the search failed for {organization}: {error}") from error
            items = found.get("items", [])
            for item in items:
                candidates[item["full_name"]] = {
                    "stars": item.get("stargazers_count"),
                    "size_kb": item.get("size"),
                    "license": (item.get("license") or {}).get("spdx_id"),
                    "pushed_at": item.get("pushed_at"),
                }
            print(f"{organization}: {found.get('total_count')} found, page {page}", flush=True)
            time.sleep(SECONDS_BETWEEN_SEARCHES)
            if len(items) < RESULTS_PER_PAGE or page >= 10:
                break
            page += 1
    return candidates


# -- Stage B: the content test -------------------------------------------------------------------


def compile_patterns(search_block: Mapping[str, Any]) -> dict[str, re.Pattern[bytes]]:
    patterns = search_block["content_test"]["patterns"]
    return {name: re.compile(text.encode()) for name, text in patterns.items()}


def wanted(path: str, has_cdk_app: bool) -> bool:
    """Whether a file of a repository is read by the content test."""
    parts = path.split("/")
    if SKIPPED_DIRECTORIES & set(parts[:-1]) or parts[-1] in SKIPPED_FILES:
        return False
    lowered = path.lower()
    return lowered.endswith(TEMPLATE_SUFFIXES + TERRAFORM_SUFFIXES) or (
        has_cdk_app and lowered.endswith(CODE_SUFFIXES)
    )


def match_file(
    path: str, data: bytes, patterns: Mapping[str, re.Pattern[bytes]]
) -> dict[str, Any] | None:
    """What the content test finds in one file, or ``None`` when it finds nothing."""
    lowered = path.lower()
    if lowered.endswith(TERRAFORM_SUFFIXES):
        kind = "terraform"
    elif lowered.endswith(CODE_SUFFIXES):
        kind = "cdk"
    else:
        kind = "cloudformation"
    names = sorted({found.decode("utf-8", "replace") for found in patterns[kind].findall(data)})
    if not names:
        return None
    hit: dict[str, Any] = {"path": path, "kind": kind, "names": names}
    if kind == "cloudformation":
        hit["has_resources"] = _RESOURCES_KEY.search(data) is not None
    return hit


def qualifies(hits: Iterable[Mapping[str, Any]]) -> bool:
    """A repository qualifies when one file matches; a template must also have Resources."""
    return any(hit["kind"] != "cloudformation" or hit.get("has_resources") for hit in hits)


class Prober:
    """Reads the candidate files of repositories through git, without a checkout."""

    def __init__(self, organizations: Sequence[str], work: Path) -> None:
        self.organizations = frozenset(organizations)
        self.work = work
        self.home = work / ".empty-home"
        self.home.mkdir(parents=True, exist_ok=True)

    def _git(self, repo: Path, *arguments: str, stdin: bytes | None = None) -> bytes:
        done = subprocess.run(  # noqa: S603 - git with an argument list, no shell
            corpus_fetch.git_command(*arguments, git_dir=repo),
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True,
            env=corpus_fetch.git_environment(self.home),
            timeout=corpus_fetch.GIT_TIMEOUT_SECONDS,
            check=False,
        )
        if done.returncode != 0:
            text = common.safe_text(done.stderr.decode("utf-8", "replace")).strip()
            raise CorpusError(f"git {arguments[0]} failed: {common.tail(text, 300)}")
        return done.stdout

    def read(
        self, name: str, revision: str, is_read: Callable[[str, bool], bool]
    ) -> tuple[str, str, list[str], dict[str, bytes]]:
        """Read files of a repository at a revision, through git and without a checkout.

        ``is_read`` is asked, for every file path and whether the repository holds a
        CDK app, whether the file is wanted. Returns the commit, its date, every file
        path of the tree, and the content of the wanted files. Symbolic links are never
        read.
        """
        if _NAME.fullmatch(name) is None or name.split("/")[0] not in self.organizations:
            raise CorpusError(f"{name!r} is not a repository of a searched organization")
        if revision != "HEAD" and re.fullmatch(r"[0-9a-f]{40}", revision) is None:
            raise CorpusError(f"{revision!r} is neither HEAD nor a full commit id")
        repo = Path(tempfile.mkdtemp(prefix="probe-", dir=self.work))
        try:
            self._git(repo, "init", "--quiet", "--bare")
            for key, value in (
                ("remote.origin.url", common.repository_url(name) + ".git"),
                ("remote.origin.promisor", "true"),
                ("remote.origin.partialclonefilter", "blob:none"),
            ):
                self._git(repo, "config", key, value)
            self._git(
                repo, "fetch", "--quiet", "--depth=1", "--filter=blob:none", "--no-tags", "origin",
                revision,
            )  # fmt: skip
            head = self._git(repo, "rev-parse", "FETCH_HEAD").decode().strip()
            date = self._git(repo, "show", "-s", "--format=%cI", head).decode().strip()
            entries = []
            for record in self._git(repo, "ls-tree", "-r", "-z", head).split(b"\0"):
                meta, _, raw = record.partition(b"\t")
                if record and meta.split()[1] == b"blob" and not meta.startswith(b"120000"):
                    entries.append((meta.split()[2].decode(), raw.decode("utf-8", "replace")))
            has_cdk_app = any(
                path.rsplit("/", 1)[-1] == "cdk.json"
                and not SKIPPED_DIRECTORIES & set(path.split("/"))
                for _, path in entries
            )
            files = [(sha, path) for sha, path in entries if is_read(path, has_cdk_app)]
            if files:
                self._git(
                    repo, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet", "origin",
                    "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin",
                    stdin=("\n".join(sorted({sha for sha, _ in files})) + "\n").encode(),
                )  # fmt: skip
            blobs = {path: self._git(repo, "cat-file", "blob", sha) for sha, path in files}
            return head, date, [path for _, path in entries], blobs
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def probe(self, name: str, patterns: Mapping[str, re.Pattern[bytes]]) -> dict[str, Any]:
        """The content test for one repository, at the head of its default branch."""
        head, _date, paths, blobs = self.read(name, "HEAD", wanted)
        hits = []
        for path, data in blobs.items():
            found = match_file(path, data, patterns)
            if found is not None:
                hits.append(found)
        return {"repo": name, "head": head, "files": len(paths), "hits": hits}


def content_test(
    names: Sequence[str],
    search_block: Mapping[str, Any],
    output: Path,
    work: Path,
    jobs: int,
) -> None:
    """Probe every repository of ``names`` that ``output`` does not hold yet."""
    done = {row["repo"] for row in read_probe(output) if "error" not in row}
    todo = [name for name in names if name not in done]
    prober = Prober(search_block["organizations"], work)
    patterns = compile_patterns(search_block)

    def one(name: str) -> dict[str, Any]:
        try:
            return prober.probe(name, patterns)
        except (CorpusError, subprocess.TimeoutExpired, OSError) as error:
            return {"repo": name, "error": str(error)}

    with (
        ThreadPoolExecutor(max(1, jobs)) as pool,
        output.open("a", encoding="utf-8", newline="\n") as handle,
    ):
        for index, row in enumerate(pool.map(one, todo), 1):
            handle.write(json.dumps(row) + "\n")
            handle.flush()
            state = row.get("error") or f"{len(row['hits'])} matching files"
            print(f"[{index}/{len(todo)}] {row['repo']}: {state}", flush=True)


def read_probe(path: Path) -> list[dict[str, Any]]:
    """The rows of a probe file, the last row of a repository winning."""
    rows: dict[str, dict[str, Any]] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if "error" not in row or row["repo"] not in rows:
                rows[row["repo"]] = row
    return [rows[name] for name in sorted(rows)]


# -- Stage C: the selection ----------------------------------------------------------------------

DRAWN_ORGANIZATION: Final = "aws-samples"


def draw_order(seed: str, names: Iterable[str]) -> list[str]:
    """The order of the draw: by the SHA-256 of ``<seed>:<owner>/<name>``."""
    return sorted(names, key=lambda name: hashlib.sha256(f"{seed}:{name}".encode()).hexdigest())


def select(qualifying: Sequence[str], seed: str, drawn: int) -> tuple[list[str], list[str]]:
    """The selected repositories: all outside ``aws-samples``, and the first ``drawn`` of
    ``aws-samples`` in draw order. Returns the selection and the whole draw order."""
    pool = [name for name in qualifying if name.split("/")[0] == DRAWN_ORGANIZATION]
    order = draw_order(seed, pool)
    others = sorted(name for name in qualifying if name.split("/")[0] != DRAWN_ORGANIZATION)
    return others + order[:drawn], order


def units_of(arguments: argparse.Namespace, block: Mapping[str, Any], work: Path) -> dict[str, Any]:
    """Stage D for one repository: its manifest entry, by the rules of corpus_units.py."""
    work.mkdir(parents=True, exist_ok=True)
    prober = Prober(block["organizations"], work)
    commit, date, paths, blobs = prober.read(
        arguments.repository, arguments.commit, corpus_units.is_read
    )
    return corpus_units.repository_entry(
        arguments.repository,
        commit,
        date,
        paths,
        blobs,
        compile_patterns(block),
        partial=arguments.partial,
        checked=common.utc_date(),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
    parser.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("search", help="stage A: write candidates.json")
    test = commands.add_parser("test", help="stage B: write probe.jsonl")
    test.add_argument("--jobs", type=int, default=4, help="repositories read at a time")
    commands.add_parser("draw", help="stage C: print the selection")
    commands.add_parser("compare", help="say what differs from population.json")
    units = commands.add_parser("units", help="stage D: print the manifest entry of a repository")
    units.add_argument("repository", metavar="OWNER/NAME")
    units.add_argument("--commit", default="HEAD", help="a full commit id (default: the head)")
    units.add_argument("--partial", action="store_true", help="check out only what the units need")
    arguments = parser.parse_args(argv)

    try:
        manifest = common.load_manifest(arguments.manifest)
        block = manifest.data["search"]
        directory = common.cache_from(arguments.cache).root / "discovery"
        directory.mkdir(parents=True, exist_ok=True)
        candidates_path, probe_path = directory / "candidates.json", directory / "probe.jsonl"
        if arguments.command == "units":
            print(json.dumps(units_of(arguments, block, directory / "work"), indent=2))
            return 0
        if arguments.command == "search":
            candidates = search(block)
            candidates_path.write_text(
                json.dumps(candidates, indent=1, sort_keys=True), "utf-8", newline="\n"
            )
            print(f"{len(candidates)} candidates in {candidates_path}")
            return 0
        if not candidates_path.is_file():
            raise CorpusError("no candidates.json yet: run `search` first")
        candidates = json.loads(candidates_path.read_text(encoding="utf-8"))
        if arguments.command == "test":
            content_test(sorted(candidates), block, probe_path, directory / "work", arguments.jobs)
        rows = read_probe(probe_path)
        qualifying = [row["repo"] for row in rows if qualifies(row.get("hits", []))]
        selection = block["selection"]
        selected, order = select(qualifying, selection["seed"], selection["drawn"])
        print(f"{len(candidates)} candidates, {len(rows)} tested, {len(qualifying)} qualifying")
        if arguments.command == "draw":
            print(f"{len(selected)} selected ({selection['drawn']} drawn of {len(order)}):")
            for name in selected:
                print(f"  {name}")
        elif arguments.command == "compare":
            population = json.loads(
                (common.CORPUS_DIR / block["population_file"]).read_text(encoding="utf-8")
            )
            before = {entry["id"]: entry["commit"] for entry in population["qualifying"]}
            now = {row["repo"]: row["head"] for row in rows if row["repo"] in set(qualifying)}
            for title, names in (
                ("newly qualifying", sorted(set(now) - set(before))),
                ("no longer qualifying", sorted(set(before) - set(now))),
            ):
                more = f" and {len(names) - 20} more" if len(names) > 20 else ""
                print(f"{title}: {len(names)} {names[:20]}{more}")
            moved = sum(1 for name in set(now) & set(before) if now[name] != before[name])
            print(f"{moved} of {len(set(now) & set(before))} repositories have a new head commit")
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
