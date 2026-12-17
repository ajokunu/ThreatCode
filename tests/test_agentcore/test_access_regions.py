"""A value that is a Region code names no resource (ACCESS-16, O-2), and the table of
partitions it is read from (``access_regions``).

A runtime whose ``AWS_REGION`` holds ``us-east-1``, beside a bucket whose name AWS makes,
was told that the bucket "could have that text as its name": the bucket's name may be
``us-east-1``, so the sentence was true to the letter and of no use, and on another input
it would have made a definite path conditional for nothing. A value of an agent that is,
as a whole, a Region code of the partition the input is deployed to is taken to be a
Region and names no resource, and so is ``${AWS::Region}``; ``${AWS::AccountId}`` is an
account id, twelve digits, which names none either. ``us-east-1-data`` still may.

The rule only removes doubt, never a match (ACCESS-17, R1 of review V6): it holds where
no resource states the value, as text or as the same pseudo parameter, and a value that
a resource states names it as any other value does (``test_access_region_rule``).

The Region codes are vendored data, not a list written by hand: the snapshot file
``partitions/partitions.json``, which ``scripts/refresh_agentcore_data.py`` reduces from
botocore's ``partitions.json`` and the manifest records with its source and hash
(ACCESS-17, T-1). Where botocore is installed (with ``THREATCODE_REQUIRE_AWS_EXTRA=1`` it
must be), every Region of the table is checked to be one it lists. A Region botocore lists
and the table does not is no failure of the suite: a stale table errs on the safe side, as
such a code is a text that could name a resource, and the monthly drift check reports it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import scan, sub
from tests.test_agentcore.test_access_own_unmatched import (
    NOT_SET,
    assert_definite_not_own,
    assert_undetermined,
    resource,
    rows,
    sentence,
    stack,
)
from threatcode.agentcore import _data, access_regions, snapshots
from threatcode.agentcore.access_regions import PARTITIONS_FILE, Deployment, Partition, partitions
from threatcode.engine.hybrid import HybridEngine

REQUIRE_ENV = "THREATCODE_REQUIRE_AWS_EXTRA"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


# -- A value that is a Region code ---------------------------------------------------------------


@pytest.mark.parametrize("variable", ["AWS_REGION", "AWS_DEFAULT_REGION", "X"])
@pytest.mark.parametrize("region", ["us-east-1", "eu-west-3", "il-central-1"])
def test_a_region_code_in_any_variable_names_nothing(
    engine: HybridEngine, variable: str, region: str
) -> None:
    """Beside a bucket whose name AWS makes, which could have been that text."""
    report = scan(engine, stack({variable: region}, Data=resource("bucket", None)))
    assert_definite_not_own(report, "Data")


def test_a_region_code_names_the_resource_whose_name_it_is(engine: HybridEngine) -> None:
    """Inverted by ACCESS-17 (R1 of review V6): ACCESS-16 took the value to be the Region
    even beside a bucket called ``us-east-1``, which made the agent's own bucket a
    definite path "which is not its own". The input states the equality, which outranks
    the assumption: the bucket is the agent's own, named by ``AWS_REGION``."""
    report = scan(engine, stack({"AWS_REGION": "us-east-1"}, Data=resource("bucket", "us-east-1")))
    assert {(row.own, row.own_undetermined) for row in rows(report, "Data")} == {(True, "")}
    assert {row.own_named_by[0].name for row in rows(report, "Data")} == {"AWS_REGION"}


def test_the_index_of_names_matches_a_region_code_as_any_text() -> None:
    """Inverted by ACCESS-17 (R1): matching never asks the Region rule."""
    from threatcode.agentcore.access import StatedNames
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.report import OwnNamedWith
    from threatcode.parsers.cloudformation import CloudFormationParser

    data = stack({}, Data=resource("bucket", "us-east-1"), Logs=resource("bucket", "logs"))
    names = StatedNames(
        only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
    )
    assert names.named_with("us-east-1") == (("Data", OwnNamedWith.NAME),)
    assert names.named("logs") == ("Logs",)
    assert names.states_text("us-east-1") and not names.states_text("eu-west-1")


@pytest.mark.parametrize("value", ["us-east-1-data", "data-us-east-1", "US-EAST-1"])
def test_a_text_that_is_more_or_other_than_a_region_code_still_could(
    engine: HybridEngine, value: str
) -> None:
    report = scan(engine, stack({"X": value}, Data=resource("bucket", None)))
    assert_undetermined(report, "Data", sentence("Data", NOT_SET))


def test_a_region_code_of_another_partition_still_could(engine: HybridEngine) -> None:
    """The input is deployed to ``aws`` (no literal ARN names another partition), so
    ``cn-north-1`` is no Region code of it."""
    report = scan(engine, stack({"X": "cn-north-1"}, Data=resource("bucket", None)))
    assert_undetermined(report, "Data", sentence("Data", NOT_SET))


@pytest.mark.parametrize("pseudo", ["AWS::Region", "AWS::AccountId"])
def test_the_region_and_the_account_of_the_stack_name_nothing(
    engine: HybridEngine, pseudo: str
) -> None:
    """Beside a bucket whose name AWS makes; the first half is inverted by ACCESS-17 (R1):
    a bucket whose name is the same pseudo parameter is named by it, as the same reference
    names a resource (ACCESS-14)."""
    data = stack({"X": {"Ref": pseudo}}, Data=resource("bucket", {"Ref": pseudo}))
    report = scan(engine, data)
    assert {(row.own, row.own_undetermined) for row in rows(report, "Data")} == {(True, "")}
    report = scan(engine, stack({"X": sub("${" + pseudo + "}")}, Data=resource("bucket", None)))
    assert_definite_not_own(report, "Data")


def test_a_literal_account_id_was_a_number_already(engine: HybridEngine) -> None:
    report = scan(engine, stack({"X": "123456789012"}, Data=resource("bucket", None)))
    assert_definite_not_own(report, "Data")


# -- Where the input is deployed -----------------------------------------------------------------


def test_a_region_code_is_one_of_the_partition_the_input_is_deployed_to() -> None:
    aws = Deployment(lambda: "aws")
    assert aws.is_region("us-east-1") and not aws.is_region("cn-north-1")
    china = Deployment(lambda: "aws-cn")
    assert china.is_region("cn-north-1") and not china.is_region("us-east-1")
    unsettled = Deployment(lambda: None)
    assert unsettled.is_region("cn-north-1") and unsettled.is_region("us-gov-west-1")
    assert not unsettled.is_region("aws-global") and not unsettled.is_region("us-east-1-data")


def test_the_partition_is_read_only_for_a_region_code() -> None:
    """Reading it reads every property of the input: a value that is no Region code of
    any partition never asks."""
    asked: list[int] = []

    def partition() -> str:
        asked.append(1)
        return "aws"

    deployment = Deployment(partition)
    assert not deployment.is_region("billing_notes")
    assert asked == []
    assert deployment.is_region("us-west-2") and deployment.is_region("eu-north-1")
    assert asked == [1]


def test_the_forms_of_the_pseudo_parameters() -> None:
    aws = Deployment(lambda: "aws")
    assert aws.texts_of("AWS::Partition") == ("aws",)
    assert aws.texts_of("AWS::URLSuffix") == ("amazonaws.com",)
    assert "us-east-1" in (aws.texts_of("AWS::Region") or ())
    assert aws.texts_of("AWS::AccountId") is None
    assert aws.texts_of("AWS::StackName") is None
    unsettled = Deployment(lambda: None)
    assert unsettled.texts_of("AWS::Partition") == tuple(sorted(partitions()))
    assert "amazonaws.com.cn" in (unsettled.texts_of("AWS::URLSuffix") or ())
    # A partition the table does not list counts as not settled
    assert Deployment(lambda: "aws-new").texts_of("AWS::Partition") == tuple(sorted(partitions()))


def test_every_region_code_has_the_shape_of_one() -> None:
    """What the scan takes to be a Region holds a hyphen and ends in a number, so that
    ``access_adapters.form_could_be_name`` may rule a memory's name out by it."""
    for partition in partitions().values():
        assert partition.regions
        for region in partition.regions:
            assert re.fullmatch(r"[a-z]+(-[a-z]+)+-[0-9]+", region), region


# -- The table and its source --------------------------------------------------------------------


def test_the_table_is_the_file_its_manifest_records() -> None:
    """The list's own file has the SHA-256 the manifest records, came from botocore's
    partitions.json by the refresh script, and is what the module reads."""
    (entry,) = [item for item in snapshots.manifest().files if item.path == PARTITIONS_FILE]
    raw = _data.read_bytes(f"{snapshots.SNAPSHOT_DIR}/{PARTITIONS_FILE}")
    assert hashlib.sha256(raw).hexdigest() == entry.sha256 and len(raw) == entry.size
    assert (entry.kind, entry.transform) == ("aws-partitions", "aws-partitions-v1")
    assert entry.source_url.endswith("/botocore/data/partitions.json") and entry.upstream_sha256
    stored = json.loads(raw)
    assert {
        name: Partition(frozenset(item["regions"]), item["url_suffix"])
        for name, item in stored.items()
    } == dict(partitions())


# The botocore release the stored file was made from, as its manifest entry says, and the
# SHA-256 of that release's partitions.json
MADE_FROM = "1.44.11"
MADE_FROM_SHA256 = "3dfaba8a471f98d2ea6f0681c3ef5776a9da9ad92e7934939cacb7457fa196b7"


def _shipped_entry() -> dict[str, Any]:
    """The manifest's entry of the file, with every field the manifest holds."""
    manifest = json.loads(_data.read_bytes(snapshots.MANIFEST_PATH))
    (entry,) = [item for item in manifest["files"] if item["path"] == PARTITIONS_FILE]
    assert isinstance(entry, dict)
    return entry


def test_the_manifest_says_the_file_was_not_downloaded() -> None:
    """Review V7a: the entry said that the file was fetched from botocore's default branch
    on the day it was made, but it was reduced from the botocore installed then (ACCESS-17,
    T-1). The entry says how it was made, in ``made_from`` and in what the loader reads of
    it (``describes``), and names ``source_url`` only as what a refresh downloads. A refresh
    that downloads the file writes an entry of its own, which says nothing of the kind and
    claims nothing that did not happen: the test speaks only of the entry made by hand."""
    entry = _shipped_entry()
    if (entry["retrieved"], entry["upstream_sha256"]) != ("2026-11-26", MADE_FROM_SHA256):
        pytest.skip("the file was refreshed since; its entry records the download")
    made_from = entry["made_from"]
    assert made_from.startswith("Not downloaded: ")
    assert f"of the installed botocore {MADE_FROM}, whose SHA-256 is upstream_sha256" in made_from
    assert f"reduced on {entry['retrieved']} by scripts/refresh_agentcore_data.py" in made_from
    assert "source_url is the file a refresh downloads" in made_from
    (loaded,) = [item for item in snapshots.manifest().files if item.path == PARTITIONS_FILE]
    assert loaded.describes.endswith("this copy was not downloaded (made_from)")


def test_the_refresh_script_makes_the_file_from_the_botocore_its_entry_names(
    refresh: Any, tmp_path: Path
) -> None:
    """What the entry says is so: the refresh script's own reduction of the partitions.json
    of that botocore release is the stored file byte for byte, its SHA-256 is the entry's
    ``upstream_sha256``, and the script's check, which reads the shipped manifest, finds
    nothing to say of the file. Run with the aws extra, at a release whose partitions.json
    is that release's byte for byte (1.44.18, which the pull-request job pins, is one)."""
    try:
        import botocore
    except ImportError:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"botocore is not installed and {REQUIRE_ENV}=1")
        pytest.skip("botocore is not installed (the aws extra)")
    raw = (Path(botocore.__file__).parent / "data" / "partitions.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != MADE_FROM_SHA256:
        pytest.skip(
            f"botocore {botocore.__version__} is installed, whose partitions.json is not that "
            f"of {MADE_FROM}, which the file was made from"
        )
    if _shipped_entry()["upstream_sha256"] != MADE_FROM_SHA256:
        pytest.skip("the file was refreshed since; its entry records the download")
    url = refresh.PARTITIONS_URL.split("://", 1)[1]
    offline = tmp_path.joinpath(*url.split("/"))
    offline.parent.mkdir(parents=True)
    offline.write_bytes(raw)
    (stored,) = refresh._build_partitions(refresh.offline_fetcher(tmp_path))
    entry = _shipped_entry()
    assert stored.data == _data.read_bytes(f"{snapshots.SNAPSHOT_DIR}/{PARTITIONS_FILE}")
    assert stored.upstream_sha256 == entry["upstream_sha256"] == hashlib.sha256(raw).hexdigest()
    result = refresh.check_snapshot(refresh.default_data_dir(), [stored])
    assert [line for line in (*result.integrity, *result.drift) if PARTITIONS_FILE in line] == []


def test_a_changed_byte_of_the_file_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """The table is never read from bytes the manifest does not record."""
    real = _data.read_bytes

    def flipped(relative: str) -> bytes:
        raw = real(relative)
        return (
            raw.replace(b"us-east-1", b"us-east-9") if relative.endswith(PARTITIONS_FILE) else raw
        )

    monkeypatch.setattr(snapshots, "read_bytes", flipped)
    partitions.cache_clear()
    try:
        with pytest.raises(snapshots.SnapshotError, match="does not match the SHA-256"):
            partitions()
    finally:
        monkeypatch.undo()
        partitions.cache_clear()
    assert "us-east-1" in partitions()["aws"].regions


def _botocore_partitions() -> dict[str, Any]:
    try:
        import botocore
    except ImportError:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"botocore is not installed and {REQUIRE_ENV}=1")
        pytest.skip("botocore is not installed (the aws extra)")
    path = Path(botocore.__file__).parent / "data" / "partitions.json"
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def derived(data: dict[str, Any]) -> dict[str, Partition]:
    """The table by the rule of ``access_regions``: for each partition, the Regions it
    lists whose code its own ``regionRegex`` matches, and its ``dnsSuffix``."""
    found: dict[str, Partition] = {}
    for item in data["partitions"]:
        pattern = re.compile(item["regionRegex"])
        regions = frozenset(code for code in item["regions"] if pattern.fullmatch(code))
        found[item["id"]] = Partition(regions, item["outputs"]["dnsSuffix"])
    return found


def not_listed(table: dict[str, Partition], data: dict[str, Any]) -> list[str]:
    """What of ``table`` botocore's ``data`` does not list: a partition, its URL suffix or
    a Region of it. What botocore lists beside the table is no difference here."""
    listed = derived(data)
    problems: list[str] = []
    for name, partition in sorted(table.items()):
        other = listed.get(name)
        if other is None:
            problems.append(f"partition {name}")
            continue
        if other.url_suffix != partition.url_suffix:
            problems.append(f"the URL suffix of {name}")
        problems.extend(f"{name} {code}" for code in sorted(partition.regions - other.regions))
    return problems


def test_every_region_of_the_table_is_one_botocore_lists() -> None:
    """Run with the aws extra. A botocore older than the one the table was refreshed from
    may lack a Region the table holds; a refresh that adds one raises the lower bound of
    the extra with it."""
    assert not_listed(dict(partitions()), _botocore_partitions()) == []


SMALL = {
    "partitions": [
        {
            "id": "aws",
            "regionRegex": r"^(us|eu)\-\w+\-\d+$",
            "regions": {"us-east-1": {}, "eu-west-1": {}, "aws-global": {}},
            "outputs": {"dnsSuffix": "amazonaws.com"},
        }
    ]
}


def test_a_region_botocore_lists_beside_the_table_is_no_failure() -> None:
    table = {"aws": Partition(frozenset({"us-east-1"}), "amazonaws.com")}
    assert not_listed(table, SMALL) == []
    newer = json.loads(json.dumps(SMALL))
    newer["partitions"].append(
        {
            "id": "aws-new",
            "regionRegex": r"^new\-\w+\-\d+$",
            "regions": {"new-east-1": {}},
            "outputs": {"dnsSuffix": "amazonaws.new"},
        }
    )
    assert not_listed(table, newer) == []


def test_a_region_of_the_table_botocore_does_not_list_is_one() -> None:
    table = {
        "aws": Partition(frozenset({"us-east-1", "us-gone-1"}), "amazonaws.com"),
        "aws-cn": Partition(frozenset({"cn-north-1"}), "amazonaws.com.cn"),
    }
    assert not_listed(table, SMALL) == ["aws us-gone-1", "partition aws-cn"]
    assert not_listed({"aws": Partition(frozenset({"us-east-1"}), "amazonaws.org")}, SMALL) == [
        "the URL suffix of aws"
    ]


def test_the_rule_leaves_out_the_global_endpoints() -> None:
    assert derived(SMALL) == {
        "aws": Partition(frozenset({"us-east-1", "eu-west-1"}), "amazonaws.com")
    }


def test_the_module_imports_no_botocore() -> None:
    source = Path(access_regions.__file__).read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+botocore", source, re.M)
