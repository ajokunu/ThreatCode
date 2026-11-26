"""A value that is a Region code names no resource (ACCESS-16, O-2), and the table of
partitions it is read from (``access_regions``).

A runtime whose ``AWS_REGION`` holds ``us-east-1``, beside a bucket whose name AWS makes,
was told that the bucket "could have that text as its name": the bucket's name may be
``us-east-1``, so the sentence was true to the letter and of no use, and on another input
it would have made a definite path conditional for nothing. A value of an agent that is,
as a whole, a Region code of the partition the input is deployed to is taken to be a
Region and names no resource, and so is ``${AWS::Region}``; ``${AWS::AccountId}`` is an
account id, twelve digits, which names none either. ``us-east-1-data`` still may.

The Region codes are vendored data generated from botocore's ``partitions.json``, not a
list written by hand: where botocore is installed, the table is derived again from its
file by the module's rule and compared (with ``THREATCODE_REQUIRE_AWS_EXTRA=1`` it must
be installed).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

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
from threatcode.agentcore import access_regions
from threatcode.agentcore.access_regions import PARTITIONS, Deployment, Partition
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


def test_a_region_code_names_no_resource_whose_name_it_is(engine: HybridEngine) -> None:
    """The assumption the scan makes: a bucket may be called ``us-east-1``, and a value
    that is that text is still taken to be the Region."""
    report = scan(engine, stack({"AWS_REGION": "us-east-1"}, Data=resource("bucket", "us-east-1")))
    assert {(row.own, row.own_named_by) for row in rows(report, "Data")} == {(False, ())}
    assert_definite_not_own(report, "Data")


def test_the_index_of_names_matches_no_region_code() -> None:
    from threatcode.agentcore.access import StatedNames
    from threatcode.ir.graph import InfraGraph
    from threatcode.parsers.cloudformation import CloudFormationParser

    data = stack({}, Data=resource("bucket", "us-east-1"), Logs=resource("bucket", "logs"))
    names = StatedNames(InfraGraph.from_parsed(CloudFormationParser().parse(data)))
    assert names.named_with("us-east-1") == ()
    assert names.named("logs") == ("Logs",)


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
    """Not even a bucket whose name is the same pseudo parameter, which the same reference
    would otherwise name (ACCESS-14)."""
    data = stack({"X": {"Ref": pseudo}}, Data=resource("bucket", {"Ref": pseudo}))
    report = scan(engine, data)
    assert {(row.own, row.own_undetermined) for row in rows(report, "Data")} == {(False, "")}
    assert_definite_not_own(report, "Data")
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
    assert unsettled.texts_of("AWS::Partition") == tuple(sorted(PARTITIONS))
    assert "amazonaws.com.cn" in (unsettled.texts_of("AWS::URLSuffix") or ())
    # A partition the table does not list counts as not settled
    assert Deployment(lambda: "aws-new").texts_of("AWS::Partition") == tuple(sorted(PARTITIONS))


def test_every_region_code_has_the_shape_of_one() -> None:
    """What the scan takes to be a Region holds a hyphen and ends in a number, so that
    ``access_adapters.form_could_be_name`` may rule a memory's name out by it."""
    for partition in PARTITIONS.values():
        assert partition.regions
        for region in partition.regions:
            assert re.fullmatch(r"[a-z]+(-[a-z]+)+-[0-9]+", region), region


# -- The table and its source --------------------------------------------------------------------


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


def test_the_table_is_the_one_botocore_lists() -> None:
    """Run with the aws extra: a botocore that lists another Region or partition says
    that the table is to be generated again, by ``derived``."""
    assert dict(PARTITIONS) == derived(_botocore_partitions())


def test_the_rule_leaves_out_the_global_endpoints() -> None:
    data = {
        "partitions": [
            {
                "id": "aws",
                "regionRegex": r"^(us|eu)\-\w+\-\d+$",
                "regions": {"us-east-1": {}, "aws-global": {}},
                "outputs": {"dnsSuffix": "amazonaws.com"},
            }
        ]
    }
    assert derived(data) == {"aws": Partition(frozenset({"us-east-1"}), "amazonaws.com")}


def test_the_module_imports_no_botocore() -> None:
    source = Path(access_regions.__file__).read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+botocore", source, re.M)
