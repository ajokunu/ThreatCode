"""Reference resolution costs what the input holds, not its square.

Three kinds of input once made resolution quadratic: a wide ``Fn::Join``, whose
segments were joined one by one; a reference into a resource with many instances, whose
keys were copied for every reference; and a value passed through many modules. Each
kind is tested here in three ways:

- by what the code does, where that can be seen without a clock: a selection never walks
  the instance keys, and what many expressions read from one block is one shared object;
- by units of the resolution budget, which count the values created and the references
  followed and do not depend on the machine: four times the input costs about four
  times the units;
- by processor time, for the work the units do not see (copying text and tuples): four
  times the input may take at most ``MOST`` times as long. Linear growth measures
  about four here, quadratic growth is sixteen. Two things that are not the cost of
  resolution are kept out of the measurement. The garbage collector is off while a run
  is timed: a full collection walks every object of the test session, so in a full
  suite it cost the larger input several times its own time and the smaller one
  nothing. And each size is timed ``ROUNDS`` times and its fastest run counts: a
  machine under load moves a process between fast and slow cores, which only ever adds
  time to a run.

No test here can run away: every measurement runs under ``deadline``, which fails the
test after a fixed time instead of letting it hang the suite, and the sizes are chosen
so that the whole file takes a few seconds when the cost is linear.
"""

from __future__ import annotations

import gc
import signal
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from types import FrameType
from typing import Any

import pytest

from tests.test_parsers.terraform_plans import (
    Json,
    address,
    block,
    change,
    const,
    plan,
    planned,
    refs,
)
from threatcode.ir.values import (
    BASE_BUDGET,
    AnyInstance,
    Certainty,
    NodeAttribute,
    ResolutionBudget,
    Scalar,
    Unfollowed,
    ValueState,
    budget_for,
    scalar,
    text_scalar,
)
from threatcode.ir.values import Literal as LiteralSegment
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.cloudformation_refs import TemplateResolver
from threatcode.parsers.terraform_addresses import Index, planned_instance
from threatcode.parsers.terraform_plan import TerraformPlanParser
from threatcode.parsers.terraform_refs import PlanResolver, _select

pytestmark = pytest.mark.skipif(
    not hasattr(signal, "SIGALRM"), reason="the deadline of these tests needs SIGALRM"
)

# How many times as long four times the input may take
MOST = 12.0
# How many times each of the two sizes is timed; the fastest run of each counts
ROUNDS = 5
# How many times the units four times the input may cost
MOST_UNITS = 4.5
# The longest any one measurement may run, in seconds of wall time
DEADLINE = 60.0


@contextmanager
def deadline(seconds: float = DEADLINE) -> Iterator[None]:
    """Fail, instead of hanging, when the block runs longer than ``seconds``."""

    def expire(_signal: int, _frame: FrameType | None) -> None:
        raise TimeoutError(f"still running after {seconds:.0f} s: the cost is not linear")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def processor_time(run: Callable[[], object]) -> float:
    """The processor time ``run`` takes, without garbage collection.

    Processor time leaves out the time spent waiting for other load. The collector is
    off for the run: what a collection costs depends on how many objects the process
    holds, which in a test session is the whole suite and not the input that is timed.
    """
    collecting = gc.isenabled()
    gc.disable()
    try:
        start = time.process_time()
        run()
        return time.process_time() - start
    finally:
        if collecting:
            gc.enable()


def fastest_ratio(small: Callable[[], object], large: Callable[[], object]) -> float:
    """How many times as long ``large`` takes as ``small``, by the fastest run of each.

    One run of each is not enough on a machine that does other work. The scheduler moves
    a process between performance and efficiency cores, and the same work takes three to
    four times the processor time on an efficiency core (measured on Apple silicon with
    ``taskpolicy -b``). Load only ever adds time to a run, so the fastest of ``ROUNDS``
    runs is the best estimate of what the work costs, and the ratio is off only if
    every run of one size was slowed and some run of the other was not. The two sizes
    are timed in turns, so that a slow stretch falls on both.
    """
    fastest_small = fastest_large = float("inf")
    for _ in range(ROUNDS):
        fastest_small = min(fastest_small, processor_time(small))
        fastest_large = min(fastest_large, processor_time(large))
    return fastest_large / max(fastest_small, 1e-4)


def assert_linear_time(
    build: Callable[[int], Any], parse: Callable[[Any], object], size: int
) -> None:
    """Four times the input takes at most ``MOST`` times as long."""
    with deadline():
        small, large = build(size), build(4 * size)
        parse(small)  # warm up: imports, caches
        ratio = fastest_ratio(lambda: parse(small), lambda: parse(large))
    assert ratio <= MOST, (
        f"{4 * size} takes {ratio:.1f} times as long as {size}: "
        f"more than {MOST:.0f} times for 4 times the input"
    )


def assert_linear_units(units: Callable[[int], int], size: int) -> None:
    """Four times the input costs at most ``MOST_UNITS`` times the units."""
    with deadline():
        base, grown = units(size), units(4 * size)
    assert 0 < base < grown <= MOST_UNITS * base, (base, grown)


def template_units(properties: Any) -> int:
    budget = ResolutionBudget(10**12)
    TemplateResolver({"Resources": {"Bucket": {}}}, budget).resolve_properties(properties)
    assert not budget.exhausted
    return budget.spent


def plan_units(document: Json) -> int:
    budget = ResolutionBudget(10**12)
    instances = [
        planned_instance(entry) for entry in document["planned_values"]["root_module"]["resources"]
    ]
    for module in document["planned_values"]["root_module"].get("child_modules", ()):
        instances.extend(planned_instance(entry) for entry in module["resources"])
    resolver = PlanResolver(document, instances, budget)
    for instance in instances:
        resolver.resolve(instance)
    assert not budget.exhausted
    return budget.spent


def cloudformation(document: Any) -> ParsedOutput:
    return CloudFormationParser().parse(document)


def terraform(document: Any) -> ParsedOutput:
    return TerraformPlanParser().parse(document)


def only(parsed: ParsedOutput, name: str) -> ParsedResource:
    return next(resource for resource in parsed.resources if resource.address == name)


# -- The comparison of times itself --------------------------------------------------------------


class TestTheComparisonOfTimes:
    """Runs that were slowed by other load, or by the collector, do not decide the result."""

    @staticmethod
    def _ratio(monkeypatch: pytest.MonkeyPatch, pairs: list[tuple[float, float]]) -> float:
        times = iter([seconds for pair in pairs for seconds in pair])
        monkeypatch.setattr(sys.modules[__name__], "processor_time", lambda run: next(times))
        return fastest_ratio(lambda: None, lambda: None)

    def test_linear_growth_passes_with_most_runs_slowed_down(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Four runs of the larger input and three of the smaller one ran on an
        # efficiency core, 3.5 times slower; one run of each did not
        pairs = [(3.5, 17.5), (1.0, 17.5), (3.5, 17.5), (3.5, 5.0), (1.0, 17.5)]
        assert self._ratio(monkeypatch, pairs) == 5.0 <= MOST

    def test_quadratic_growth_fails_with_most_runs_of_the_smaller_input_slowed_down(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Slow runs of the smaller input would hide the growth if they counted
        pairs = [(3.5, 16.0), (3.5, 16.0), (1.0, 16.0), (3.5, 16.0), (3.5, 16.0)]
        assert self._ratio(monkeypatch, pairs) == 16.0 > MOST

    def test_every_round_is_timed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The fastest run of each size is the last one here
        pairs = [(2.0, 40.0)] * (ROUNDS - 1) + [(1.0, 4.0)]
        assert self._ratio(monkeypatch, pairs) == 4.0

    def test_a_measurement_too_short_to_time_does_not_divide_by_zero(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert self._ratio(monkeypatch, [(0.0, 0.0002)] * ROUNDS) == 2.0

    def test_no_collection_runs_while_a_run_is_timed(self) -> None:
        # A full collection walks every object the test session holds, which is not what
        # resolving the input costs: with a million objects alive it took the larger
        # join three times its own time, in some rounds and not in others
        seen: list[bool] = []
        assert gc.isenabled()
        processor_time(lambda: seen.append(gc.isenabled()))
        assert seen == [False]
        assert gc.isenabled()

    def test_a_collector_that_was_off_stays_off(self) -> None:
        gc.disable()
        try:
            processor_time(lambda: None)
            assert not gc.isenabled()
        finally:
            gc.enable()

    def test_the_collector_is_back_on_after_a_run_that_raises(self) -> None:
        def fail() -> None:
            raise TimeoutError("the deadline")

        with pytest.raises(TimeoutError):
            processor_time(fail)
        assert gc.isenabled()


# -- Wide joins ----------------------------------------------------------------------------------


def join_of_text(members: int) -> Json:
    value = {"Fn::Join": [",", ["x"] * members]}
    return {"Resources": {"Role": {"Type": "AWS::IAM::Role", "Properties": {"Value": value}}}}


def join_of_references(members: int) -> Json:
    parts: list[Any] = []
    for index in range(members // 2):
        parts.extend([f"t{index}", {"Ref": "Bucket"}])
    return {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "Role": {"Type": "AWS::IAM::Role", "Properties": {"Value": {"Fn::Join": ["/", parts]}}},
        }
    }


def sub_of_variables(variables: int) -> Json:
    text = "".join(f"a${{Bucket}}b${{AWS::Region}}c{index}" for index in range(variables // 2))
    return {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "Role": {"Type": "AWS::IAM::Role", "Properties": {"Value": {"Fn::Sub": text}}},
        }
    }


class TestWideJoins:
    def test_the_join_that_once_took_minutes(self) -> None:
        # 80,000 members, 400 KB: 147 seconds when segments were joined one by one
        with deadline(30):
            parsed = cloudformation(join_of_text(80_000))
        value = only(parsed, "Role").attribute("Value")
        assert isinstance(value, Scalar)
        assert value.text == ",".join(["x"] * 80_000)
        assert "resolution_truncated" not in parsed.metadata

    @pytest.mark.parametrize(
        "build", [join_of_text, join_of_references, sub_of_variables], ids=lambda f: f.__name__
    )
    def test_time_grows_with_the_number_of_members(self, build: Callable[[int], Json]) -> None:
        assert_linear_time(build, cloudformation, 10_000)

    @pytest.mark.parametrize(
        "build", [join_of_text, join_of_references, sub_of_variables], ids=lambda f: f.__name__
    )
    def test_units_grow_with_the_number_of_members(self, build: Callable[[int], Json]) -> None:
        def units(size: int) -> int:
            return template_units(build(size)["Resources"]["Role"]["Properties"])

        assert_linear_units(units, 2_000)

    def test_a_wide_join_stays_inside_the_budget_of_its_template(self) -> None:
        document = join_of_references(20_000)
        spent = template_units(document["Resources"]["Role"]["Properties"])
        assert spent < budget_for(document).limit - BASE_BUDGET

    def test_a_scalar_of_many_literals_is_joined_once(self) -> None:
        def build(size: int) -> list[LiteralSegment]:
            return [LiteralSegment("x") for _ in range(size)]

        assert scalar(build(1_000)) == text_scalar("x" * 1_000)
        assert_linear_time(build, scalar, 50_000)


# -- A reference into a resource with many instances ---------------------------------------------


class CountingKeys(Mapping[Any, None]):
    """Instance keys that count how often they are walked."""

    def __init__(self, keys: list[Any]) -> None:
        self._keys = dict.fromkeys(keys)
        self.walks = 0

    def __getitem__(self, key: Any) -> None:
        return self._keys[key]

    def __contains__(self, key: object) -> bool:
        return key in self._keys

    def __iter__(self) -> Iterator[Any]:
        self.walks += 1
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)


def indexed_references(queues: int) -> Json:
    """One policy that names each of ``queues`` queues by its constant index."""
    names: list[str] = []
    for index in range(queues):
        instance = address("aws_sqs_queue", "q", index)
        names.extend([f"{instance}.arn", instance, "aws_sqs_queue.q"])
    return plan(
        [
            *(planned("aws_sqs_queue", "q", index, name=f"q{index}") for index in range(queues)),
            planned("aws_iam_role_policy", "p", name="p"),
        ],
        [
            block("aws_sqs_queue", "q", count_expression=const(queues)),
            block("aws_iam_role_policy", "p", expressions={"policy": refs(*names)}),
        ],
        changes=[
            *(
                change(address("aws_sqs_queue", "q", index), {"arn": True})
                for index in range(queues)
            ),
            change("aws_iam_role_policy.p", {"policy": True}),
        ],
    )


def paired_agents(agents: int) -> Json:
    """``agents`` runtimes and policies, each bound to the role of its own key."""
    keys = [f"agent{index:05d}" for index in range(agents)]
    kinds = ("aws_iam_role", "aws_iam_role_policy", "aws_bedrockagentcore_agent_runtime")
    unknown = {"arn": True, "role": True, "role_arn": True}
    return plan(
        [planned(kind, "agent", key, name=key) for kind in kinds for key in keys],
        [
            block("aws_iam_role", "agent", for_each_expression=refs("var.agents")),
            block(
                "aws_iam_role_policy",
                "agent",
                for_each_expression=refs("var.agents"),
                expressions={"role": refs("aws_iam_role.agent", "each.key")},
            ),
            block(
                "aws_bedrockagentcore_agent_runtime",
                "agent",
                for_each_expression=refs("var.agents"),
                expressions={"role_arn": refs("aws_iam_role.agent", "each.key")},
            ),
        ],
        changes=[change(address(kind, "agent", key), unknown) for kind in kinds for key in keys],
    )


def splat_over(buckets: int, roles: int = 20) -> Json:
    """``roles`` roles that each read every one of ``buckets`` buckets three times."""
    reads = {name: refs("aws_s3_bucket.b") for name in ("read", "write", "list")}
    return plan(
        [
            *(planned("aws_s3_bucket", "b", key, bucket=f"b{key}") for key in range(buckets)),
            *(planned("aws_iam_role", "r", key, name=f"r{key}") for key in range(roles)),
        ],
        [
            block("aws_s3_bucket", "b", count_expression=const(buckets)),
            block("aws_iam_role", "r", count_expression=const(roles), expressions=reads),
        ],
        changes=[
            *(change(address("aws_s3_bucket", "b", key), {"arn": True}) for key in range(buckets)),
            *(
                change(address("aws_iam_role", "r", key), dict.fromkeys(reads, True))
                for key in range(roles)
            ),
        ],
    )


class TestInstanceSelection:
    @pytest.mark.parametrize(
        ("index", "own_key", "paired"),
        [
            (Index(7), None, False),
            (Index("missing"), None, False),
            (None, 7, True),
            (None, "missing", True),
            (None, None, False),
            (None, 7, False),
        ],
        ids=["constant", "no_such_key", "paired", "paired_no_such_key", "splat", "not_paired"],
    )
    def test_a_selection_never_walks_the_instance_keys(
        self, index: Index | None, own_key: Any, paired: bool
    ) -> None:
        # Walking them once per reference is what made a plan with many references into
        # one counted resource quadratic
        keys = CountingKeys(list(range(1_000)))
        _select(keys, index, own_key, paired)
        assert keys.walks == 0

    def test_a_resource_without_count_is_recognized_without_a_walk(self) -> None:
        keys = CountingKeys([None])
        selection = _select(keys, None, "a", True)
        assert selection is not None and selection.certainty is Certainty.DEFINITE
        assert keys.walks == 0

    def test_time_grows_with_the_number_of_indexed_references(self) -> None:
        assert_linear_time(indexed_references, terraform, 3_000)

    def test_units_grow_with_the_number_of_indexed_references(self) -> None:
        assert_linear_units(lambda size: plan_units(indexed_references(size)), 500)

    def test_every_indexed_reference_is_kept(self) -> None:
        policy = only(terraform(indexed_references(2_000)), "aws_iam_role_policy.p")
        reads = policy.references[("policy",)]
        assert len(reads) == 2_000
        assert all(
            isinstance(read, NodeAttribute) and read.certainty is Certainty.DEFINITE
            for read in reads
        )
        assert len(policy.dependencies) == 2_000


class TestPairedForEach:
    def test_time_grows_with_the_number_of_agents(self) -> None:
        assert_linear_time(paired_agents, terraform, 1_000)

    def test_units_grow_with_the_number_of_agents(self) -> None:
        assert_linear_units(lambda size: plan_units(paired_agents(size)), 200)

    def test_unknown_reach_is_one_object_however_many_agents_there_are(self) -> None:
        parsed = terraform(paired_agents(300))
        runtimes = [
            resource
            for resource in parsed.resources
            if resource.resource_type == "aws_bedrockagentcore_agent_runtime"
        ]
        reach = {id(resource.references[("role_arn",)][1]) for resource in runtimes}
        assert len(runtimes) == 300 and len(reach) == 1
        block_reach = runtimes[0].references[("role_arn",)][1]
        assert isinstance(block_reach, AnyInstance) and len(block_reach.addresses) == 300
        # Each agent is bound to its own role only
        assert all(len(resource.dependencies) == 1 for resource in runtimes)

    def test_a_plan_of_several_megabytes_resolves_whole(self) -> None:
        # About 3 MB of plan JSON: 4,000 agents, each with a role and a policy of its own
        document = paired_agents(4_000)
        with deadline(30):
            parsed = terraform(document)
        assert "resolution_truncated" not in parsed.metadata
        assert not any(resource.truncated for resource in parsed.resources)
        last = only(parsed, 'aws_bedrockagentcore_agent_runtime.agent["agent03999"]')
        assert last.dependencies == ['aws_iam_role.agent["agent03999"]']
        assert last.attribute_state("role_arn") is ValueState.UNKNOWN


class TestWideSplats:
    def test_time_grows_with_the_number_of_instances(self) -> None:
        assert_linear_time(splat_over, terraform, 2_000)

    def test_units_grow_with_the_number_of_instances(self) -> None:
        assert_linear_units(lambda size: plan_units(splat_over(size)), 300)

    def test_what_many_expressions_read_from_one_block_is_one_tuple(self) -> None:
        parsed = terraform(splat_over(500, roles=30))
        roles = [r for r in parsed.resources if r.resource_type == "aws_iam_role"]
        tuples = {id(role.references[(name,)]) for role in roles for name in ("read", "list")}
        assert len(tuples) == 1
        assert len(roles[0].references[("read",)]) == 500

    def test_the_fan_out_that_once_ran_out_of_budget_resolves_whole(self) -> None:
        # 300 roles that each read 1,000 buckets three times: 900,000 references
        with deadline(30):
            parsed = terraform(splat_over(1_000, roles=300))
        assert "resolution_truncated" not in parsed.metadata
        last = only(parsed, "aws_iam_role.r[299]")
        assert not last.truncated
        assert len(last.dependencies) == 1_000


# -- Long chains ---------------------------------------------------------------------------------


def module_chain(length: int, fan: int = 1) -> Json:
    """Modules in a row; each passes ``fan`` outputs of the one before it on as its own.

    With ``fan`` two, the value a module receives is reached over twice as many ways as
    the one before it: without sharing, the last of thirty modules costs a billion steps.
    """
    calls: Json = {}
    children: list[Json] = []
    outputs = [f"out{index}" for index in range(fan)]
    for index in range(length):
        if index == 0:
            given = refs("aws_kms_key.root.arn", "aws_kms_key.root")
        else:
            before = f"module.m{index - 1}"
            given = refs(*(name for output in outputs for name in (f"{before}.{output}", before)))
        calls[f"m{index}"] = {
            "expressions": {"given": given},
            "module": {
                "resources": [
                    block("aws_s3_bucket", "inner", expressions={"bucket": refs("var.given")})
                ],
                "outputs": {output: {"expression": refs("var.given")} for output in outputs},
            },
        }
        children.append(
            {
                "address": f"module.m{index}",
                "resources": [planned("aws_s3_bucket", "inner", module=f"module.m{index}")],
            }
        )
    return plan(
        [planned("aws_kms_key", "root")],
        [block("aws_kms_key", "root")],
        child_modules=children,
        module_calls=calls,
    )


class TestLongChains:
    def test_time_grows_with_the_length_of_the_chain(self) -> None:
        assert_linear_time(module_chain, terraform, 500)

    def test_units_grow_with_the_length_of_the_chain(self) -> None:
        assert_linear_units(lambda size: plan_units(module_chain(size)), 100)

    def test_a_chain_that_branches_at_every_step_is_followed_once_per_step(self) -> None:
        # Sixteen modules, two outputs each: 2 ** 15 ways to the key, and thirty-one steps
        document = module_chain(16, fan=2)
        with deadline(30):
            parsed = terraform(document)
            spent = plan_units(document)
        assert "resolution_truncated" not in parsed.metadata
        last = only(parsed, "module.m15.aws_s3_bucket.inner")
        (read,) = last.references[("bucket",)]
        assert isinstance(read, NodeAttribute) and read.address == "aws_kms_key.root"
        assert spent < 2_000

    def test_a_chain_past_the_limit_costs_no_more_per_step(self) -> None:
        with deadline(30):
            parsed = terraform(module_chain(400))
        cut = [
            resource
            for resource in parsed.resources
            if any(
                isinstance(read, Unfollowed) for read in resource.references.get(("bucket",), ())
            )
        ]
        # The first sixteen modules are within the limit; the others say why they are not
        assert len(cut) == 400 - 16
        assert "resolution_truncated" not in parsed.metadata
