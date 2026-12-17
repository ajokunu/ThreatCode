"""The tests that measure wall-clock time, CPU time or peak memory, and so run alone.

CI runs the suite in two passes. The first spreads the tests over every core with pytest-xdist
and deselects the ``wall_clock`` marker. The second runs only that marker, in one process, after
the first has finished. A test that asserts "this takes under 2 seconds" or "four times the
input costs at most six times the CPU" is a comparison with the machine, not with the code: a
neighbour that takes a core, or a worker that is swapped out in the middle of the measurement,
fails it for no fault of the code. Alone, the pass measures what it did before the suite
was parallel.

``tests/conftest.py`` puts the marker on every test that ``SERIAL`` names, in one place, so the
test files carry no marker of their own. ``tests/test_serial_timing.py`` fails the suite when a
test uses one of these measurements and is not named here.

What stays in the parallel pass, and why:

- A test that asserts a count of steps, lines or units. The count does not depend on the machine.
- ``tracemalloc`` peaks: they count the allocations of this interpreter, not the memory of the
  process, so a neighbour cannot change them.
- A ``deadline()`` guard around a block (tests/test_iam/builders.py, tests/test_parsers/
  test_resolution_scaling.py) that raises after 5 or 30 seconds. It is a ceiling against a hang
  and the assertion is a count, not the time.
- The ``timeout=`` of a ``subprocess.run`` that is minutes wide: it ends a hung child.

An entry is a test id relative to the repository root. A file, a class or a test names itself and
everything under it. A trailing ``*`` makes the entry a prefix of the test name. Each entry has a
reason, so the next person can tell whether it still holds.
"""

from __future__ import annotations

# (test id, what the test measures)
SERIAL: tuple[tuple[str, str], ...] = (
    (
        "tests/helpers/test_work.py::TestCpuGrowth",
        "cpu_growth and cpu_seconds: CPU-time ratios of known linear and quadratic code",
    ),
    (
        "tests/hostile/test_generators.py::TestBudgetMachinery",
        "the child-process harness: a hang must end in its budget, and the peak memory is read",
    ),
    (
        "tests/hostile/test_helm_hostile.py",
        "scan_in_child asserts the seconds a hostile chart takes against FAST_SECONDS",
    ),
    (
        "tests/hostile/test_hostile_inputs.py",
        "scan_in_child asserts seconds and peak memory of a child scanning a hostile file",
    ),
    (
        "tests/test_agentcore/test_access_caps.py::TestTheWorkIsBounded"
        "::test_a_policy_built_to_be_expensive_ends_within_its_budget",
        "the policy walk must end within its seconds",
    ),
    (
        "tests/test_agentcore/test_access_engine.py::TestPropertiesBuiltToBeExpensive",
        "each test times a run against SECONDS",
    ),
    (
        "tests/test_corpus/test_isolation.py::TestExtraction::test_a_deep_tree_costs_one_check_per_directory",
        "the extraction of a deep tree must finish in time",
    ),
    (
        "tests/test_corpus/test_isolation.py::TestExtraction::test_a_member_deeper_than_the_cap_is_left_out",
        "the extraction must finish in 60 seconds",
    ),
    (
        "tests/test_engine/test_full_scan_terraform_hcl.py::TestHostileFiles"
        "::test_the_cli_scans_the_file_and_still_finds_what_is_there",
        "a hostile file must be scanned within 30 seconds",
    ),
    (
        "tests/test_engine/test_secret_rules.py::TestPrivateKeysNeedAWholeBlock"
        "::test_a_file_of_unfinished_headers_is_scanned_in_bounded_time",
        "a file of unfinished headers must be scanned within 20 seconds",
    ),
    (
        "tests/test_engine/test_secret_scanner.py::TestCaps::test_hostile_one_megabyte_line_finishes_quickly",
        "a one megabyte line must be scanned within 10 seconds",
    ),
    (
        "tests/test_formatters/test_diagram.py::TestScale",
        "the render of 300 nodes is timed, and its growth is compared",
    ),
    (
        "tests/test_ir/test_enrich.py::TestLiteralLinkScaling",
        "cpu_growth of the enrichment at two sizes",
    ),
    (
        "tests/test_lab/test_typed_confirmation.py::test_a_key_pressed_before_the_prompt_does_not_spoil_the_confirmation",
        "waits on threads and a pseudo-terminal against a 10 second ceiling (WAIT): a worker that "
        "is starved for that long fails it, which is the machine and not the code",
    ),
    (
        "tests/test_lab/test_typed_confirmation.py"
        "::test_a_line_typed_ahead_does_not_confirm_and_a_wrong_line_afterwards_is_refused",
        "waits on threads and a pseudo-terminal against a 10 second ceiling, and asserts that "
        "the confirmation has not finished 0.5 seconds after the prompt",
    ),
    (
        "tests/test_lab/test_typed_confirmation.py"
        "::test_a_line_typed_ahead_followed_by_the_run_id_at_the_prompt_confirms",
        "waits on threads and a pseudo-terminal against a 10 second ceiling (WAIT)",
    ),
    (
        "tests/test_lab/test_typed_confirmation.py"
        "::test_the_run_id_typed_after_the_prompt_confirms_with_nothing_typed_before",
        "waits on threads and a pseudo-terminal against a 10 second ceiling (WAIT)",
    ),
    (
        "tests/test_lab/test_typed_confirmation.py"
        "::test_a_line_typed_as_the_prompt_is_written_still_counts",
        "waits on a thread and a pseudo-terminal against a 10 second ceiling (WAIT)",
    ),
    (
        "tests/test_meta.py::test_no_test_carries_a_pending_marker",
        "collects the whole suite in a child process under a 300 second limit: 15 seconds alone, "
        "over 300 when a worker has an eighth of the machine",
    ),
    (
        "tests/test_parsers/test_cfn_refs.py::TestBounds::test_an_alias_bomb_is_refused_quickly",
        "an alias bomb must be refused within 5 seconds",
    ),
    (
        "tests/test_parsers/test_cloudformation.py::TestHostileTemplates"
        "::test_an_alias_bomb_in_the_properties_is_refused_quickly",
        "an alias bomb must be refused within 30 seconds",
    ),
    (
        "tests/test_parsers/test_dockerfile_lexer.py::TestShell",
        "the lexer is compared at two sizes by cpu_growth",
    ),
    (
        "tests/test_parsers/test_hcl_eval.py::TestLimits::test_pathological_text_is_fast",
        "pathological text must be evaluated within 5 seconds",
    ),
    (
        "tests/test_parsers/test_hcl_eval.py::TestSetFunctions::test_a_big_set_is_fast",
        "a big set must be built within 5 seconds",
    ),
    (
        "tests/test_parsers/test_hcl_eval.py::TestSetFunctions::test_flatten_is_linear",
        "flatten must finish within 5 seconds",
    ),
    (
        "tests/test_parsers/test_helm.py::TestRendererIsVisible"
        "::test_a_helm_that_does_not_finish_is_killed_and_reported",
        "the renderer must be killed in time",
    ),
    (
        "tests/test_parsers/test_helm.py::TestRendererIsVisible"
        "::test_output_over_the_cap_kills_helm_and_falls_back",
        "the renderer must be killed in time",
    ),
    (
        "tests/test_parsers/test_helm_render.py::TestTokenizer::test_a_million_openers_cost_linear_time",
        "the tokenizer is timed",
    ),
    (
        "tests/test_parsers/test_helm_render.py::TestTokenizer::test_many_complete_actions_cost_linear_time",
        "the tokenizer is timed",
    ),
    (
        "tests/test_parsers/test_helm_render.py::TestFiles::test_a_fifo_is_not_opened",
        "the render must end in time",
    ),
    (
        "tests/test_parsers/test_helm_render.py::TestLimits",
        "each test renders hostile templates against a time limit",
    ),
    (
        "tests/test_parsers/test_helm_render.py::TestValuesThatGrow",
        "each test times a render of a growing value",
    ),
    (
        "tests/test_parsers/test_input_hardening.py::TestHostileInput::test_an_alias_bomb_is_not_expanded",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_input_hardening.py::TestHostileInput::test_merge_key_bomb_is_refused_by_detect_and_parse",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_input_hardening.py::TestHostileInput::test_template_with_an_overlong_integer_is_refused",
        "CPU seconds must stay under a bound",
    ),
    (
        "tests/test_parsers/test_k8s_links.py::TestEdges::test_thousands_of_services_and_workloads_link_quickly",
        "linking thousands of resources is timed",
    ),
    (
        "tests/test_parsers/test_kubernetes.py::TestHostileDocuments"
        "::test_a_value_whose_aliases_expand_without_bound_is_dropped_and_reported",
        "an alias bomb must be dropped within 10 seconds",
    ),
    (
        "tests/test_parsers/test_kubernetes.py::TestAliasBombsInScalarFields",
        "each test parses a bomb against a time limit",
    ),
    (
        "tests/test_parsers/test_loading.py::TestAliasBomb::test_billion_laughs_is_rejected_quickly",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_loading.py::TestMergeKeys::test_merge_bomb_is_rejected_while_loading",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_loading.py::TestRuleAndConfigFiles::test_rule_file_merge_bomb_is_refused_at_once",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_loading.py::TestRuleAndConfigFiles::test_discovered_config_file_merge_bomb_is_refused",
        "CPU seconds of a bomb must stay under a bound",
    ),
    (
        "tests/test_parsers/test_loading.py::TestLoadTimeIsLinear",
        "least_cpu_seconds of the loader at two sizes",
    ),
    (
        "tests/test_parsers/test_mcp_config.py::TestHostileInput"
        "::test_a_value_built_to_make_the_placeholder_scan_slow_stays_fast",
        "the placeholder scan must finish in 3 seconds",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestTheComparisonOfTimes",
        "processor_time reads the CPU clock (cpu_seconds): three tests run it for real, the others "
        "replace it by a fake and stay with them",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestWideJoins::test_time_grows*",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestWideJoins::test_a_scalar_of_many_literals_is_joined_once",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestInstanceSelection::test_time_grows*",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestPairedForEach::test_time_grows*",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestWideSplats::test_time_grows*",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_resolution_scaling.py::TestLongChains::test_time_grows*",
        "assert_linear_time compares the processor time at two sizes",
    ),
    (
        "tests/test_parsers/test_terraform_hcl.py::TestValueSizeLimits",
        "run_within fails a parse that takes longer than its seconds",
    ),
    (
        "tests/test_parsers/test_terraform_hcl.py::TestNestingLimits",
        "run_within fails a parse that takes longer than its seconds",
    ),
    (
        "tests/test_parsers/test_terraform_hcl.py::TestDynamicBlockLimits",
        "run_within, and cpu_growth at two sizes",
    ),
    (
        "tests/test_parsers/test_terraform_plan.py::TestHostileModules"
        "::test_a_reference_with_absurdly_many_parts_names_nothing_and_is_fast",
        "the resolution must finish in 2 seconds",
    ),
    (
        "tests/test_parsers/test_terraform_plan.py::TestHostileModules"
        "::test_thousands_of_indexed_references_resolve_without_scanning_every_instance",
        "the resolution must finish in 5 seconds",
    ),
    (
        "tests/test_properties.py::TestHelmTokenizer"
        "::test_a_large_hostile_template_is_tokenized_in_well_under_a_second_per_megabyte",
        "the tokenizer is timed per megabyte",
    ),
    (
        "tests/test_properties.py::TestWordPatterns::test_a_quote_that_never_closes_is_not_catastrophic",
        "the pattern must finish in 5 seconds",
    ),
    (
        "tests/test_scripts/test_record_iam_oracle.py::TestScrubber"
        "::test_long_runs_of_ordinary_characters_are_scanned_in_linear_time",
        "the scrubber is timed",
    ),
    (
        "tests/test_scripts/test_record_iam_oracle.py::TestTextThatMayBeStored"
        "::test_a_long_template_is_judged_in_linear_time",
        "the judgement is timed",
    ),
    (
        "tests/test_scripts/test_record_iam_oracle.py::TestTextThatMayBeStored"
        "::test_the_context_keys_of_a_hostile_policy_are_found_in_linear_time",
        "the search is timed",
    ),
)

# Names a test or a helper uses to take a measurement. tests/test_serial_timing.py reads the
# source with ``ast``: a test (function or class) that uses one of these as a name, an attribute
# or a parameter, or that calls a helper of its own module that does, must be named by an entry of
# SERIAL, whatever else its module holds. A name in a string or a comment counts for nothing.
# ``scan_in_child`` and ``run_python`` return the seconds and the peak memory of a child process.
MEASUREMENTS: tuple[str, ...] = (
    "monotonic",
    "monotonic_ns",
    "perf_counter",
    "perf_counter_ns",
    "process_time",
    "process_time_ns",
    "thread_time",
    "thread_time_ns",
    "time_ns",
    "getrusage",
    "peak_memory_mb",
    "ru_maxrss",
    "FAST_SECONDS",
    "scan_in_child",
    "run_python",
    "cpu_growth",
    "cpu_seconds",
    "run_within",
    "assert_linear_time",
)

# Attributes that hold a measurement: ``Outcome.seconds`` and ``Outcome.peak_mb`` of
# tests/hostile/support.py, and ``CliRun.seconds`` of tests/helpers/cli.py, which ``run_cli``
# and the helpers that call it fill from the wall clock.
MEASURED_ATTRIBUTES: tuple[str, ...] = ("seconds", "peak_mb")

# Public names in a helper module (any module under tests/ that is not ``test_*.py``) that use a
# measurement and are on neither list above, each with the reason a test that calls it is not
# held to the rule. tests/test_serial_timing.py fails on a helper that is on no list.
HELPERS_NOT_MEASURING: tuple[tuple[str, str, str], ...] = (
    (
        "tests/helpers/deadline.py",
        "deadline",
        "a ceiling against a hang, not a timing assertion; the module reads the clock only to "
        "wait for an interruption it has already sent",
    ),
    (
        "tests/helpers/work.py",
        "clock_step",
        "the step of the CPU clock, a property of the machine; no test asserts on it",
    ),
    (
        "tests/test_lab/conftest.py",
        "run_script_at_a_terminal",
        "reads the clock only to bound its wait for the script's prompt and for the script to end "
        "(300 seconds, a ceiling against a hang); no test asserts on a duration, so the roughly "
        "130 tests that call it stay in the parallel pass",
    ),
    (
        "tests/helpers/cli.py",
        "run_cli",
        "puts the wall-clock seconds of the child in CliRun.seconds, which the guard reads as an "
        "attribute (MEASURED_ATTRIBUTES), so a test that asserts on it is held to the rule",
    ),
)


def is_serial(node_id: str) -> bool:
    """Whether ``node_id`` (``tests/x.py::Class::test[param]``) is named by an entry of SERIAL."""
    return any(_names(entry, node_id) for entry, _reason in SERIAL)


def _names(entry: str, node_id: str) -> bool:
    if entry.endswith("*"):
        return node_id.startswith(entry[:-1])
    if not node_id.startswith(entry):
        return False
    return node_id[len(entry) : len(entry) + 1] in ("", ":", "[")
