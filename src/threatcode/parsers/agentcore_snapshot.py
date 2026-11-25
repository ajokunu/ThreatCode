"""The snapshot the AgentCore collector writes, read as a plan over the deployed account.

A ``threatcode.agentcore.snapshot`` file holds the kept answers of read calls to one
AWS account and one Region (``threatcode.agentcore.collector.snapshot``). This parser
loads it with ``load_snapshot`` (bounded in size and nesting, duplicate keys refused,
every call checked against the allowlist), turns it in memory into a no-op Terraform
plan (``threatcode.agentcore.collector.convert``), hands that plan to
``TerraformPlanParser``, and then:

- sets ``format_type`` to ``agentcore_snapshot``, which every analysis reads in the
  plan dialect;
- adds the gaps of what the snapshot does not hold (a read that was denied, throttled,
  failed or cut short), so that the report lists each with
  ``NotEvaluableReason.NOT_COLLECTED`` and the scan ends with code 3. A snapshot in
  which every listing was denied holds no resource and is scanned all the same: its
  gaps are what keeps ``require_resources`` from refusing it;
- records under ``metadata["agentcore_snapshot"]`` what was collected: the Region, the
  partition, the collection time and whether account ids were replaced.

It is given the text of the file, not a tree another loader made, so that the
snapshot's own decoder decides. No message of an error raised here holds a value of
the file.
"""

from __future__ import annotations

from typing import Any

from threatcode.agentcore.collector.convert import ConvertError, convert
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.exceptions import ParseError
from threatcode.parsers.base import BaseParser, ParsedOutput
from threatcode.parsers.terraform_plan import TerraformPlanParser

FORMAT_TYPE = "agentcore_snapshot"


class AgentCoreSnapshotParser(BaseParser):
    """Parse a snapshot of the AgentCore collector; see the module docstring."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if isinstance(data, str):
            raw = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        else:
            raise ParseError("an AgentCore snapshot is read from the text of its file")
        try:
            snapshot = load_snapshot(raw)
            converted = convert(snapshot)
        except (SnapshotError, ConvertError) as error:
            raise ParseError(f"the AgentCore snapshot cannot be read: {error}") from None
        except Exception as error:
            # A mistake of the converter on a snapshot that validated: its message may
            # hold a value of the file, so only its type is said
            raise ParseError(
                f"the AgentCore snapshot cannot be converted ({type(error).__name__})"
            ) from None
        parsed = TerraformPlanParser().parse(converted.plan, source_path=source_path)
        parsed.format_type = FORMAT_TYPE
        parsed.gaps.extend(converted.gaps)
        if parsed.gaps:
            parsed.metadata["resolution_gaps"] = [gap.sentence for gap in parsed.gaps]
        source = snapshot.source
        parsed.metadata["agentcore_snapshot"] = {
            "region": source.region,
            "partition": source.partition,
            "collected_utc": source.collected_utc,
            "account_ids": source.account_ids,
            "complete": snapshot.complete and not converted.gaps,
        }
        return parsed
