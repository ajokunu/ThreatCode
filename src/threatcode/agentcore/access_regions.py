"""The AWS partitions: the Region codes of each and its URL suffix, as vendored data.

The table is generated, not written by hand, from ``botocore/data/partitions.json`` of
botocore 1.44.11 (format version 1.1, sha256
``3dfaba8a471f98d2ea6f0681c3ef5776a9da9ad92e7934939cacb7457fa196b7``): for each
partition its ``id``, the ``dnsSuffix`` of its ``outputs``, which is what
``AWS::URLSuffix`` is in it, and every Region it lists whose code its own
``regionRegex`` matches, which leaves out the global endpoints such as ``aws-global``.
``tests/test_agentcore/test_access_regions.py`` derives the same table from the file of
the installed botocore by that rule and fails on any difference, so a botocore that
lists another Region says the table is out of date; botocore is an optional extra, and
nothing here imports it.

The access analysis reads it in two places (``Deployment``): a value of an agent that
is, as a whole, a Region code of the partition the input is deployed to is taken to be
a Region and names no resource (``access_adapters.configured_texts``), and the pseudo
parameters ``AWS::Region``, ``AWS::Partition`` and ``AWS::URLSuffix`` are one of the
texts listed here, which is the known form a value built from them is compared by
(``access_adapters.form_could_be_name``, ``access.value_could_spell``).
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

__all__ = [
    "ACCOUNT_ID_DIGITS",
    "ACCOUNT_ID_LENGTH",
    "KNOWN_FORM_PSEUDO_PARAMETERS",
    "PARTITIONS",
    "Deployment",
    "Partition",
]


@dataclass(frozen=True)
class Partition:
    """One partition: the Region codes it lists and its URL suffix."""

    regions: frozenset[str]
    url_suffix: str


PARTITIONS: Final = MappingProxyType(
    {
        "aws": Partition(
            frozenset(
                {
                    "af-south-1",
                    "ap-east-1",
                    "ap-east-2",
                    "ap-northeast-1",
                    "ap-northeast-2",
                    "ap-northeast-3",
                    "ap-south-1",
                    "ap-south-2",
                    "ap-southeast-1",
                    "ap-southeast-2",
                    "ap-southeast-3",
                    "ap-southeast-4",
                    "ap-southeast-5",
                    "ap-southeast-6",
                    "ap-southeast-7",
                    "ca-central-1",
                    "ca-west-1",
                    "eu-central-1",
                    "eu-central-2",
                    "eu-north-1",
                    "eu-south-1",
                    "eu-south-2",
                    "eu-west-1",
                    "eu-west-2",
                    "eu-west-3",
                    "il-central-1",
                    "me-central-1",
                    "me-south-1",
                    "me-west-1",
                    "mx-central-1",
                    "sa-east-1",
                    "sa-west-1",
                    "us-east-1",
                    "us-east-2",
                    "us-west-1",
                    "us-west-2",
                }
            ),
            "amazonaws.com",
        ),
        "aws-cn": Partition(frozenset({"cn-north-1", "cn-northwest-1"}), "amazonaws.com.cn"),
        "aws-eusc": Partition(frozenset({"eusc-de-east-1"}), "amazonaws.eu"),
        "aws-iso": Partition(frozenset({"us-iso-east-1", "us-iso-west-1"}), "c2s.ic.gov"),
        "aws-iso-b": Partition(frozenset({"us-isob-east-1", "us-isob-west-1"}), "sc2s.sgov.gov"),
        "aws-iso-e": Partition(frozenset({"eu-isoe-west-1"}), "cloud.adc-e.uk"),
        "aws-iso-f": Partition(frozenset({"us-isof-east-1", "us-isof-south-1"}), "csp.hci.ic.gov"),
        "aws-us-gov": Partition(frozenset({"us-gov-east-1", "us-gov-west-1"}), "amazonaws.com"),
    }
)
"""Each partition by its id (``Partition``); see the module docstring for the source."""

# Every Region code of any partition: a text that is none of them is no Region, and the
# partition of the input is then never read for it
_EVERY_REGION: Final = frozenset().union(*(partition.regions for partition in PARTITIONS.values()))

ACCOUNT_ID_LENGTH: Final = 12
"""The number of digits of an account id, which is all ``AWS::AccountId`` holds."""
ACCOUNT_ID_DIGITS: Final = "0123456789"

KNOWN_FORM_PSEUDO_PARAMETERS: Final = frozenset(
    {"AWS::AccountId", "AWS::Partition", "AWS::Region", "AWS::URLSuffix"}
)
"""The pseudo parameters whose text has a known form: a Region code, a partition id or a
URL suffix of the table, or twelve digits. ``AWS::StackName`` and ``AWS::StackId`` hold
what a person named the stack, and have none."""


class Deployment:
    """Where an input is deployed, as far as the forms of its pseudo parameters go.

    ``partition`` gives the partition the input is deployed to, None where the input
    does not settle it (``threatcode.iam.roles.deployment_partition``); it is asked
    once, and only when a value needs it, because it reads every property of the
    input. Where it is None, or names a partition the table does not list, every
    partition of the table counts.
    """

    def __init__(self, partition: Callable[[], str | None]) -> None:
        self._partition = partition

    @functools.cached_property
    def _names(self) -> tuple[str, ...]:
        """The ids of the partitions the input may be deployed to, sorted."""
        found = self._partition()
        return (found,) if found is not None and found in PARTITIONS else tuple(sorted(PARTITIONS))

    @functools.cached_property
    def _forms(self) -> dict[str, tuple[str, ...]]:
        partitions = [PARTITIONS[name] for name in self._names]
        return {
            "AWS::Region": tuple(sorted(set().union(*(item.regions for item in partitions)))),
            "AWS::Partition": self._names,
            "AWS::URLSuffix": tuple(sorted({item.url_suffix for item in partitions})),
        }

    def is_region(self, text: str) -> bool:
        """Whether ``text``, as a whole, is a Region code of the partition."""
        return text in _EVERY_REGION and text in self._forms["AWS::Region"]

    def texts_of(self, pseudo: str) -> tuple[str, ...] | None:
        """The texts the pseudo parameter ``pseudo`` can be, sorted: the Region codes, the
        partition ids or the URL suffixes of the partition. None for one without a
        known form, and for ``AWS::AccountId``, which is any twelve digits."""
        return self._forms.get(pseudo)
