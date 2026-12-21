"""The AWS partitions: the Region codes of each and its URL suffix, as vendored data.

The table is the vendored snapshot file ``partitions/partitions.json``, read through
``snapshots.read_snapshot_file``, which refuses it unless its bytes have the SHA-256 the
manifest records. ``scripts/refresh_agentcore_data.py`` writes it from botocore's
``partitions.json`` and records its source and hash in the manifest: for each partition
its id, the ``dnsSuffix`` of its ``outputs``, which is what ``AWS::URLSuffix`` is in it,
and every Region it lists whose code its own ``regionRegex`` matches, which leaves out the
global endpoints such as ``aws-global``. The monthly drift check of that script reports a
Region botocore lists that the file does not. A table that is out of date errs on the
safe side: a Region it does not list is a text like any other, which could name a
resource. botocore is an optional extra, and nothing here imports it;
``tests/test_agentcore/test_access_regions.py`` checks, where it is installed, that every
Region of the table is one it lists.

The access analysis reads the table in two places (``Deployment``): a value of an agent
that is, as a whole, a Region code of the partition the input is deployed to, and that no
resource of the input states, is taken to be a Region and leaves no resource of
undetermined owner (``access_adapters.taken_to_be_a_region``), and the pseudo parameters
``AWS::Region``, ``AWS::Partition`` and ``AWS::URLSuffix`` are one of the texts listed
here, which is the known form a value built from them is compared by
(``access_adapters.form_could_be_name``, ``access.value_could_spell``).
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from threatcode.agentcore import snapshots
from threatcode.agentcore._data import parse_json_object

__all__ = [
    "ACCOUNT_ID_DIGITS",
    "ACCOUNT_ID_LENGTH",
    "KNOWN_FORM_PSEUDO_PARAMETERS",
    "PARTITIONS_FILE",
    "Deployment",
    "Partition",
    "partitions",
]


@dataclass(frozen=True)
class Partition:
    """One partition: the Region codes it lists and its URL suffix."""

    regions: frozenset[str]
    url_suffix: str


PARTITIONS_FILE: Final = "partitions/partitions.json"
"""The vendored file of the table, by its path in the snapshot."""


@functools.cache
def partitions() -> Mapping[str, Partition]:
    """Each partition by its id (``Partition``), read once from ``PARTITIONS_FILE``.

    A file whose bytes differ from the manifest, or that is not in the form the refresh
    script writes, is an error (``snapshots.SnapshotError``), never an empty table.
    """
    where = f"{snapshots.SNAPSHOT_DIR}/{PARTITIONS_FILE}"
    data = parse_json_object(snapshots.read_snapshot_file(PARTITIONS_FILE), where)
    found: dict[str, Partition] = {}
    for name, item in data.items():
        regions = item.get("regions") if isinstance(item, dict) else None
        suffix = item.get("url_suffix") if isinstance(item, dict) else None
        if (
            not isinstance(regions, list)
            or not regions
            or not all(isinstance(code, str) and code for code in regions)
            or not isinstance(suffix, str)
            or not suffix
        ):
            raise snapshots.SnapshotError(f"{where}: partition {name!r} is not in the stored form")
        found[name] = Partition(frozenset(regions), suffix)
    if not found:
        raise snapshots.SnapshotError(f"{where}: no partition")
    return MappingProxyType(found)


@functools.cache
def _every_region() -> frozenset[str]:
    """Every Region code of any partition: a text that is none of them is no Region, and
    the partition of the input is then never read for it."""
    return frozenset().union(*(partition.regions for partition in partitions().values()))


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
        table = partitions()
        return (found,) if found is not None and found in table else tuple(sorted(table))

    @functools.cached_property
    def _forms(self) -> dict[str, tuple[str, ...]]:
        table = partitions()
        chosen = [table[name] for name in self._names]
        return {
            "AWS::Region": tuple(sorted(set().union(*(item.regions for item in chosen)))),
            "AWS::Partition": self._names,
            "AWS::URLSuffix": tuple(sorted({item.url_suffix for item in chosen})),
        }

    def is_region(self, text: str) -> bool:
        """Whether ``text``, as a whole, is a Region code of the partition."""
        return text in _every_region() and text in self._forms["AWS::Region"]

    def texts_of(self, pseudo: str) -> tuple[str, ...] | None:
        """The texts the pseudo parameter ``pseudo`` can be, sorted: the Region codes, the
        partition ids or the URL suffixes of the partition. None for one without a
        known form, and for ``AWS::AccountId``, which is any twelve digits."""
        return self._forms.get(pseudo)
