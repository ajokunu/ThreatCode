"""Documents the user supplies for customer managed policies that the input only names.

A role can name a customer managed policy that the input does not define: a
permissions boundary that an administrator created beforehand, a policy that another
stack owns. The input then holds its ARN and not its document, and the role is not
evaluated in full. ``threatcode scan --managed-policy KEY=FILE`` (and the
``managed_policies`` argument of ``threatcode.scan`` and ``threatcode.analyze``) gives
the scanner the document. The user states with it what is deployed, as the input states
its own policies: what rests on it is as certain as the evaluator makes it, and the
evidence of every finding that rests on it names the file.

The key
=======

A key names one customer managed policy in one of two forms:

- a full ARN, ``arn:PARTITION:iam::ACCOUNT:policy/PATH/NAME``, with a twelve-digit
  account. It matches an ARN of the input whose partition and account are written out
  as that same text, and whose path and name are the same;
- a path and a name, ``NAME`` (the path ``/``) or ``/PATH/NAME``. It matches an ARN
  of the input with that path and name in any partition and account, whether the input
  writes them out or leaves them to the deployment (``${AWS::Partition}`` and
  ``${AWS::AccountId}`` in a template). This is the form for a template that names the
  policy in the account it is deployed to.

The path and the name are compared as text, case and all, as IAM compares them in an
ARN. An ARN of the input is matched only when every part of it but the partition and
the account is text the input writes out, and the partition and the account are either
text or the parameter that stands for the deployment. Anything else the input leaves
open (a template parameter, a value known after apply) matches no key: nothing says
which policy it is.

What is refused
===============

``SuppliedPolicyError`` is raised, and nothing is scanned with a guess, for:

- a key that is neither form, or that is given twice;
- a key in the account ``aws``: an AWS managed policy is never overridden, the
  vendored document or its absence decides (``threatcode.agentcore.snapshots``);
- a file that cannot be read, that is not a regular file once a symlink is followed
  (a FIFO, a device, a directory), that is larger than ``MAX_FILE_BYTES``, or that is
  not a policy document AWS takes as a managed policy. The text goes through the same checked
  loading and parsing as a policy document a template holds as JSON text
  (``threatcode.iam.policy.load_policy``: the decoder of JSON inside the input,
  duplicate keys refused, the size caps of the evaluator), and a managed policy holds
  no ``Principal`` or ``NotPrincipal``;
- after the scan, a key that matched no ARN of the input (``unmatched``), two keys that
  match one ARN, a path-and-name key that matches ARNs in two accounts that the input
  writes out as different text, and a key for a policy that the input defines itself,
  whose document is read from the input (the caller checks the last).

Where it applies: wherever the input names a managed policy by ARN, to a role as a
permissions boundary or as an attached policy (``ManagedPolicyArns``,
``PermissionsBoundary``, ``managed_policy_arns``, ``permissions_boundary``, the
``policy_arn`` of an attachment). The role assembly (``threatcode.iam.assembly``) asks
``SuppliedPolicies.match`` for each such ARN that names no policy of the input, before
it would look for an AWS managed policy.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from os import PathLike
from typing import TYPE_CHECKING, Final

from threatcode.exceptions import ThreatCodeError

if TYPE_CHECKING:
    from threatcode.iam.policy import Policy
    from threatcode.ir import resolved as ir

__all__ = [
    "MAX_FILE_BYTES",
    "PolicyKey",
    "SuppliedPolicies",
    "SuppliedPolicy",
    "SuppliedPolicyError",
    "parse_key",
]

# The largest file read for one policy. IAM takes a managed policy of at most 6,144
# characters without white space; this leaves room for any formatting of one.
MAX_FILE_BYTES: Final = 1024 * 1024

_PARTITION_PARAMETER: Final = "AWS::Partition"
_ACCOUNT_PARAMETER: Final = "AWS::AccountId"
# Stand-ins for the two parameters while an ARN is read as text: no literal holds them
_PARTITION_MARK: Final = "\x00P"
_ACCOUNT_MARK: Final = "\x00A"

# IAM: a policy name is 1 to 128 of [\w+=,.@-]; a path is "/" or "/" + printable ASCII
# + "/", at most 512 characters (IAM API reference, CreatePolicy)
_NAME: Final = r"[\w+=,.@-]{1,128}"
_PATH: Final = r"/(?:[\x21-\x7e]{0,510}/)?"
_KEY_ARN: Final = re.compile(
    rf"arn:(?P<partition>aws[a-z-]*):iam::(?P<account>\d{{12}}|aws):policy(?P<path>{_PATH})"
    rf"(?P<name>{_NAME})",
    re.ASCII,
)
_KEY_PATH: Final = re.compile(rf"(?:(?P<path>{_PATH}))?(?P<name>{_NAME})", re.ASCII)
_INPUT_ARN: Final = re.compile(
    rf"arn:(?P<partition>aws[a-z-]*|{_PARTITION_MARK}):iam::"
    rf"(?P<account>\d{{12}}|aws|{_ACCOUNT_MARK}):policy(?P<path>{_PATH})(?P<name>{_NAME})",
    re.ASCII,
)


class SuppliedPolicyError(ThreatCodeError):
    """A supplied policy document, or its key, cannot be used as given."""


@dataclass(frozen=True)
class PolicyKey:
    """Which customer managed policy a supplied document is for; see the module docstring.

    ``partition`` and ``account`` are set for a full ARN and empty for a path and a
    name. ``text`` is the key as the user wrote it.
    """

    text: str
    path: str
    name: str
    partition: str = ""
    account: str = ""

    @property
    def full(self) -> bool:
        return bool(self.account)


@dataclass(frozen=True)
class SuppliedPolicy:
    """One supplied document: its key, the file it came from, and the policy it holds.

    ``source`` is the file as the user named it; it is what the evidence cites.
    ``document`` is labelled with the key; the role assembly labels it again for each
    place it is used.
    """

    key: PolicyKey
    source: str
    document: Policy


@dataclass(frozen=True)
class _InputArn:
    """A managed policy ARN of the input, read as far as a key is compared with it."""

    partition: str  # empty for the partition of the deployment
    account: str  # empty for the account of the deployment
    path: str
    name: str

    @property
    def text(self) -> str:
        """The ARN as plain text for a message, the partition and the account of the
        deployment as the pseudo parameters that stand for them."""
        partition = self.partition or f"${{{_PARTITION_PARAMETER}}}"
        account = self.account or f"${{{_ACCOUNT_PARAMETER}}}"
        return f"arn:{partition}:iam::{account}:policy{self.path}{self.name}"


def parse_key(text: str) -> PolicyKey:
    """The key as a ``PolicyKey``; ``SuppliedPolicyError`` for one that is neither form."""
    found = _KEY_ARN.fullmatch(text)
    if found is not None:
        if found["account"] == "aws":
            raise SuppliedPolicyError(
                f"{text} is an AWS managed policy; its document is never overridden, give a "
                "customer managed policy"
            )
        return PolicyKey(text, found["path"], found["name"], found["partition"], found["account"])
    if text.startswith("arn:"):
        raise SuppliedPolicyError(
            f"{text} is not the ARN of a customer managed policy "
            "(arn:PARTITION:iam::ACCOUNT:policy/PATH/NAME, with a twelve-digit account)"
        )
    found = _KEY_PATH.fullmatch(text)
    if found is None:
        raise SuppliedPolicyError(
            f"{text!r} is neither the ARN of a customer managed policy nor a policy name with "
            "an optional path (NAME or /PATH/NAME)"
        )
    return PolicyKey(text, found["path"] or "/", found["name"])


# Opened without waiting for a writer: a FIFO is then refused at once, not read
_OPEN_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)


def _not_regular(source: str) -> SuppliedPolicyError:
    return SuppliedPolicyError(
        f"{source} is not a regular file; a policy document is read from a file"
    )


def _read_capped(source: str) -> bytes:
    """The bytes of a regular file of at most ``MAX_FILE_BYTES``; else ``SuppliedPolicyError``.

    The file is opened first and what was opened is checked, so that nothing can be
    swapped in between: a symlink is followed, and what it leads to must be a regular
    file, not a FIFO, a device, a socket or a directory. Whatever the size the file
    system reports, no more than one byte past the cap is read: a file that grows while
    it is read is refused as one over the cap.
    """
    try:
        descriptor = os.open(source, _OPEN_FLAGS)
    except PermissionError:
        # Windows cannot open a directory and says so as a refused permission; a directory
        # is then named as POSIX names it, where it opens and the check below refuses it
        if os.path.isdir(source):
            raise _not_regular(source) from None
        raise
    try:
        regular = stat.S_ISREG(os.fstat(descriptor).st_mode)
    except OSError:
        os.close(descriptor)
        raise
    if not regular:
        os.close(descriptor)
        raise _not_regular(source)
    with os.fdopen(descriptor, "rb", buffering=0) as handle:
        chunks: list[bytes] = []
        held = 0
        while held <= MAX_FILE_BYTES:
            chunk = handle.read(MAX_FILE_BYTES + 1 - held)
            if not chunk:
                break
            chunks.append(chunk)
            held += len(chunk)
    if held > MAX_FILE_BYTES:
        raise SuppliedPolicyError(
            f"{source} is over {MAX_FILE_BYTES} bytes; a policy document is read up to "
            f"{MAX_FILE_BYTES}"
        )
    return b"".join(chunks)


def _load(key: PolicyKey, file: str | PathLike[str]) -> SuppliedPolicy:
    source = str(file)
    try:
        # utf-8-sig drops a byte order mark, as the input files are read
        text = _read_capped(os.fspath(file)).decode("utf-8-sig")
    except SuppliedPolicyError:
        raise
    except (OSError, UnicodeDecodeError, RuntimeError) as error:
        # RuntimeError: a symlink loop, where Python 3.10 resolves a path
        raise SuppliedPolicyError(f"{source} cannot be read: {error}") from error
    # Imported here: a scan without a supplied document does not load the policy model
    from threatcode.iam.policy import OpaquePolicy, load_policy

    document = load_policy(text, source=key.text)
    if isinstance(document, OpaquePolicy):
        raise SuppliedPolicyError(f"{source} is not a policy document: {document.reason}")
    for index, statement in enumerate(document.statements):
        if statement.principals is not None:
            raise SuppliedPolicyError(
                f"{source}: statement {index} names a principal; a managed policy has no "
                "Principal or NotPrincipal element"
            )
    return SuppliedPolicy(key, source, document)


@dataclass(frozen=True)
class SuppliedPolicies:
    """Every supplied document of one scan. Empty when none is supplied.

    Build it with ``load``; it holds no state of a scan, so one can serve several.
    """

    entries: tuple[SuppliedPolicy, ...] = ()
    _by_text: Mapping[str, SuppliedPolicy] = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        by_text: dict[str, SuppliedPolicy] = {}
        for entry in self.entries:
            if entry.key.text in by_text:
                raise SuppliedPolicyError(f"the policy {entry.key.text} is given twice")
            by_text[entry.key.text] = entry
        object.__setattr__(self, "_by_text", by_text)

    @classmethod
    def load(cls, documents: Mapping[str, str | PathLike[str]] | None) -> SuppliedPolicies:
        """Read the file of each key; ``SuppliedPolicyError`` for what the module refuses."""
        if not documents:
            return cls()
        return cls(tuple(_load(parse_key(key), file) for key, file in documents.items()))

    @classmethod
    def from_pairs(cls, pairs: Sequence[str]) -> SuppliedPolicies:
        """From ``KEY=FILE`` texts, as the command line takes them.

        The file is what follows the last ``=``: a policy name may hold one, and a key
        never ends in one.
        """
        return cls.load(documents_of_pairs(pairs))

    def __bool__(self) -> bool:
        return bool(self.entries)

    @property
    def names(self) -> frozenset[str]:
        """The policy name of every key."""
        return frozenset(entry.key.name for entry in self.entries)

    def match(self, value: ir.Scalar) -> SuppliedPolicy | None:
        """The supplied document for the managed policy ARN ``value``; None when none is.

        ``SuppliedPolicyError`` when two keys match it.
        """
        if not self.entries:
            return None
        arn = _input_arn(value)
        if arn is None:
            return None
        found = [entry for entry in self.entries if _matches(entry.key, arn)]
        if len(found) > 1:
            keys = ", ".join(entry.key.text for entry in found)
            raise SuppliedPolicyError(f"the keys {keys} all match the policy {arn.text}")
        return found[0] if found else None

    def unmatched(self, matched: Mapping[str, frozenset[str]]) -> None:
        """Refuse what the scan leaves: a key that matched nothing, or several accounts.

        ``matched`` holds, by key text, the account of each ARN the key matched as the
        input writes it (empty for the account of the deployment).
        """
        left = [entry.key.text for entry in self.entries if entry.key.text not in matched]
        if left:
            raise SuppliedPolicyError(
                f"the key {', '.join(left)}: no role of the input names "
                f"{'this policy' if len(left) == 1 else 'these policies'} by ARN as a permissions "
                "boundary or an attached managed policy that the input does not define"
            )
        for key, accounts in sorted(matched.items()):
            written = sorted(account for account in accounts if account)
            if len(written) > 1:
                raise SuppliedPolicyError(
                    f"the key {key} matches the policy in the accounts "
                    f"{', '.join(written)}; give the full ARN of each"
                )


def documents_of_pairs(pairs: Sequence[str]) -> dict[str, str]:
    """The file of each key, from ``KEY=FILE`` texts as the command line takes them.

    The file is what follows the last ``=``: a policy name may hold one, and a key never
    ends in one. ``SuppliedPolicyError`` for a text that is not ``KEY=FILE`` and for a key
    given twice; no file is read.
    """
    documents: dict[str, str] = {}
    for pair in pairs:
        key, separator, file = pair.rpartition("=")
        if not separator or not key or not file:
            raise SuppliedPolicyError(f"{pair!r} is not KEY=FILE")
        if key in documents:
            raise SuppliedPolicyError(f"the policy {key} is given twice")
        documents[key] = file
    return documents


def _input_arn(value: ir.Scalar) -> _InputArn | None:
    """A managed policy ARN of the input, or None when it is not one a key can match."""
    # Imported here: a scan that supplies no document reads no value
    from threatcode.ir import resolved as ir

    texts: list[str] = []
    for segment in value.segments:
        if isinstance(segment, ir.Literal):
            if "\x00" in segment.text:
                return None
            texts.append(segment.text)
        elif isinstance(segment, ir.PseudoParameter) and segment.name == _PARTITION_PARAMETER:
            texts.append(_PARTITION_MARK)
        elif isinstance(segment, ir.PseudoParameter) and segment.name == _ACCOUNT_PARAMETER:
            texts.append(_ACCOUNT_MARK)
        else:
            return None
    found = _INPUT_ARN.fullmatch("".join(texts))
    if found is None or found["account"] == "aws":
        return None
    partition = "" if found["partition"] == _PARTITION_MARK else found["partition"]
    account = "" if found["account"] == _ACCOUNT_MARK else found["account"]
    return _InputArn(partition, account, found["path"], found["name"])


def _matches(key: PolicyKey, arn: _InputArn) -> bool:
    if key.path != arn.path or key.name != arn.name:
        return False
    if not key.full:
        return True
    return key.partition == arn.partition and key.account == arn.account


def account_of(value: ir.Scalar) -> str:
    """The account of a matched ARN as the input writes it; empty for the deployment's."""
    arn = _input_arn(value)
    return arn.account if arn is not None else ""
