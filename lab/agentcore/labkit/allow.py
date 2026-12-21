"""The allowlist for free text: what a piece of text must look like to be shown or kept.

A list of patterns for things that identify an account or a person can only
name what its author thought of. Free text (an error message of AWS, a line
that ``terraform`` or ``docker`` printed, a description in an API answer) can
name an account, a person, a host or a credential in ways no such list
foresees. So free text is judged the other way round: it is cut into tokens,
and a token is kept only when it is known to be harmless. Everything else
becomes ``<withheld>``.

A token is harmless when it is one of these:

- a word of the kit's own vocabulary: every word that stands in the files of
  the kit itself (its scripts, templates, configurations and documents, see
  ``CORPUS``) and in ``words.txt``. Those files are published, so repeating a
  word of theirs tells nobody anything. A word in one case (``policy``,
  ``Policy``, ``POLICY``) is looked up without regard to case. A word in
  mixed case (``BatchGetImage``) must stand in those files exactly as it is,
  because mixed case is how roles, users and policies are usually named;
- a compound of such words joined by ``-``, ``_``, ``.`` or ``:``;
- a number of at most eleven digits, a quantity, a version, a date or a time;
- a name of the lab: the prefix and a run id followed by a name the templates
  create (``tc_aclab_<run id>_agent_a``) and at most the id a service appends,
  the stack name, and the session ids the kit makes; the lab chose them itself;
- an image digest, a stand-in UUID of the scrubber, a placeholder of the
  scrubber, or a documentation account id;
- a text the operator gave on the command line of this very command.

What that leaves out, by construction: a run of twelve or more digits
anywhere, hexadecimal and base64 tokens, short tokens that mix letters and
digits, host names and IP addresses, organization ids, names in mixed case,
and every character outside printable ASCII.

What it cannot leave out: a value that is itself a word of the vocabulary or
a compound of such words, and a short number. Neither names an account or a
person, but a resource that is not the lab's and is named with plain words
would be repeated. The scripts therefore never print the name of anything
that is not the lab's, and a transcript is still read once before it is
published.

The key of a JSON object is judged more mildly than a value: a key is the
name of a field, and a field name in camel case is kept when its parts are
words.

A path or an ARN keeps its shape: only the parts of it that are not harmless
are withheld.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Final

from labkit import naming

KIT_DIR: Final = Path(__file__).resolve().parent.parent
"""``lab/agentcore``."""

WITHHELD: Final = "<withheld>"
DOCUMENTATION_ACCOUNTS: Final = ("123456789012", "111122223333", "444455556666")

# Every placeholder the scrubber writes. Only these count as placeholders: any
# other text in angle brackets is judged like all text.
PLACEHOLDERS: Final = frozenset(
    {
        WITHHELD,
        "<account>",
        "<caller>",
        "<session>",
        "<redacted>",
        "<request-id>",
        "<uuid>",
        "<key-id>",
        "<token>",
        "<redacted-long-value>",
        "<email>",
        "<non-lab-principal>",
        "<user>",
        "<digits>",
    }
)

# THE CORPUS: the files whose words make up the vocabulary. They are named one
# by one or by a pattern that only the kit's own files match, never "whatever
# lies in the directory": a file that a run left behind must not become
# vocabulary.
CORPUS: Final = (
    "labkit/*.py",
    "labkit/words.txt",
    "agent/proof_agent.py",
    "agent/lab_whoami.py",
    "agent/Dockerfile",
    "cloudformation/vulnerable.yml",
    "cloudformation/fixed.yml",
    "terraform/vulnerable/*.tf",
    "terraform/fixed/*.tf",
    "iam/lab-operator-policy.json",
    "iam/lab-operator-agentcore-policy.json",
    "iam/lab-permissions-boundary.json",
    "iam/README.md",
    "proofs/expected.json",
    "RUNBOOK.md",
    "COSTS.md",
    "requirements.txt",
)

# A word is a run of letters with no digit at either end: the letters of "hunter2" are not one
_WORD_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]+(?![A-Za-z0-9])")
_CAMEL_PIECE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+")
_MAX_WORD_CHARS: Final = 48
# Tokens of letters and digits are never taken from the corpus: a document may
# quote one as an example of what to withhold. These few are named here.
LETTERS_AND_DIGITS: Final = frozenset(
    {
        "aarch64",
        "amd64",
        "arm64",
        "base64",
        "boto3",
        "ec2",
        "http2",
        "ipv4",
        "ipv6",
        "md5",
        "oauth2",
        "python3",
        "s3",
        "sha1",
        "sha256",
        "utf8",
        "v1",
        "v2",
        "x86",
        # The AWS CLI's name of S3, and the member names with digits in the answers of the
        # calls the recorder makes for the collector (see words.txt)
        "s3api",
        "codesha256",
        "configsha256",
        "directs3read",
        "ipv6allowedfordualstack",
        "requiremmdsv2",
        "requireservices3endpoint",
        "s3bucketmount",
        "s3bucketowner",
        "s3bucketregion",
        "s3filesaccesspoint",
        "s3filesconfig",
        "s3filesconfiguration",
        "s3location",
    }
)


def corpus_files() -> list[Path]:
    found: list[Path] = []
    for pattern in CORPUS:
        found.extend(sorted(path for path in KIT_DIR.glob(pattern) if path.is_file()))
    return found


def one_case(word: str) -> bool:
    """``policy``, ``POLICY`` or ``Policy``: not a name written in camel case."""
    return word.islower() or word.isupper() or (word[:1].isupper() and word[1:].islower())


@dataclass(frozen=True)
class Vocabulary:
    words: frozenset[str]
    """Words in one case, in lower case, and the parts of the words in mixed case."""
    exact: frozenset[str]
    """Words in mixed case, exactly as they stand in the corpus."""


def vocabulary_of(texts: Iterable[str]) -> Vocabulary:
    words: set[str] = set()
    exact: set[str] = set()
    for text in texts:
        for token in _WORD_TOKEN.findall(text):
            if len(token) > _MAX_WORD_CHARS:
                continue
            if one_case(token):
                words.add(token.lower())
            else:
                exact.add(token)
                words.update(piece.lower() for piece in _CAMEL_PIECE.findall(token))
    return Vocabulary(frozenset(words), frozenset(exact))


@lru_cache(maxsize=1)
def vocabulary() -> Vocabulary:
    """The vocabulary of the kit, read once from its own files."""
    texts = []
    for path in corpus_files():
        try:
            texts.append(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
    return vocabulary_of(texts)


# -- shapes -----------------------------------------------------------------

_MAX_DIGITS: Final = 11
_NUMBER = re.compile(r"[0-9]{1,11}(?:\.[0-9]{1,9})?")
_QUANTITY = re.compile(
    r"[0-9]{1,11}(?:\.[0-9]{1,9})?(?:ns|us|ms|s|m|h|d|B|kB|KB|MB|GB|TB|KiB|MiB|GiB|k|M|G|x|%)"
)
_MONEY = re.compile(r"\$[0-9]{1,9}(?:\.[0-9]{1,6})?")
_VERSION = re.compile(r"v?[0-9]{1,5}(?:\.[0-9]{1,5}){1,2}|v[0-9]{1,5}")
_TIME = re.compile(r"[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?"
    r"(?:Z|[+-][0-9]{2}:?[0-9]{2})?"
)
_COMPACT_STAMP = re.compile(r"[0-9]{8}T[0-9]{6}Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_STAND_IN_UUID = re.compile(r"00000000-0000-4000-8000-aaaa[0-9]{8}")
_SHAPES: Final = (
    _NUMBER,
    _QUANTITY,
    _MONEY,
    _VERSION,
    _TIME,
    _DATE,
    _TIMESTAMP,
    _COMPACT_STAMP,
    _DIGEST,
    _STAND_IN_UUID,
)
_LONG_DIGIT_RUN = re.compile(r"[0-9]{12,}")

# -- names of the lab ----------------------------------------------------------
#
# A name of the lab passes only when it is one the kit itself creates: the run's prefix,
# then a name the templates write after it, then at most what a service appends to make
# an id. Those names are read from the templates, not written out a second time here.
# A template that cannot be read gives fewer names, and so more is withheld.

_RUN_PREFIX = re.compile(rf"{naming.NAME_PREFIX}_{naming.RUN_ID_PATTERN}_(?=.)")
_TEMPLATE_NAMES: Final = (
    ("cloudformation/*.yml", re.compile(r"tc_aclab_\$\{RunId\}_([a-z][a-z0-9_]*[a-z0-9])")),
    ("terraform/*/*.tf", re.compile(r"\$\{local\.prefix\}([a-z][a-z0-9_]*[a-z0-9])")),
)
# What a service appends to a name: the id AgentCore, Secrets Manager and ECR add, as the
# kit has seen it written, and the endpoint a runtime's log group names
_SERVICE_ID: Final = r"(?:-[A-Za-z0-9]{6,10})?(?:-DEFAULT)?"
_HEX_SESSION: Final = r"[0-9a-f]{24}"


def template_names() -> frozenset[str]:
    """What the templates write after the prefix and the run id: ``agent_a``, ``shared_role``."""
    found: set[str] = set()
    for pattern, name in _TEMPLATE_NAMES:
        for path in sorted(KIT_DIR.glob(pattern)):
            try:
                found.update(name.findall(path.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError):
                continue
    return frozenset(found)


def proof_names() -> frozenset[str]:
    """The names of the proofs, as ``proofs/expected.json`` lists them."""
    try:
        table = json.loads((KIT_DIR / "proofs" / "expected.json").read_text(encoding="utf-8"))
        listed = [proof.get("name") for proof in table.get("proofs", [])]
    except (OSError, UnicodeDecodeError, ValueError, AttributeError):
        return frozenset()
    return frozenset(
        name
        for name in listed
        if isinstance(name, str) and re.fullmatch(r"[a-z]+(?:-[a-z]+)*", name)
    )


@lru_cache(maxsize=1)
def lab_names() -> re.Pattern[str]:
    """What a name of the lab may look like.

    Every other text that starts like one, ``tc_aclab_`` or ``tc-lab-``, is judged as text.
    """
    sample = naming.Names("abc")
    # The one name the kit creates outside the templates: the code interpreter the
    # pass-role proof creates from inside an agent
    names = {*template_names(), sample.passrole_interpreter[len(sample.prefix) :]}
    run = naming.RUN_ID_PATTERN
    alternatives = [rf"{naming.NAME_PREFIX}_{run}_"]
    if names:
        names_pattern = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
        alternatives.append(rf"{naming.NAME_PREFIX}_{run}_(?:{names_pattern}){_SERVICE_ID}")
    alternatives.append(rf"{naming.STACK_PREFIX}-{run}")
    # The session ids the kit makes: tc-lab-<uuid> by the proof agent, as the scrubber writes
    # the uuid, and tc-lab-<proof>-<agent>-<24 hex digits> by the proofs
    alternatives.append(rf"tc-lab-{_STAND_IN_UUID.pattern}")
    proofs = proof_names()
    if proofs:
        proofs_pattern = "|".join(re.escape(name) for name in sorted(proofs))
        agents = "|".join(re.escape(agent) for agent in naming.AGENTS)
        alternatives.append(rf"tc-lab-(?:{proofs_pattern})-(?:{agents})-{_HEX_SESSION}")
    return re.compile("|".join(f"(?:{alternative})" for alternative in alternatives))


# What is cut off both ends of a token before it is judged: "perform:", "--force", "*.tf"
_EDGES: Final = ".:#~+*-"
_INNER_SEPARATORS = re.compile(r"[-_+*#~$%]")
# In a compound such as ip-10-0-1-5 the numbers are an address, not a count
_MAX_NUMBERS_IN_A_COMPOUND: Final = 2

# A token is a placeholder of the scrubber, or a run of the characters that
# names, paths, ARNs, URLs and numbers are made of. Everything between tokens
# is white space or punctuation and is kept as it is.
_ATOM_CHARACTER: Final = r"[A-Za-z0-9_./\\:@%+*#~$-]"
_ATOM = re.compile(
    "|".join(re.escape(placeholder) for placeholder in sorted(PLACEHOLDERS, key=len, reverse=True))
    + rf"|{_ATOM_CHARACTER}+"
)
_NOT_PRINTABLE = re.compile(r"[^\t\n\r\x20-\x7e]+")


class Allowlist:
    """Judges text for one command. ``known`` are texts the command line itself holds."""

    def __init__(self, known: Iterable[str] = ()) -> None:
        self.known = frozenset(text for text in known if text)
        # A known text of several tokens, such as a directory, is kept where it stands as a
        # whole or at the start of a longer path, and never inside another token. A known
        # text of one token needs no help: ``safe`` knows it.
        longest_first = sorted(self.known, key=lambda text: (-len(text), text))
        self._known = (
            re.compile(
                rf"(?<!{_ATOM_CHARACTER})(?:"
                + "|".join(re.escape(text) for text in longest_first)
                + r")(?![A-Za-z0-9_.:@%+*#~$-])"
            )
            if longest_first
            else None
        )

    def text(self, value: str) -> str:
        """``value`` with every token that is not known to be harmless withheld."""
        return self._text(value, field_names=False)

    def field_name(self, value: str) -> str:
        """Like ``text``, for the key of a JSON object: camel case stays if its parts are words."""
        return self._text(value, field_names=True)

    def passes(self, value: str) -> bool:
        """Whether ``text`` would leave ``value`` as it is."""
        return self.text(value) == value

    def segments(self, value: str) -> list[tuple[str, bool]]:
        """``value`` in pieces, each with whether it is a known text that stands as a whole."""
        if self._known is None:
            return [(value, False)]
        pieces: list[tuple[str, bool]] = []
        position = 0
        for found in self._known.finditer(value):
            pieces.append((value[position : found.start()], False))
            pieces.append((found.group(0), True))
            position = found.end()
        pieces.append((value[position:], False))
        return pieces

    def _text(self, value: str, *, field_names: bool) -> str:
        printable = _NOT_PRINTABLE.sub("?", value)
        return "".join(
            part if known else self._tokens(part, field_names)
            for part, known in self.segments(printable)
        )

    def _tokens(self, text: str, field_names: bool) -> str:
        return _ATOM.sub(lambda found: self._judge(found.group(0), field_names), text)

    # -- one token ---------------------------------------------------------

    def _judge(self, atom: str, field_names: bool) -> str:
        if atom in PLACEHOLDERS or self.safe(atom, field_names):
            return atom
        if "/" in atom or "\\" in atom:
            # A path, a URL or an ARN with a path: it keeps its shape
            parts = re.split(r"([/\\])", atom)
            return "".join(
                part if part in ("/", "\\") else self._component(part, field_names)
                for part in parts
            )
        return self._component(atom, field_names)

    def _component(self, part: str, field_names: bool) -> str:
        if self.safe(part, field_names):
            return part
        if part.startswith("arn:"):
            # An ARN keeps its fields; only a field that is not harmless is withheld
            return ":".join(
                field if self.safe(field, field_names) else WITHHELD for field in part.split(":")
            )
        # The punctuation at both ends stays, so that "name: value" keeps its colon
        core = part.strip(_EDGES)
        start = part.find(core) if core else len(part)
        return part[:start] + WITHHELD + part[start + len(core) :] if core else part

    def safe(self, text: str, field_names: bool = False) -> bool:
        """Whether one token, with nothing in it that needs to keep its shape, is harmless."""
        core = text.strip(_EDGES)
        if not core or core in self.known or text in self.known:
            return True
        if core in DOCUMENTATION_ACCOUNTS:
            return True
        for run in _LONG_DIGIT_RUN.findall(core):
            if run not in DOCUMENTATION_ACCOUNTS:
                return False
        if any(shape.fullmatch(core) for shape in _SHAPES) or lab_names().fullmatch(core):
            return True
        run_prefix = _RUN_PREFIX.match(core)
        if run_prefix:
            # The prefix of a run, then anything but a name the kit creates: what follows is
            # judged as any other text is, so that only words of the vocabulary pass there
            return self.safe(core[run_prefix.end() :], field_names)
        for separator in ("@", ":"):
            if separator in core:
                return all(self.safe(part, field_names) for part in core.split(separator))
        if "." in core:
            parts = core.split(".")
            if all(part.isdigit() for part in parts):
                return False  # an address, or a number of a form that is not known
            return all(self.safe(part, field_names) for part in parts)
        if _INNER_SEPARATORS.search(core):
            parts = _INNER_SEPARATORS.split(core)
            if sum(part.isdigit() for part in parts) > _MAX_NUMBERS_IN_A_COMPOUND:
                return False
            return all(
                _COMPACT_STAMP.fullmatch(part) or self._plain(part, field_names) for part in parts
            )
        return self._plain(core, field_names)

    def _plain(self, part: str, field_names: bool) -> bool:
        """A part with no separator in it: a word, a number or one of a few short tokens."""
        if not part or part in self.known:
            return True
        if not part.isascii() or not part.isalnum():
            return False
        if part.isdigit():
            return len(part) <= _MAX_DIGITS
        if not part.isalpha():
            return part.lower() in LETTERS_AND_DIGITS
        found = vocabulary()
        if len(part) == 1:
            return True
        if one_case(part):
            return part.lower() in found.words
        if part in found.exact:
            return True
        return field_names and all(
            len(piece) == 1 or piece.lower() in found.words for piece in _CAMEL_PIECE.findall(part)
        )
