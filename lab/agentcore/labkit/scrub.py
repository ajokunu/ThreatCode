"""Remove what identifies an account, a caller or a credential before anything is shown or written.

Everything the lab shows on a terminal and everything it writes for others to
read goes through ``Scrubber``: lines of the scripts themselves, lines that
``terraform`` and ``docker`` print, error messages of AWS, transcripts of
proofs and recordings of API answers. It works in two passes, and nothing is
written unless ``leaks`` finds nothing afterwards.

The first pass removes what is known to identify:

- account ids: the account of the run wherever its digits appear, also in
  groups however they are cut, any other twelve-digit number that stands
  alone or is written in groups ("210 987 654 321"), except the three
  documentation ids, and any longer run of digits;
- everything of the caller: its ARN, its user id, and its role, session and
  user names wherever they appear;
- the session name of every assumed role, and every IAM principal that is not
  a lab role;
- credentials in every form the lab could meet: values under keys such as
  ``SecretAccessKey``, ``SessionToken``, ``authorizationToken`` or
  ``SecretString``, access key ids, signed URL parameters, bearer tokens and
  JSON web tokens, private keys, and long opaque values;
- request ids and trace ids, as keys and as UUIDs;
- e-mail addresses and home directories.

The second pass is an allowlist (``allow``): what is left is cut into tokens,
and a token stays only when it is known to be harmless, which is a word of
the kit's own published files, a number, a date, a name of the lab or one of
a few fixed shapes. Everything else becomes ``<withheld>``. The first pass
alone would let through whatever its author did not think of.

A transcript shows ``<account>`` where the account id stood. A recording gets
the documentation id ``123456789012`` instead, so that its ARNs stay ARNs.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from labkit import allow

TRANSCRIPT: Final = "transcript"
FIXTURE: Final = "fixture"

DOCUMENTATION_ACCOUNTS: Final = allow.DOCUMENTATION_ACCOUNTS
WITHHELD: Final = allow.WITHHELD
ACCOUNT_PLACEHOLDER: Final = "<account>"
CALLER_PLACEHOLDER: Final = "<caller>"
SESSION_PLACEHOLDER: Final = "<session>"
REDACTED: Final = "<redacted>"
REQUEST_ID_PLACEHOLDER: Final = "<request-id>"
UUID_PLACEHOLDER: Final = "<uuid>"
KEY_ID_PLACEHOLDER: Final = "<key-id>"
TOKEN_PLACEHOLDER: Final = "<token>"  # noqa: S105 - what is written in place of a token
LONG_VALUE_PLACEHOLDER: Final = "<redacted-long-value>"
EMAIL_PLACEHOLDER: Final = "<email>"
PRINCIPAL_PLACEHOLDER: Final = "<non-lab-principal>"
DIGITS_PLACEHOLDER: Final = "<digits>"
LAB_NAME_PREFIX: Final = "tc_aclab_"


class ScrubError(Exception):
    """Something identifying survived the scrubber; nothing was written."""


def _normal(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


# Keys whose values are credentials or stand in for one. A key that ends in
# "token", "password" or "secret" is one of them without being listed.
_SECRET_KEYS: Final = frozenset(
    _normal(key)
    for key in (
        "AccessKeyId",
        "SecretAccessKey",
        "SessionToken",
        "Credentials",
        "authorizationToken",
        "authorizationData",
        "SecretString",
        "SecretBinary",
        "Password",
        "downloadUrl",
        "presignedUrl",
        "apiKey",
        "privateKey",
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "x-amz-security-token",
    )
)
_SECRET_KEY_ENDINGS: Final = ("token", "password", "secret", "secretkey", "apikey")
_REQUEST_ID_KEYS: Final = frozenset(
    _normal(key)
    for key in (
        "RequestId",
        "x-amzn-RequestId",
        "x-amz-request-id",
        "x-amz-id-2",
        "x-amzn-trace-id",
        "traceId",
        "traceParent",
        "traceState",
        "ResponseMetadata",
    )
)


def is_secret_key(key: str) -> bool:
    normal = _normal(key)
    return normal in _SECRET_KEYS or normal.endswith(_SECRET_KEY_ENDINGS)


def is_request_id_key(key: str) -> bool:
    return _normal(key) in _REQUEST_ID_KEYS


_KEY_ID = re.compile(
    r"(?<![A-Z0-9])(?:AKIA|ASIA|AROA|AIDA|AGPA|AIPA|ANPA|ANVA|ABIA|ACCA|APKA)[A-Z0-9]{12,}"
)
_SIGNED_PARAMETER = re.compile(
    r"(?i)(X-Amz-(?:Credential|Signature|Security-Token)|AWSAccessKeyId|Signature)=[^&\s\"']+"
)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_BEARER = re.compile(r"\b(Bearer|[Aa]uthorization:\s*Basic)\s+[A-Za-z0-9+/=._~-]{8,}")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
)
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(aws_secret_access_key|aws_session_token|aws_access_key_id|secret_access_key|"
    r"session_token)(\s*[=:]\s*)[^\s\"',;]+"
)
_ASSUMED_ROLE = re.compile(
    r"(arn:aws[a-z-]*:sts::(?:[0-9]{12}|<account>):assumed-role/[^/\s\"',]+/)[^\s\"',)\]]+"
)
_PRINCIPAL = re.compile(
    r"arn:aws[a-z-]*:(?:iam|sts)::(?:[0-9]{12}|<account>):"
    r"(?:user|role|assumed-role|federated-user|group)/(?P<name>[^\s\"',)\]]+)"
)
_STANDALONE_ACCOUNT = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
# Digits in groups, as a reader may write an account id: "2109-8765-4321", "210 987 654 321",
# "21098765432 1". Groups joined by one to three of these characters are read as one number;
# a colon and a slash are not among them, so that a time and a path stay what they are.
_DIGIT_SEPARATOR: Final = r"[ \t\u00a0._,'-]"
_DIGIT_CHAIN = re.compile(rf"(?<![0-9])[0-9]+(?:{_DIGIT_SEPARATOR}{{1,3}}[0-9]+)+(?![0-9])")
_DIGIT_GROUP = re.compile(r"[0-9]+")
_ACCOUNT_DIGITS: Final = 12
# Twelve or more digits in a row, wherever they stand: an account id glued to other text
_LONG_DIGITS = re.compile(r"[0-9]{12,}")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_HOME = re.compile(r"(/Users/|/home/)[^/\s\"']+")
_UUID = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])"
)
_LONG_VALUE = re.compile(
    r"(?<![A-Za-z0-9+/=])(?<!sha256:)[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"
)


def account_in_groups(account: str) -> re.Pattern[str]:
    """The digits of ``account``, with up to three characters but letters and digits between two."""
    return re.compile(r"[^0-9A-Za-z\n]{0,3}".join(re.escape(digit) for digit in account))


def grouped_accounts(text: str) -> list[tuple[int, int, str]]:
    """Where digits in groups add up to twelve: each place, and the twelve digits.

    A chain of groups such as "1 22 333 4444 55555" is looked at group by group, and
    every run of whole groups that holds exactly twelve digits is one. A UUID is not
    looked into: its groups are an id, and the scrubber has dealt with it before.
    """
    protected = [found.span() for found in _UUID.finditer(text)]
    places: list[tuple[int, int, str]] = []
    for chain in _DIGIT_CHAIN.finditer(text):
        if any(start < chain.end() and chain.start() < end for start, end in protected):
            continue
        groups = [
            (chain.start() + group.start(), chain.start() + group.end(), group.group(0))
            for group in _DIGIT_GROUP.finditer(chain.group(0))
        ]
        for first in range(len(groups)):
            digits = ""
            for last in range(first, len(groups)):
                digits += groups[last][2]
                if len(digits) >= _ACCOUNT_DIGITS:
                    if len(digits) == _ACCOUNT_DIGITS:
                        places.append((groups[first][0], groups[last][1], digits))
                    break
    return places


def _looks_opaque(value: str) -> bool:
    """A long run of base64 characters with capitals, small letters and digits in it."""
    return (
        any(char.isupper() for char in value)
        and any(char.islower() for char in value)
        and any(char.isdigit() for char in value)
    )


@dataclass
class Scrubber:
    """Scrubs text and JSON-like data for one account and one caller."""

    account: str | None = None
    """The account of the run. It is removed wherever its digits appear."""
    caller_texts: Sequence[str] = ()
    """Texts that name the caller: its ARN, user id, and role, session or user name."""
    mode: str = TRANSCRIPT
    known: Sequence[str] = ()
    """Texts the command line of this command holds, such as the run id: kept as they are."""
    _uuids: dict[str, str] = field(default_factory=dict)
    _allowlist: allow.Allowlist = field(init=False, repr=False)
    _own_in_groups: re.Pattern[str] | None = field(init=False, repr=False, default=None)

    def __post_init__(self) -> None:
        if self.mode not in (TRANSCRIPT, FIXTURE):
            raise ScrubError(f"unknown scrub mode {self.mode!r}")
        if self.account is not None and re.fullmatch(r"[0-9]{12}", self.account) is None:
            raise ScrubError("the account of a scrubber must be twelve digits")
        self.caller_texts = tuple(
            sorted({text for text in self.caller_texts if text}, key=lambda t: (-len(t), t))
        )
        # What names the caller is never "known", whatever the command line says
        identifying = {*self.caller_texts, self.account}
        self.known = tuple(sorted({text for text in self.known if text} - identifying))
        self._allowlist = allow.Allowlist(self.known)
        if self.account is not None:
            self._own_in_groups = account_in_groups(self.account)

    # -- placeholders ------------------------------------------------------

    @property
    def _own_account(self) -> str:
        return DOCUMENTATION_ACCOUNTS[0] if self.mode == FIXTURE else ACCOUNT_PLACEHOLDER

    @property
    def _other_account(self) -> str:
        return DOCUMENTATION_ACCOUNTS[1] if self.mode == FIXTURE else ACCOUNT_PLACEHOLDER

    def _uuid(self, found: re.Match[str]) -> str:
        if self.mode != FIXTURE:
            return UUID_PLACEHOLDER
        text = found.group(0).lower()
        if text not in self._uuids:
            # Letters in the last group, so that it cannot be taken for an account id
            self._uuids[text] = f"00000000-0000-4000-8000-aaaa{len(self._uuids) + 1:08d}"
        return self._uuids[text]

    # -- text --------------------------------------------------------------

    def text(self, value: str) -> str:
        """Scrub one piece of text: what is known to identify goes, then what is not known."""
        return self._allowlist.text(self.identifiers(value))

    def field_name(self, value: str) -> str:
        """Scrub the key of a JSON object: the name of a field, judged a little more mildly."""
        return self._allowlist.field_name(self.identifiers(value))

    def identifiers(self, value: str) -> str:
        """The first pass alone: remove what is known to identify an account or a caller."""
        scrubbed = value
        for caller_text in self.caller_texts:
            if caller_text == self.account:
                continue  # handled as an account id below
            scrubbed = scrubbed.replace(caller_text, CALLER_PLACEHOLDER)
        scrubbed = _PRIVATE_KEY.sub(REDACTED, scrubbed)
        scrubbed = _SIGNED_PARAMETER.sub(lambda m: f"{m.group(1)}={REDACTED}", scrubbed)
        scrubbed = _ASSIGNED_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", scrubbed)
        scrubbed = _JWT.sub(TOKEN_PLACEHOLDER, scrubbed)
        scrubbed = _BEARER.sub(lambda m: f"{m.group(1)} {TOKEN_PLACEHOLDER}", scrubbed)
        scrubbed = _KEY_ID.sub(KEY_ID_PLACEHOLDER, scrubbed)
        scrubbed = _ASSUMED_ROLE.sub(lambda m: f"{m.group(1)}{SESSION_PLACEHOLDER}", scrubbed)
        scrubbed = _PRINCIPAL.sub(self._principal, scrubbed)
        if self.account is not None:
            scrubbed = scrubbed.replace(self.account, self._own_account)
        if self._own_in_groups is not None:
            # The account of the run in groups, however they are cut
            scrubbed = self._own_in_groups.sub(self._own_account, scrubbed)
        # UUIDs before lone twelve-digit numbers: the last group of a UUID can be all digits
        scrubbed = _UUID.sub(self._uuid, scrubbed)
        scrubbed = _STANDALONE_ACCOUNT.sub(self._account, scrubbed)
        scrubbed = self._grouped(scrubbed)
        scrubbed = _LONG_DIGITS.sub(self._digits, scrubbed)
        scrubbed = _EMAIL.sub(EMAIL_PLACEHOLDER, scrubbed)
        scrubbed = _HOME.sub(lambda m: f"{m.group(1)}<user>", scrubbed)
        # A directory the operator named may be long and look opaque; it is not a credential
        return "".join(
            part if known else _LONG_VALUE.sub(self._long_value, part)
            for part, known in self._allowlist.segments(scrubbed)
        )

    def _grouped(self, text: str) -> str:
        """``text`` with every twelve digits in groups replaced, as an account id is."""
        pieces: list[str] = []
        position = 0
        for start, end, digits in grouped_accounts(text):
            if start < position or digits in DOCUMENTATION_ACCOUNTS:
                continue
            pieces.extend((text[position:start], self._other_account))
            position = end
        pieces.append(text[position:])
        return "".join(pieces)

    def _account(self, found: re.Match[str]) -> str:
        digits = found.group(0)
        if digits in DOCUMENTATION_ACCOUNTS:
            return digits
        return self._other_account

    @staticmethod
    def _digits(found: re.Match[str]) -> str:
        """A run of digits that is glued to other text, or longer than an account id."""
        digits = found.group(0)
        return digits if digits in DOCUMENTATION_ACCOUNTS else DIGITS_PLACEHOLDER

    @staticmethod
    def _principal(found: re.Match[str]) -> str:
        name = found.group("name")
        if name.startswith(LAB_NAME_PREFIX):
            return found.group(0)
        prefix = found.group(0)[: found.start("name") - found.start(0)]
        return f"{prefix}{PRINCIPAL_PLACEHOLDER}"

    @staticmethod
    def _long_value(found: re.Match[str]) -> str:
        return LONG_VALUE_PLACEHOLDER if _looks_opaque(found.group(0)) else found.group(0)

    # -- data --------------------------------------------------------------

    def data(self, value: Any) -> Any:
        """Scrub JSON-like data: every key and every text, and whole values under secret keys."""
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, item in value.items():
                name = self._free_name(self.field_name(str(key)), cleaned)
                if is_secret_key(str(key)):
                    cleaned[name] = REDACTED
                elif is_request_id_key(str(key)):
                    cleaned[name] = REQUEST_ID_PLACEHOLDER
                else:
                    cleaned[name] = self.data(item)
            return cleaned
        if isinstance(value, (list, tuple)):
            return [self.data(item) for item in value]
        if isinstance(value, str):
            return self._embedded(value)
        if isinstance(value, bytes):
            return REDACTED
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            # A number can be an account id too. One that the first pass leaves alone stays
            # a number
            written = json.dumps(value)
            return value if self.identifiers(written) == written else self.text(written)
        return value

    @staticmethod
    def _free_name(name: str, taken: dict[str, Any]) -> str:
        """``name``, or ``name`` with a number when two keys scrub to the same text."""
        if name not in taken:
            return name
        number = 2
        while f"{name} ({number})" in taken:
            number += 1
        return f"{name} ({number})"

    def _embedded(self, value: str) -> str:
        """A string that holds JSON, such as a policy document, is scrubbed as data."""
        stripped = value.strip()
        if stripped[:1] in ("{", "[") and len(stripped) < 5_000_000:
            try:
                inner = json.loads(stripped)
            except ValueError:
                return self.text(value)
            if isinstance(inner, (dict, list)):
                return json.dumps(self.data(inner), sort_keys=True)
        return self.text(value)

    # -- the check afterwards ----------------------------------------------

    def leaks(self, text: str) -> list[str]:
        """What still identifies someone in ``text``; names the kind, never the value."""
        found = self._number_leaks(text) + self._credential_leaks(text)
        if _EMAIL.search(text):
            found.append("an e-mail address")
        if any(
            _looks_opaque(match.group(0))
            for part, known in self._allowlist.segments(text)
            if not known
            for match in _LONG_VALUE.finditer(part)
        ):
            found.append("a long opaque value")
        return found

    def _number_leaks(self, text: str) -> list[str]:
        """The account ids and long numbers ``leaks`` finds."""
        found: list[str] = []
        if self.account is not None and self.account in text:
            found.append("the account id of the run")
        elif self._own_in_groups is not None and self._own_in_groups.search(text):
            found.append("the account id of the run, in groups")
        if any(digits not in DOCUMENTATION_ACCOUNTS for _, _, digits in grouped_accounts(text)):
            found.append("twelve digits in groups, as an account id may be written")
        for digits in _STANDALONE_ACCOUNT.findall(text):
            if digits not in DOCUMENTATION_ACCOUNTS:
                found.append("a twelve-digit number that is not a documentation account id")
                break
        for digits in _LONG_DIGITS.findall(text):
            if digits not in DOCUMENTATION_ACCOUNTS:
                found.append("twelve or more digits in a row")
                break
        return found

    def _credential_leaks(self, text: str) -> list[str]:
        """The caller's texts, keys, tokens and signed values ``leaks`` finds."""
        found: list[str] = []
        if any(caller_text in text for caller_text in self.caller_texts):
            found.append("a text that names the caller")
        if _KEY_ID.search(text):
            found.append("an access key id or a principal id")
        if _JWT.search(text):
            found.append("a JSON web token")
        if "PRIVATE KEY-----" in text:
            found.append("a private key")
        for parameter in _SIGNED_PARAMETER.finditer(text):
            if not parameter.group(0).endswith(f"={REDACTED}"):
                found.append("a signed URL parameter")
                break
        for assigned in _ASSIGNED_SECRET.finditer(text):
            if not assigned.group(0).endswith(REDACTED):
                found.append("a credential in a key = value line")
                break
        return found

    def strangers(self, value: Any) -> bool:
        """Whether scrubbed data still holds a text the allowlist would not have let through."""
        if isinstance(value, dict):
            return any(
                self._allowlist.field_name(str(key)) != str(key) or self.strangers(item)
                for key, item in value.items()
            )
        if isinstance(value, (list, tuple)):
            return any(self.strangers(item) for item in value)
        if isinstance(value, str):
            return not self._allowlist.passes(value)
        return isinstance(value, bytes)

    def _checked(self, text: str, strangers: bool) -> str:
        problems = self.leaks(text)
        if strangers:
            problems.append("a text of a shape that is not known to be harmless")
        if problems:
            raise ScrubError(
                "refusing to write: the scrubbed text still holds " + "; ".join(problems)
            )
        return text

    def render(self, value: Any) -> str:
        """Scrubbed, checked JSON text of ``value``. Raises ``ScrubError`` on a leak."""
        cleaned = self.data(value)
        text = json.dumps(cleaned, indent=2, sort_keys=True) + "\n"
        return self._checked(text, self.strangers(cleaned))

    def render_text(self, value: str) -> str:
        """Scrubbed, checked plain text."""
        text = self.text(value)
        return self._checked(text, self.strangers(text))


_PLAIN: Final = Scrubber()


def free_text(value: str) -> str:
    """Text from outside the kit, scrubbed without knowing the account or the caller.

    For error messages and lines of other programs, at the point where they
    enter the kit. What the terminal shows goes through the scrubber of the
    command as well, which knows the account and the caller.
    """
    return _PLAIN.text(value)


def write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` for its owner only, replacing the file in one step."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def write_scrubbed(path: Path, value: Any, scrubber: Scrubber) -> None:
    """Scrub ``value``, check it, and only then write it as JSON."""
    write_private(path, scrubber.render(value))
