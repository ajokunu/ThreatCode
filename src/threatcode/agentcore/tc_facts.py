"""The derived facts: what lives under ``_tc`` and exactly how it is derived.

The normalizer writes the facts of this table onto a copy of a resource's
properties, under the reserved key ``_tc``, and the rules and the access
analysis read them there. The table is the contract between those three: a
fact is in it only when it can be computed from a template or a plan alone,
and each entry says how.

An entry names the fact, its type and the kinds of resource that carry it,
says what it means in one sentence and what "unknown" means for it, lists per
kind the properties each dialect reads, and cites the facts of the registry
that support it.

The reserved key
    ``_tc`` is always computed and never read from the input. A property named
    ``_tc`` that a template or a plan itself holds is not a fact: it is dropped,
    for every resource of every type, AgentCore or not, before any fact is
    written (``threatcode.agentcore.normalize.without_facts``), so an input
    cannot state its own facts to raise or to silence a finding. Facts are
    written in one place only, the top-level ``_tc`` mapping of a node's
    properties, by ``normalize.with_facts``, and the rules and the analysis read
    them nowhere else. ``FACTS`` are the facts of the typed model;
    ``OTHER_FACTS`` are the facts other modules define and write under the same
    key; ``ALL_FACTS`` is every fact that may appear under ``_tc``.

Types and stored values
    A tri-state fact is stored as ``true``, ``false`` or ``"unknown"``; in this
    table its values are written ``"true"`` and ``"false"``, and ``stored``
    turns one into the other. An enum fact is stored as one of ``values`` or
    ``"unknown"``. A reference fact is stored as the address of a resource of
    the same input, or ``"unknown"``. A text fact is stored as one sentence.

Reading a property
    A ``Reading`` names one property and what it decides on its own:

    - ``values`` maps a literal the property holds to the fact value;
    - ``present`` is the fact value when the property holds a value at all: a
      literal, a reference or the result of a function, and for a list or a
      map at least one entry. CloudFormation's ``AWS::NoValue`` and Terraform's
      ``null`` are not values;
    - ``absent`` is the fact value when the input shows that the property is
      not set: it is missing, is ``AWS::NoValue``, is an empty list or map, or
      is null in a plan that does not mark it unknown;
    - ``computed``, in Terraform only, is the fact value when the plan marks
      the value unknown until apply and the configuration assigns the argument.

    A field that is None decides nothing, and whatever no field decides is
    unknown: a CloudFormation parameter or ``Fn::If`` where a literal is
    needed, a literal ``values`` does not list (AWS adds enum values faster
    than a snapshot is refreshed), properties that could not be read.
    ``Reading.gives`` is that rule as code: what one reading gives for one
    state of its property (``PropertyState``). Where a fact needs several
    properties, ``Derivation.rule`` says how they combine; the rule wins over
    the single readings.

Paths
    A CloudFormation path is dotted, with ``*`` for the items of a list and
    the values of a map, as ``threatcode.agentcore.snapshots`` reads it. Every
    CloudFormation path and every literal in ``values`` is checked against the
    vendored schemas (``schema_rows`` with ``validators.check_schema_rows``).

    A Terraform path names arguments and nested blocks by their names, joined
    by dots, with ``*`` for a repeatable block; in plan JSON a block is a list
    and a single block is its first item. No Terraform provider schema is
    vendored yet, so Terraform paths are NOT machine-checked
    (``Reading.machine_checked`` is False): each derivation cites the page of
    the provider documentation, hashicorp/aws 6.73.0, it was read from.

Who derives a fact
    ``Deriver.PARSER`` facts come from the resource's own properties and the
    references the parser resolved for them. ``Deriver.GRAPH`` facts need other
    resources of the same input: the policies of a role, or the facts of the
    resource a property refers to. Both kinds are written under ``_tc`` before
    the rules run.

Terraform values that are computed
    For "is it set" facts a value that is unknown until apply counts as set
    when the configuration assigns the argument: Terraform evaluates a
    condition it can already decide, so an argument that a known condition
    turns off is planned as null, and what is left unknown is an expression
    that is there. The one case this gets wrong is an expression that still
    yields null at apply time. It does not hold for an argument the provider
    itself computes when the configuration leaves it out (optional and
    computed, for example ``environment_variables`` of
    ``aws_bedrockagentcore_harness``): the plan marks it unknown although
    nothing was set, so it is ``PropertyState.UNDETERMINED``, not
    ``COMPUTED``. Every other fact is unknown for a computed value.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from threatcode.agentcore.model import (
    AGENTCORE_SERVICE_PRINCIPAL,
    CLOUDFORMATION_PREFIX,
    EXECUTION_ROLE_KINDS,
    FULL_ACCESS_MANAGED_POLICIES,
    IAM_ROLE_CLOUDFORMATION_TYPE,
    IAM_ROLE_TERRAFORM_TYPE,
    KIND_FACT,
    RESERVED_KEY,
    RESOURCE_CLASSES,
    RESOURCE_TYPES,
    TERRAFORM_PREFIX,
    TERRAFORM_PROVIDER_VERSION,
    UNKNOWN,
    FactValue,
    IamRoleFacts,
    Kind,
    TriState,
    field_types,
    resource_type,
    terraform_documentation,
)
from threatcode.agentcore.validators import Citation, SchemaRow

TRUE = "true"
FALSE = "false"

LIVE_CHECK_DATE = "2026-11-21"
"""The day the pages under ``DerivedFact.pages`` were read, where a page names no other."""

RECHECK_DATE = "2026-11-22"
"""The day the pages added in the review round were read."""


def stored(value: str) -> FactValue:
    """A fact value as it is stored under ``_tc``, from the way this table writes it.

    ``"true"`` and ``"false"`` are the booleans; every other value, ``"unknown"`` and the
    values of an enum fact among them, is stored as the text it is.
    """
    if value == TRUE:
        return True
    if value == FALSE:
        return False
    return value


_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")
_DEVGUIDE = "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/"
_CONTROL_API = "https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/"

_IAM_CLOUDFORMATION_TYPES = (
    IAM_ROLE_CLOUDFORMATION_TYPE,
    "AWS::IAM::Policy",
    "AWS::IAM::RolePolicy",
    "AWS::IAM::ManagedPolicy",
)
_IAM_TERRAFORM_TYPES = (
    IAM_ROLE_TERRAFORM_TYPE,
    "aws_iam_role_policy",
    "aws_iam_role_policy_attachment",
    "aws_iam_policy",
    "aws_iam_policy_attachment",
)


class FactType(str, Enum):
    TRI_STATE = "tri-state"
    ENUM = "enum"
    REFERENCE = "reference"
    """Text: the address of a resource of the same input."""
    TEXT = "text"
    """One sentence, for a reader. No rule conditions on a text fact."""


class Carrier(str, Enum):
    """What kind of graph node carries a fact."""

    AGENTCORE = "agentcore"
    """An AgentCore resource; ``DerivedFact.kinds`` says of which kinds."""
    IAM_ROLE = "iam-role"
    """An IAM role: ``AWS::IAM::Role`` or ``aws_iam_role``."""
    IAM_POLICY_HOLDER = "iam-policy-holder"
    """A resource that holds an identity policy document itself: a role, for its inline
    policies, and a policy resource."""


class Deriver(str, Enum):
    PARSER = "parser"
    """From the resource's own properties and the references resolved for them."""
    GRAPH = "graph"
    """Needs other resources of the same input."""


class Dialect(str, Enum):
    CLOUDFORMATION = "cloudformation"
    TERRAFORM = "terraform"


class PropertyState(str, Enum):
    """What the input shows of one property a reading names."""

    ABSENT = "absent"
    """The input shows that the property is not set: it is missing, is ``AWS::NoValue``,
    is an empty list or map, or is null in a plan that does not mark it unknown."""
    LITERAL = "literal"
    """The property holds a literal, which the input states in full."""
    PRESENT = "present"
    """The property holds a value that is not one literal: a reference, the result of a
    function, or a list or a map with at least one entry."""
    COMPUTED = "computed"
    """Terraform only: the configuration assigns the argument and the plan marks its
    value unknown until apply."""
    UNDETERMINED = "undetermined"
    """Whether the property is set, or what it holds, cannot be read: a parameter or a
    condition decides it, the provider computes it, or the properties could not be read."""


@dataclass(frozen=True)
class Reading:
    """One property a derivation reads, and what it decides on its own."""

    dialect: Dialect
    type_name: str
    path: str
    values: tuple[tuple[str, str], ...] = ()
    """Literal held by the property, and the fact value it gives."""
    present: str | None = None
    absent: str | None = None
    computed: str | None = None
    """Terraform only; see the module docstring."""

    @property
    def machine_checked(self) -> bool:
        """Whether a test checks the path against a vendored schema: CloudFormation only."""
        return self.dialect is Dialect.CLOUDFORMATION

    @property
    def fact_values(self) -> tuple[str, ...]:
        """Every fact value the reading can give."""
        found = [value for _, value in self.values]
        found.extend(v for v in (self.present, self.absent, self.computed) if v is not None)
        return tuple(dict.fromkeys(found))

    def gives(self, state: PropertyState, literal: str | None = None) -> str:
        """The fact value this reading gives on its own for one state of its property.

        ``literal`` is the text of the literal for ``PropertyState.LITERAL``. A literal
        that ``values`` lists gives the value listed for it; any other literal gives
        ``present`` when the reading has one, because a literal is a value like any
        other. Whatever the reading does not decide is ``"unknown"``: a literal it does
        not list, a state whose field is None, and always ``UNDETERMINED``. The answer
        is written as this table writes values; ``stored`` gives the stored form.

        Raises:
            ValueError: if a literal is given for another state than ``LITERAL``, or
                none for ``LITERAL``.
        """
        if (state is PropertyState.LITERAL) != (literal is not None):
            raise ValueError("a literal goes with PropertyState.LITERAL, and only with it")
        decided: str | None = None
        if state is PropertyState.ABSENT:
            decided = self.absent
        elif state is PropertyState.LITERAL:
            decided = dict(self.values).get(literal or "", self.present)
        elif state is PropertyState.PRESENT:
            decided = self.present
        elif state is PropertyState.COMPUTED:
            decided = self.computed
        return UNKNOWN if decided is None else decided


@dataclass(frozen=True)
class Derivation:
    """How one kind of resource gets a fact, in both dialects."""

    kind: Kind | None
    """The kind of AgentCore resource; None for an IAM role."""
    readings: tuple[Reading, ...]
    rule: str
    """How the readings give the fact, where a single reading does not say it all."""
    terraform_pages: tuple[str, ...] = ()
    """The provider documentation pages the Terraform readings were read from."""
    terraform_gap: str = ""
    """Why the derivation has no Terraform reading, when it has none."""

    def of(self, dialect: Dialect) -> tuple[Reading, ...]:
        return tuple(reading for reading in self.readings if reading.dialect is dialect)


@dataclass(frozen=True)
class Page:
    """A documentation page read for what a derivation states and no registry fact does."""

    url: str
    says: str
    checked: str = LIVE_CHECK_DATE


@dataclass(frozen=True)
class DerivedFact:
    name: str
    """The key under ``_tc``."""
    type: FactType
    meaning: str
    derivations: tuple[Derivation, ...]
    unknown: str
    """What it means when the fact is unknown."""
    facts: tuple[str, ...]
    """Ids of verified facts of the registry that support the fact."""
    values: tuple[str, ...] = ()
    """For an enum fact: every value it can hold, ``"unknown"`` left out."""
    either: tuple[str, ...] = ()
    """Ids of unresolved facts; the derivation holds whichever answer is right."""
    carrier: Carrier = Carrier.AGENTCORE
    deriver: Deriver = Deriver.PARSER
    pages: tuple[Page, ...] = ()
    defined_in: str = ""
    """For a fact of ``OTHER_FACTS``: the constant of another module that names it. Such a
    fact has no field in the typed model, and the module named there says who writes it."""

    @property
    def in_model(self) -> bool:
        """Whether the typed model (``threatcode.agentcore.model``) has a field for the fact."""
        return not self.defined_in

    @property
    def key(self) -> str:
        """The dotted path a rule conditions on, for example ``_tc.inbound_auth``."""
        return f"{RESERVED_KEY}.{self.name}"

    @property
    def kinds(self) -> tuple[Kind, ...]:
        """The kinds of AgentCore resource that carry the fact; empty for a role fact."""
        return tuple(d.kind for d in self.derivations if d.kind is not None)

    def derivation(self, kind: Kind | None) -> Derivation:
        """The derivation for a kind (None: an IAM role). Raises ``KeyError`` when none."""
        for item in self.derivations:
            if item.kind is kind:
                return item
        raise KeyError(f"{self.name} is not derived for {kind}")

    @property
    def definite_values(self) -> tuple[str, ...]:
        """Every definite value the fact can hold, as this table writes them."""
        if self.type is FactType.TRI_STATE:
            return (TRUE, FALSE)
        return self.values

    @property
    def stored_values(self) -> tuple[FactValue, ...]:
        """Every definite value as it is stored under ``_tc``: booleans for a tri-state fact."""
        return tuple(stored(value) for value in self.definite_values)


# ---------------------------------------------------------------------------
# Credentials by shape: the derivation of has_literal_secret_env
# ---------------------------------------------------------------------------
#
# The fact is about the value. A name that sounds like a secret proves nothing: the
# setup AWS recommends keeps the secret in Secrets Manager or in a credential provider
# and hands the agent its ARN, its name or its URL in variables called SECRET_ARN,
# API_KEY_SECRET_NAME or OAUTH_TOKEN_URL. So a value counts only when the value itself
# has the shape of a credential: a format a vendor documents for its keys and tokens,
# or opaque material under a name whose last word says that the value is the secret.


class CredentialShape(str, Enum):
    """Why a literal value is a credential by its shape."""

    PRIVATE_KEY = "private-key"
    """A PEM block that begins a private key."""
    JSON_WEB_TOKEN = "json-web-token"
    """Three base64url parts joined by dots, the first two of which begin ``eyJ``."""
    GITHUB_TOKEN = "github-token"
    """``ghp_``, ``gho_``, ``ghu_``, ``ghs_``, ``ghr_`` or ``github_pat_`` and a long body."""
    SLACK_TOKEN = "slack-token"
    """``xoxb-``, ``xoxp-``, ``xoxa-``, ``xoxr-`` or ``xoxs-`` and a long body."""
    STRIPE_LIVE_KEY = "stripe-live-key"
    """``sk_live_`` or ``rk_live_`` and a long body."""
    SK_PREFIXED_KEY = "sk-prefixed-key"
    """``sk-`` and a long opaque body, the form of OpenAI and Anthropic API keys."""
    GOOGLE_API_KEY = "google-api-key"
    """``AIza`` and 35 more characters."""
    URL_WITH_PASSWORD = "url-with-password"
    """A URL whose authority part holds ``user:password@``."""
    OPAQUE_UNDER_SECRET_NAME = "opaque-value-under-secret-name"
    """Opaque material in a variable whose name ends in a word for a secret."""


EnvValue = str | int | float | bool | None
"""The value of one environment variable as the input holds it: a literal, or None when
the input does not state it (a reference, a parameter, a dynamic reference, a value
computed at plan time)."""

MAX_ENV_VALUE_CHARS = 8192
"""How much of a value is looked at; what lies past it is not examined."""

MIN_OPAQUE_CHARS = 16
"""The least opaque material that counts as a credential under a secret-like name."""

MIN_OPAQUE_ENTROPY = 3.0
"""The least Shannon entropy, in bits per character, of such a value."""

_MAX_NAME_CHARS = 256
_MAX_URLS = 16
_MAX_AUTHORITY_CHARS = 512
_NAME_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_SECRET_NOUNS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
    }
)
_KEY_QUALIFIERS = frozenset(
    {
        "api",
        "secret",
        "access",
        "private",
        "auth",
        "signing",
        "encryption",
        "master",
        "client",
        "app",
        "application",
        "license",
        "licence",
        "service",
        "account",
        "session",
        "shared",
        "hmac",
        "webhook",
        "bearer",
        "admin",
    }
)
_VALUE_SUFFIXES = frozenset({"value", "string", "plaintext"})
_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_ALNUM_DASH = _ALNUM | {"-"}
_ALNUM_UNDERSCORE = _ALNUM | {"_"}
_BASE64URL = _ALNUM | {"-", "_"}
_WORD_RE = re.compile(r"[A-Za-z0-9_.\-]+")
_WORD_LIKE_RE = re.compile(r"[A-Za-z]+[0-9]{0,3}|[0-9]{1,4}")
_NAME_SEPARATORS_RE = re.compile(r"[-_.:,;=@/]")
_OPAQUE_SEPARATORS_RE = re.compile(r"[-_.:,;=@]")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_AWS_IDENTIFIER_RE = re.compile(
    r"(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}"
    r"|mrk-[0-9a-f]{32}"
    r"|[a-z]{1,10}-[0-9a-f]{8,17}"
)
_TEMPLATE_MARKS = ("${", "{{", "}}", "<", ">", "$(", "%(")
_PLACEHOLDER_MARK = "EXAMPLE"
_PLACEHOLDER_PASSWORDS = frozenset({"password", "passwd", "pass", "secret", "changeme"})
# prefix, the characters of the body, the least length of the body
_PREFIXED: tuple[tuple[CredentialShape, tuple[str, ...], frozenset[str], int], ...] = (
    (CredentialShape.GITHUB_TOKEN, ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), _ALNUM, 36),
    (CredentialShape.GITHUB_TOKEN, ("github_pat_",), _ALNUM_UNDERSCORE, 60),
    (
        CredentialShape.SLACK_TOKEN,
        ("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"),
        _ALNUM_DASH,
        20,
    ),
    (CredentialShape.STRIPE_LIVE_KEY, ("sk_live_", "rk_live_"), _ALNUM, 16),
    (CredentialShape.SK_PREFIXED_KEY, ("sk-",), _BASE64URL, 20),
    (CredentialShape.GOOGLE_API_KEY, ("AIza",), _BASE64URL, 35),
)


def names_a_secret(name: str) -> bool:
    """Whether the last word of a variable's name says that its value is a secret.

    The name is split into words at separators and at camel-case humps; trailing
    numbers and one trailing ``VALUE``, ``STRING`` or ``PLAINTEXT`` are set aside. True
    when the last word left is a word for a secret (``PASSWORD``, ``SECRET``,
    ``TOKEN``, ``APIKEY``, ``CREDENTIALS`` and their kin), or is ``KEY`` after a word
    that makes it one (``API_KEY``, ``SECRET_ACCESS_KEY``, ``PRIVATE_KEY``).

    A secret word anywhere else names something about a secret and not the secret:
    ``SECRET_ARN``, ``API_KEY_SECRET_NAME``, ``OAUTH_TOKEN_URL``, ``AUTH_MODE``,
    ``TOKEN_BUDGET`` and ``MAX_OUTPUT_TOKENS`` are all false, and so is every name
    with the word ``PUBLIC`` in it.
    """
    words = [word.lower() for word in _NAME_WORD_RE.findall(name[:_MAX_NAME_CHARS])]
    while words and words[-1].isdigit():
        words.pop()
    if len(words) > 1 and words[-1] in _VALUE_SUFFIXES:
        words.pop()
    if not words or "public" in words:
        return False
    if words[-1] in _SECRET_NOUNS:
        return True
    return words[-1] == "key" and len(words) > 1 and words[-2] in _KEY_QUALIFIERS


def _entropy(text: str) -> float:
    """The Shannon entropy of a text, in bits per character."""
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values())


def _word_like(piece: str) -> bool:
    return _WORD_LIKE_RE.fullmatch(piece) is not None


def is_opaque_material(value: str) -> bool:
    """Whether a value is opaque material: text that reads as a generated secret.

    True when all of this holds. The value has ``MIN_OPAQUE_CHARS`` to
    ``MAX_ENV_VALUE_CHARS`` printable ASCII characters, no white space, letters and
    digits both, and at least eight different characters. It is not an ARN, a URL, a
    template or a placeholder, a UUID, an AWS access key id or resource id, and does not
    hold the word EXAMPLE, which AWS writes into its sample keys. It is not a name or a
    path: cut at ``- _ . : , ; = @ /``, at least one piece is neither a word, a word
    with up to three digits behind it, nor a number of up to four digits. The pieces
    that are no such word (cut the same way, but keeping ``/``, which base64 uses) add
    up to ``MIN_OPAQUE_CHARS`` or more. And its entropy is at least
    ``MIN_OPAQUE_ENTROPY`` bits per character.

    So an identifier of a secret, a mode name and a number are never opaque material,
    and a short or a plain-word password is not either: this asks for the shape of a
    generated key, and does not guess from the name what a short word may be.
    """
    if not MIN_OPAQUE_CHARS <= len(value) <= MAX_ENV_VALUE_CHARS:
        return False
    if not value.isascii() or not value.isprintable() or " " in value:
        return False
    if not any(ch.isalpha() for ch in value) or not any(ch.isdigit() for ch in value):
        return False
    if len(set(value)) < 8:
        return False
    if value.lower().startswith("arn:") or "://" in value or _PLACEHOLDER_MARK in value:
        return False
    if any(mark in value for mark in _TEMPLATE_MARKS):
        return False
    if _UUID_RE.fullmatch(value) or _AWS_IDENTIFIER_RE.fullmatch(value):
        return False
    if all(_word_like(piece) for piece in _NAME_SEPARATORS_RE.split(value) if piece):
        return False
    opaque = sum(
        len(piece)
        for piece in _OPAQUE_SEPARATORS_RE.split(value)
        if piece and not _word_like(piece)
    )
    return opaque >= MIN_OPAQUE_CHARS and _entropy(value) >= MIN_OPAQUE_ENTROPY


def _is_placeholder(text: str) -> bool:
    return not text or _PLACEHOLDER_MARK in text or any(mark in text for mark in _TEMPLATE_MARKS)


def _url_password(text: str) -> bool:
    """Whether a URL in the text holds ``user:password@`` with a password that is one."""
    start = 0
    for _ in range(_MAX_URLS):
        at = text.find("://", start)
        if at < 0:
            return False
        start = at + 3
        authority = text[start : start + _MAX_AUTHORITY_CHARS]
        for stop in ("/", "?", "#", " ", '"', "'"):
            authority = authority.split(stop, 1)[0]
        userinfo, found, _host = authority.rpartition("@")
        if not found or ":" not in userinfo:
            continue
        password = userinfo.split(":", 1)[1]
        if _is_placeholder(password) or password.lower() in _PLACEHOLDER_PASSWORDS:
            continue
        if password.strip("*xX") != "":
            return True
    return False


def _prefixed(word: str) -> CredentialShape | None:
    for shape, prefixes, alphabet, least in _PREFIXED:
        for prefix in prefixes:
            if not word.startswith(prefix):
                continue
            body = word[len(prefix) :]
            if len(body) < least or not set(body) <= alphabet:
                continue
            if shape is CredentialShape.GOOGLE_API_KEY and len(body) != least:
                continue
            if shape is CredentialShape.SK_PREFIXED_KEY and all(
                _word_like(piece) for piece in re.split(r"[-_]", body) if piece
            ):
                continue  # sk-some-words-here is prose, not a key
            return shape
    return None


def _json_web_token(word: str) -> bool:
    parts = word.split(".")
    return (
        len(parts) == 3
        and parts[0].startswith("eyJ")
        and parts[1].startswith("eyJ")
        and all(len(part) >= 8 and set(part) <= _BASE64URL for part in parts)
    )


def credential_format(value: str) -> CredentialShape | None:
    """The documented key or token format a value holds, whatever its variable is called.

    None when it holds none. The value is searched, not matched as a whole, so a token
    inside ``Bearer ...`` or inside a URL counts. The work is linear in the length of
    the value, of which ``MAX_ENV_VALUE_CHARS`` characters are looked at.
    """
    text = value[:MAX_ENV_VALUE_CHARS]
    if _PLACEHOLDER_MARK in text:
        return None
    if "-----BEGIN" in text and "PRIVATE KEY-----" in text:
        return CredentialShape.PRIVATE_KEY
    for word in _WORD_RE.findall(text):
        if _json_web_token(word):
            return CredentialShape.JSON_WEB_TOKEN
        found = _prefixed(word)
        if found is not None:
            return found
    if _url_password(text):
        return CredentialShape.URL_WITH_PASSWORD
    return None


def credential_shape(name: str, value: str) -> CredentialShape | None:
    """Why the literal value of an environment variable is a credential; None when it is not.

    It is one when the value holds a documented key or token format
    (``credential_format``), or when the name ends in a word for a secret
    (``names_a_secret``) and the value is opaque material (``is_opaque_material``).
    Never for an ARN, a URL without a password, the name or the id of a secret, a
    mode, or a number, whatever the variable is called.
    """
    found = credential_format(value)
    if found is not None:
        return found
    if names_a_secret(name) and is_opaque_material(value):
        return CredentialShape.OPAQUE_UNDER_SECRET_NAME
    return None


def literal_secret_env(entries: Iterable[tuple[str, EnvValue]]) -> TriState:
    """The ``has_literal_secret_env`` fact of a map of environment variables that is set.

    ``entries`` are the name and the value of each variable; a value is None when the
    input does not state it. True when a literal is a credential by shape
    (``credential_shape``). Otherwise unknown when at least one value is not stated,
    because what a reference or a parameter resolves to is not in the input. False when
    every value is a literal and none is a credential; a literal number or boolean is
    never one. An empty map is false.

    Whether the map is set at all is the reading's business: absent is false, and a
    map that is given as a whole by a parameter, a condition or a computed value is
    unknown.
    """
    stated_in_full = True
    for name, value in entries:
        if value is None:
            stated_in_full = False
        elif isinstance(value, str) and credential_shape(name, value) is not None:
            return TriState.TRUE
    return TriState.FALSE if stated_in_full else TriState.UNKNOWN


# ---------------------------------------------------------------------------
# Helpers for writing the table
# ---------------------------------------------------------------------------


def _lower(*literals: str) -> tuple[tuple[str, str], ...]:
    return tuple((literal, literal.lower()) for literal in literals)


def _cfn(
    owner: Kind | str,
    path: str,
    *,
    values: tuple[tuple[str, str], ...] = (),
    present: str | None = None,
    absent: str | None = None,
) -> Reading:
    type_name = resource_type(owner).cloudformation if isinstance(owner, Kind) else owner
    return Reading(Dialect.CLOUDFORMATION, type_name, path, values, present, absent)


def _tf(
    owner: Kind | str,
    path: str,
    *,
    values: tuple[tuple[str, str], ...] = (),
    present: str | None = None,
    absent: str | None = None,
    computed: str | None = None,
) -> Reading:
    type_name = resource_type(owner).terraform if isinstance(owner, Kind) else owner
    return Reading(Dialect.TERRAFORM, type_name, path, values, present, absent, computed)


def _page(kind: Kind) -> tuple[str, ...]:
    return (resource_type(kind).terraform_documentation,)


def _pair(
    kind: Kind,
    cloudformation: str,
    terraform: str,
    rule: str,
    *,
    values: tuple[str, ...] = (),
    present: str | None = None,
    absent: str | None = None,
    computed: str | None = None,
) -> Derivation:
    """A derivation that reads one property, the same way in both dialects."""
    mapped = _lower(*values)
    return Derivation(
        kind=kind,
        readings=(
            _cfn(kind, cloudformation, values=mapped, present=present, absent=absent),
            _tf(kind, terraform, values=mapped, present=present, absent=absent, computed=computed),
        ),
        rule=rule,
        terraform_pages=_page(kind),
    )


def _is_set(kind: Kind, cloudformation: str, terraform: str) -> Derivation:
    return _pair(
        kind,
        cloudformation,
        terraform,
        "true when the property is set, false when the input shows it is not set; a Terraform "
        "value that is unknown until apply counts as set",
        present=TRUE,
        absent=FALSE,
        computed=TRUE,
    )


def _refers(kind: Kind, cloudformation: str, terraform: str, target: str) -> Derivation:
    return _pair(
        kind,
        cloudformation,
        terraform,
        f"the address of the {target} the property reads, when it reads exactly one resource "
        "of the same input: in CloudFormation a Ref, an Fn::GetAtt or an Fn::Sub of that "
        "resource, in Terraform the one resource the expression refers to; otherwise unknown",
    )


_REFERENCE_UNKNOWN = (
    "The property is not set, is a literal, comes from a parameter, an import or another "
    "stack, or reads none or several resources of the same input; under a condition "
    "(Fn::If), a branch that sets it is one of these or cannot be read. The resource it "
    "names, if any, is outside what the scan can see."
)
_REFERENCE_NOTE = (
    "A reference fact says which resource the property reads. How certain the reading is "
    "(a Terraform value computed at plan time is never proven equal to what it reads) stays "
    "with the references the parser resolved, and no rule conditions on a reference fact."
)

_JWT = "AuthorizerConfiguration.CustomJWTAuthorizer"
_JWT_TF = "authorizer_configuration.custom_jwt_authorizer"
_JWT_RULE = (
    "true when inbound_auth is custom_jwt and every property read here is absent; false when "
    "inbound_auth is definite and not custom_jwt, or at least one property read here holds "
    "an entry; unknown otherwise"
)


def _jwt(kind: Kind, cloudformation: tuple[str, ...]) -> Derivation:
    terraform = (
        "allowed_audience",
        "allowed_clients",
        "allowed_scopes",
        "custom_claim",
        "allowed_workload_configuration",
    )
    return Derivation(
        kind=kind,
        readings=(
            *(_cfn(kind, f"{_JWT}.{name}", present=FALSE) for name in cloudformation),
            *(_tf(kind, f"{_JWT_TF}.{name}", present=FALSE) for name in terraform),
        ),
        rule=_JWT_RULE,
        terraform_pages=_page(kind),
    )


def _inbound_auth_by_authorizer(kind: Kind) -> Derivation:
    return Derivation(
        kind=kind,
        readings=(
            _cfn(kind, _JWT, present="custom_jwt"),
            _cfn(kind, "AuthorizerConfiguration", absent="aws_iam"),
            _tf(kind, _JWT_TF, present="custom_jwt"),
            _tf(kind, "authorizer_configuration", absent="aws_iam"),
        ),
        rule=(
            "custom_jwt when the JWT authorizer is present; aws_iam when no authorizer "
            "configuration is set, because SigV4 is the inbound auth of a resource that "
            "configures none; unknown when an authorizer configuration is present without a "
            "JWT authorizer"
        ),
        terraform_pages=_page(kind),
    )


_TARGET_KINDS: tuple[tuple[str, str, str], ...] = (
    # fact value, CloudFormation path under TargetConfiguration, Terraform path
    ("mcp_lambda", "Mcp.Lambda", "mcp.lambda"),
    ("mcp_open_api_schema", "Mcp.OpenApiSchema", "mcp.open_api_schema"),
    ("mcp_smithy_model", "Mcp.SmithyModel", "mcp.smithy_model"),
    ("mcp_server", "Mcp.McpServer", "mcp.mcp_server"),
    ("mcp_api_gateway", "Mcp.ApiGateway", "mcp.api_gateway"),
    ("mcp_connector", "Mcp.Connector", "mcp.connector"),
    ("http_agentcore_runtime", "Http.AgentcoreRuntime", "http.agentcore_runtime"),
    ("http_passthrough", "Http.Passthrough", "http.passthrough"),
    ("http_connector", "Http.Connector", ""),
    ("inference_connector", "Inference.Connector", "inference.connector"),
    ("inference_provider", "Inference.Provider", "inference.provider"),
)
_CREDENTIAL_TYPES = (
    "GATEWAY_IAM_ROLE",
    "OAUTH",
    "API_KEY",
    "CALLER_IAM_CREDENTIALS",
    "JWT_PASSTHROUGH",
)

_ROLE_PAGES = tuple(
    terraform_documentation(page)
    for page in (
        "iam_role",
        "iam_role_policy",
        "iam_role_policy_attachment",
        "iam_policy",
        "iam_policy_attachment",
    )
)
_TRUST_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "AssumeRolePolicyDocument"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "assume_role_policy"),
)
_IDENTITY_POLICY_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "Policies.*.PolicyDocument"),
    _cfn("AWS::IAM::Policy", "PolicyDocument"),
    _cfn("AWS::IAM::Policy", "Roles.*"),
    _cfn("AWS::IAM::RolePolicy", "PolicyDocument"),
    _cfn("AWS::IAM::RolePolicy", "RoleName"),
    _cfn("AWS::IAM::ManagedPolicy", "PolicyDocument"),
    _cfn("AWS::IAM::ManagedPolicy", "Roles.*"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "inline_policy.*.policy"),
    _tf("aws_iam_role_policy", "policy"),
    _tf("aws_iam_role_policy", "role"),
    _tf("aws_iam_policy", "policy"),
)
_ATTACHMENT_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "ManagedPolicyArns.*"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "managed_policy_arns"),
    _tf("aws_iam_role_policy_attachment", "policy_arn"),
    _tf("aws_iam_role_policy_attachment", "role"),
    _tf("aws_iam_policy_attachment", "policy_arn"),
    _tf("aws_iam_policy_attachment", "roles"),
)
_ROLE_BINDING_RULE = (
    "An AgentCore resource names the role when its execution_role fact is the role's address."
)
_ALL_ROLES_RESOLVED = (
    "every AgentCore resource of the input that sets a role property has an execution_role "
    "fact that is not unknown"
)


def _role(readings: tuple[Reading, ...], rule: str) -> tuple[Derivation, ...]:
    return (Derivation(kind=None, readings=readings, rule=rule, terraform_pages=_ROLE_PAGES),)


def _kind_derivations() -> tuple[Derivation, ...]:
    listed = tuple(
        Derivation(
            kind=row.kind,
            readings=(),
            rule=(
                f"the resource type is {row.cloudformation} in CloudFormation or "
                f"{row.terraform} in Terraform"
            ),
            terraform_pages=(row.terraform_documentation,),
        )
        for row in RESOURCE_TYPES
    )
    other = Derivation(
        kind=Kind.OTHER,
        readings=(),
        rule=(
            f"any other resource type that starts with {CLOUDFORMATION_PREFIX} or with "
            f"{TERRAFORM_PREFIX}"
        ),
    )
    return (*listed, other)


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------

FACTS: tuple[DerivedFact, ...] = (
    DerivedFact(
        name=KIND_FACT,
        type=FactType.ENUM,
        values=tuple(kind.value for kind in Kind),
        meaning="What kind of AgentCore resource this is, whichever dialect declares it.",
        derivations=_kind_derivations(),
        unknown="Never unknown: the kind follows from the resource type alone.",
        facts=(
            "cfn.agentcore.security-types",
            "cfn.agentcore.type-count",
            "tf.agentcore.resources",
        ),
    ),
    DerivedFact(
        name="inbound_auth",
        type=FactType.ENUM,
        values=("aws_iam", "custom_jwt", "none", "authenticate_only"),
        meaning="How the resource authenticates the callers that invoke it.",
        derivations=(
            _pair(
                Kind.GATEWAY,
                "AuthorizerType",
                "authorizer_type",
                "the authorizer type, in lower case",
                values=("CUSTOM_JWT", "AWS_IAM", "NONE", "AUTHENTICATE_ONLY"),
            ),
            _inbound_auth_by_authorizer(Kind.RUNTIME),
            _inbound_auth_by_authorizer(Kind.HARNESS),
        ),
        unknown=(
            "The authorizer is given by a parameter, a condition or a value computed at plan "
            "time, or it is of a type the vendored schema does not list."
        ),
        facts=(
            "cfn.gateway.authorizer-type",
            "cfn.runtime.inbound-auth-shape",
            "tf.gateway.arguments",
            "tf.runtime.arguments",
            "aws.gateway.none-unauthenticated",
            "aws.gateway.authenticate-only",
            "research.beyondtrust.jwt-runtime-not-reachable",
        ),
        pages=(
            Page(
                f"{_DEVGUIDE}runtime-oauth.html",
                "IAM SigV4 is the default inbound auth of a runtime and needs no configuration; "
                "a runtime supports SigV4 or JWT, never both.",
            ),
        ),
    ),
    DerivedFact(
        name="jwt_issuer_only",
        type=FactType.TRI_STATE,
        meaning=(
            "The JWT authorizer names no audience, client, scope, custom claim or workload it "
            "accepts, so every token the issuer signs passes."
        ),
        derivations=(
            _jwt(
                Kind.GATEWAY, ("AllowedAudience", "AllowedClients", "AllowedScopes", "CustomClaims")
            ),
            _jwt(
                Kind.RUNTIME,
                (
                    "AllowedAudience",
                    "AllowedClients",
                    "AllowedScopes",
                    "CustomClaims",
                    "AllowedWorkloadConfiguration",
                ),
            ),
            _jwt(
                Kind.HARNESS, ("AllowedAudience", "AllowedClients", "AllowedScopes", "CustomClaims")
            ),
        ),
        unknown=(
            "inbound_auth is unknown, or a restriction is given by a parameter, a condition or "
            "a value computed at plan time, so it may or may not hold an entry."
        ),
        facts=(
            "cfn.jwt-authorizer.properties",
            "cfn.runtime.inbound-auth-shape",
            "aws.jwt.claims-checked-if-configured",
        ),
        pages=(
            Page(
                f"{_DEVGUIDE}runtime-oauth.html",
                "allowedClients is matched against the client_id claim and allowedAudience "
                "against the aud claim; the discovery URL fixes the issuer.",
            ),
            Page(
                f"{_CONTROL_API}API_CustomJWTAuthorizerConfiguration.html",
                "Only discoveryUrl is required; allowedAudience, allowedClients, allowedScopes "
                "and customClaims are optional.",
            ),
        ),
    ),
    DerivedFact(
        name="network_mode",
        type=FactType.ENUM,
        values=("public", "sandbox", "vpc"),
        meaning="The network the resource's microVM is attached to.",
        derivations=(
            _pair(
                Kind.RUNTIME,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
            _pair(
                Kind.HARNESS,
                "Environment.AgentCoreRuntimeEnvironment.NetworkConfiguration.NetworkMode",
                "environment.agentcore_runtime_environment.network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
            _pair(
                Kind.CODE_INTERPRETER,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "SANDBOX", "VPC"),
            ),
            _pair(
                Kind.BROWSER,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
        ),
        unknown=(
            "The mode is not set, is given by a parameter or a condition, or is one the "
            "vendored schema does not list. A CloudFormation runtime or harness may leave the "
            "network configuration out, and no source read says which mode it then gets."
        ),
        facts=(
            "cfn.runtime.network-mode",
            "cfn.harness.shape",
            "cfn.code-interpreter.network-mode",
            "cfn.browser.schema",
            "tf.runtime.arguments",
            "tf.interpreter-and-browser.arguments",
        ),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateAgentRuntime.html",
                "networkConfiguration is not required and the page states no default.",
            ),
        ),
    ),
    DerivedFact(
        name="has_literal_secret_env",
        type=FactType.TRI_STATE,
        meaning=(
            "An environment variable of the resource holds, as a literal in the input, a "
            "value that is a credential by its shape."
        ),
        derivations=tuple(
            _pair(
                kind,
                "EnvironmentVariables",
                "environment_variables",
                "false when the map is absent. When it is set, the answer of "
                "threatcode.agentcore.tc_facts.literal_secret_env for its entries: true "
                "when a literal value is a credential by shape (credential_shape: a "
                "documented key or token format, or opaque material under a name that "
                "ends in a word for a secret), never because of the name alone; unknown "
                "when no literal is one and at least one value is not a literal (a "
                "reference, a parameter, a CloudFormation dynamic reference such as "
                "{{resolve:...}}, a Terraform value computed at plan time); false when "
                "every value is a literal and none is a credential. The harness of "
                "provider 6.73.0 computes the map when the configuration leaves it out, "
                "so an unset Terraform harness map is unknown",
                absent=FALSE,
            )
            for kind in (Kind.RUNTIME, Kind.HARNESS)
        ),
        unknown=(
            "The map as a whole is given by a parameter, a condition or a computed value, or "
            "no literal in it is a credential and at least one value is not a literal."
        ),
        facts=("cfn.environment-variables", "tf.runtime.arguments"),
    ),
    DerivedFact(
        name="execution_role",
        type=FactType.REFERENCE,
        meaning=(
            "The IAM role of the same input that the resource runs as, named where its role "
            "property is set: on a code interpreter and on a browser that property is optional "
            "and the fact must be read together with has_execution_role, which says whether it "
            "is set, and on a memory it is optional and no fact says whether it is set."
        ),
        derivations=(
            _refers(Kind.RUNTIME, "RoleArn", "role_arn", "IAM role"),
            _refers(Kind.HARNESS, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.GATEWAY, "RoleArn", "role_arn", "IAM role"),
            _refers(Kind.CODE_INTERPRETER, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.BROWSER, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.MEMORY, "MemoryExecutionRoleArn", "memory_execution_role_arn", "IAM role"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=(
            "cfn.execution-role-properties",
            "tf.runtime.arguments",
            "tf.gateway.arguments",
            "tf.interpreter-and-browser.arguments",
        ),
    ),
    DerivedFact(
        name="has_execution_role",
        type=FactType.TRI_STATE,
        meaning="An execution role is attached to the code interpreter or the browser.",
        derivations=(
            _is_set(Kind.CODE_INTERPRETER, "ExecutionRoleArn", "execution_role_arn"),
            _is_set(Kind.BROWSER, "ExecutionRoleArn", "execution_role_arn"),
        ),
        unknown=(
            "Whether a role is set depends on a CloudFormation condition, or the properties "
            "could not be read. A Terraform reference that is computed at plan time counts "
            "as a role that is attached."
        ),
        facts=(
            "cfn.execution-role-properties",
            "research.beyondtrust.role-optional",
            "tf.interpreter-and-browser.arguments",
        ),
    ),
    DerivedFact(
        name="policy_engine_mode",
        type=FactType.ENUM,
        values=("enforce", "log_only", "none"),
        meaning="What the gateway's policy engine does with its decisions, or that it has none.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY,
                readings=(
                    _cfn(
                        Kind.GATEWAY,
                        "PolicyEngineConfiguration.Mode",
                        values=_lower("ENFORCE", "LOG_ONLY"),
                    ),
                    _cfn(Kind.GATEWAY, "PolicyEngineConfiguration", absent="none"),
                    _tf(
                        Kind.GATEWAY,
                        "policy_engine_configuration.mode",
                        values=_lower("ENFORCE", "LOG_ONLY"),
                    ),
                    _tf(Kind.GATEWAY, "policy_engine_configuration", absent="none"),
                ),
                rule=(
                    "the mode, in lower case, when a policy engine configuration is set; none "
                    "when the gateway sets no policy engine configuration"
                ),
                terraform_pages=_page(Kind.GATEWAY),
            ),
        ),
        unknown=(
            "The configuration or its mode is given by a parameter, a condition or a computed "
            "value, or the mode is one the vendored schema does not list."
        ),
        facts=("cfn.gateway.policy-engine-mode", "tf.gateway.arguments", "aws.policy.log-only"),
    ),
    DerivedFact(
        name="policy_engine",
        type=FactType.REFERENCE,
        meaning=(
            "The policy engine of the same input that the gateway uses or the policy is in, "
            "named where the property is set: the policy engine configuration of a gateway is "
            "optional, and on a gateway the fact must be read together with "
            "policy_engine_mode, which says whether it is set (none when it is not)."
        ),
        derivations=(
            _refers(
                Kind.GATEWAY,
                "PolicyEngineConfiguration.Arn",
                "policy_engine_configuration.arn",
                "policy engine",
            ),
            _refers(Kind.POLICY, "PolicyEngineId", "policy_engine_id", "policy engine"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.gateway.policy-engine-mode", "cfn.policy.definition", "tf.gateway.arguments"),
    ),
    DerivedFact(
        name="debug_exceptions",
        type=FactType.TRI_STATE,
        meaning="The gateway returns granular exception messages to its callers.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY,
                readings=(
                    _cfn(Kind.GATEWAY, "ExceptionLevel", values=(("DEBUG", TRUE),), absent=FALSE),
                    _tf(Kind.GATEWAY, "exception_level", values=(("DEBUG", TRUE),), absent=FALSE),
                ),
                rule="true when the exception level is DEBUG; false when it is not set",
                terraform_pages=_page(Kind.GATEWAY),
            ),
        ),
        unknown=(
            "The level is given by a parameter or a condition, or is a value the vendored "
            "schema does not list."
        ),
        facts=(
            "cfn.gateway.exception-level",
            "tf.gateway.arguments",
            "aws.gateway.exception-level-debug",
        ),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateGateway.html",
                "With exceptionLevel DEBUG granular exception messages are returned; when it "
                "is omitted the end user gets a generic error message.",
            ),
        ),
    ),
    DerivedFact(
        name="uses_customer_managed_key",
        type=FactType.TRI_STATE,
        meaning=(
            "The resource names a KMS key of the account for encryption at rest instead of "
            "leaving it to a key the service manages."
        ),
        derivations=(
            _is_set(Kind.GATEWAY, "KmsKeyArn", "kms_key_arn"),
            _is_set(Kind.MEMORY, "EncryptionKeyArn", "encryption_key_arn"),
            _is_set(Kind.POLICY_ENGINE, "EncryptionKeyArn", "encryption_key_arn"),
        ),
        unknown=(
            "Whether a key is set depends on a CloudFormation condition, or the properties "
            "could not be read. A key ARN does not show whether the key is customer managed "
            "or AWS managed; true says that a key was named."
        ),
        facts=(
            "cfn.encryption-key-properties",
            "tf.gateway.arguments",
            "tf.memory-and-engine.encryption",
            "aws.gateway.default-service-key",
            "aws.memory.default-service-key",
        ),
        pages=(
            Page(
                f"{_DEVGUIDE}gateway-encryption.html",
                "Without a customer managed key a gateway encrypts data at rest with a "
                "service-managed key.",
            ),
            Page(
                f"{_DEVGUIDE}storage-encryption.html",
                "A memory is encrypted with a service managed key when no customer managed "
                "key is given.",
            ),
        ),
    ),
    DerivedFact(
        name="target_kind",
        type=FactType.ENUM,
        values=tuple(value for value, _, _ in _TARGET_KINDS),
        meaning="What the gateway target forwards requests to.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY_TARGET,
                readings=(
                    *(
                        _cfn(Kind.GATEWAY_TARGET, f"TargetConfiguration.{path}", present=value)
                        for value, path, _ in _TARGET_KINDS
                    ),
                    *(
                        _tf(Kind.GATEWAY_TARGET, f"target_configuration.{path}", present=value)
                        for value, _, path in _TARGET_KINDS
                        if path
                    ),
                ),
                rule=(
                    "the value of the one member that is present under the target "
                    "configuration; unknown when none or more than one is present"
                ),
                terraform_pages=_page(Kind.GATEWAY_TARGET),
            ),
        ),
        unknown=(
            "The target configuration is given by a parameter or a condition, or holds a "
            "member the vendored schema does not list."
        ),
        facts=(
            "cfn.gateway-target.mcp-kinds",
            "cfn.gateway-target.http-and-inference-kinds",
            "tf.gateway-target.target-kinds",
        ),
    ),
    DerivedFact(
        name="credential_provider_type",
        type=FactType.ENUM,
        values=(*(literal.lower() for literal in _CREDENTIAL_TYPES), "none"),
        meaning="How the gateway authenticates to the target, or that nothing is configured.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY_TARGET,
                readings=(
                    _cfn(
                        Kind.GATEWAY_TARGET,
                        "CredentialProviderConfigurations.*.CredentialProviderType",
                        values=_lower(*_CREDENTIAL_TYPES),
                    ),
                    _cfn(Kind.GATEWAY_TARGET, "CredentialProviderConfigurations", absent="none"),
                    *(
                        _tf(
                            Kind.GATEWAY_TARGET,
                            f"credential_provider_configuration.{literal.lower()}",
                            present=literal.lower(),
                        )
                        for literal in _CREDENTIAL_TYPES
                    ),
                    _tf(Kind.GATEWAY_TARGET, "credential_provider_configuration", absent="none"),
                ),
                rule=(
                    "CloudFormation: the type of the one entry of the list, in lower case. "
                    "Terraform: the name of the one block present in the configuration. none "
                    "when no configuration is set; unknown when several entries or blocks of "
                    "different types are present"
                ),
                terraform_pages=_page(Kind.GATEWAY_TARGET),
            ),
        ),
        unknown=(
            "The configuration is given by a parameter or a condition, or names a type the "
            "vendored schema does not list."
        ),
        facts=(
            "cfn.gateway-target.credential-provider-type",
            "tf.gateway-target.credential-blocks",
        ),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateGatewayTarget.html",
                "credentialProviderConfigurations holds a fixed number of 1 item.",
            ),
        ),
    ),
    DerivedFact(
        name="gateway",
        type=FactType.REFERENCE,
        meaning=(
            "The gateway of the same input that the target belongs to, named where "
            "GatewayIdentifier is set: the vendored CloudFormation schema lists that property "
            "as optional, and no fact says whether it is set."
        ),
        derivations=(
            _refers(Kind.GATEWAY_TARGET, "GatewayIdentifier", "gateway_identifier", "gateway"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.ref.gateway", "cfn.ref.gateway-target", "tf.gateway-target.target-kinds"),
    ),
    DerivedFact(
        name="lambda_function",
        type=FactType.REFERENCE,
        meaning=(
            "The Lambda function of the same input that an mcp_lambda target invokes, named "
            "where the target configuration sets its Lambda member: only one member of the "
            "target configuration can be set, so the fact must be read together with "
            "target_kind, which says which one is (a condition that chooses the whole "
            "configuration can leave this fact and runtime both definite on a target whose "
            "target_kind is unknown)."
        ),
        derivations=(
            _refers(
                Kind.GATEWAY_TARGET,
                "TargetConfiguration.Mcp.Lambda.LambdaArn",
                "target_configuration.mcp.lambda.lambda_arn",
                "Lambda function",
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.gateway-target.mcp-kinds", "tf.gateway-target.target-kinds"),
    ),
    DerivedFact(
        name="runtime",
        type=FactType.REFERENCE,
        meaning=(
            "The runtime of the same input that the endpoint belongs to or that an "
            "http_agentcore_runtime target forwards to; on a target it is named where the "
            "target configuration sets its AgentcoreRuntime member, and as only one member of "
            "the target configuration can be set, it must be read together with target_kind, "
            "which says which one is."
        ),
        derivations=(
            _refers(Kind.RUNTIME_ENDPOINT, "AgentRuntimeId", "agent_runtime_id", "runtime"),
            _refers(
                Kind.GATEWAY_TARGET,
                "TargetConfiguration.Http.AgentcoreRuntime.Arn",
                "target_configuration.http.agentcore_runtime.arn",
                "runtime",
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=(
            "cfn.gateway-target.http-and-inference-kinds",
            "cfn.getatt.agentcore",
            "tf.gateway-target.target-kinds",
        ),
        either=("cfn.ref.runtime-value",),
    ),
    DerivedFact(
        name="enforcement_mode",
        type=FactType.ENUM,
        values=("active", "log_only"),
        meaning="Whether the policy is enforced or only evaluated and logged.",
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(
                        Kind.POLICY,
                        "EnforcementMode",
                        values=_lower("ACTIVE", "LOG_ONLY"),
                        absent="active",
                    ),
                ),
                rule=(
                    "CloudFormation: the mode, in lower case; active when it is not set, which "
                    "is the default of the schema. Terraform: always unknown"
                ),
                terraform_pages=_page(Kind.POLICY),
                terraform_gap=(
                    f"aws_bedrockagentcore_policy has no enforcement_mode argument in provider "
                    f"{TERRAFORM_PROVIDER_VERSION} (fact tf.policy.no-enforcement-mode), so the "
                    "mode of a Terraform policy is unknown, not active."
                ),
            ),
        ),
        unknown=(
            "The policy is declared in Terraform, or the mode is given by a parameter or a "
            "condition, or is one the vendored schema does not list."
        ),
        facts=(
            "cfn.policy.enforcement-mode",
            "tf.policy.no-enforcement-mode",
            "aws.policy.policy-enforcement-mode",
        ),
    ),
    DerivedFact(
        name="ignores_validation_findings",
        type=FactType.TRI_STATE,
        meaning="The policy is created even when the Cedar analyzer reports findings for it.",
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(
                        Kind.POLICY,
                        "ValidationMode",
                        values=(("IGNORE_ALL_FINDINGS", TRUE), ("FAIL_ON_ANY_FINDINGS", FALSE)),
                        absent=FALSE,
                    ),
                    _tf(
                        Kind.POLICY,
                        "validation_mode",
                        values=(("IGNORE_ALL_FINDINGS", TRUE), ("FAIL_ON_ANY_FINDINGS", FALSE)),
                        absent=FALSE,
                    ),
                ),
                rule=(
                    "true for IGNORE_ALL_FINDINGS; false for FAIL_ON_ANY_FINDINGS and when the "
                    "mode is not set, because FAIL_ON_ANY_FINDINGS is the default"
                ),
                terraform_pages=_page(Kind.POLICY),
            ),
        ),
        unknown=(
            "The mode is given by a parameter or a condition, or is one the vendored schema "
            "does not list."
        ),
        facts=("cfn.policy.validation-mode", "aws.policy.validation-default"),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreatePolicy.html",
                "validationMode defaults to FAIL_ON_ANY_FINDINGS; IGNORE_ALL_FINDINGS creates "
                "the policy even when the analyzer detects validation issues.",
            ),
        ),
    ),
    DerivedFact(
        name="permits_everything",
        type=FactType.TRI_STATE,
        meaning=(
            "The policy holds a permit that constrains neither the principal nor the action "
            "and has no condition, and no forbid of it takes back every call that permit "
            "allows."
        ),
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(Kind.POLICY, "Definition.Cedar.Statement"),
                    _cfn(Kind.POLICY, "Definition.Policy.Statement"),
                    _tf(Kind.POLICY, "definition.cedar.statement"),
                ),
                rule=(
                    "Read the statement text of whichever definition is set. Drop // comments "
                    "outside string literals, split the text into policies at each ; outside "
                    "strings, parentheses and braces, and drop @annotations in front of a "
                    "policy. A policy is recognized when it is permit or forbid, followed by a "
                    "parenthesized scope that the Cedar scope grammar allows "
                    "(docs.cedarpolicy.com/policies/syntax-grammar.html), followed by any "
                    "number of when { } and unless { } clauses that each hold something, and "
                    "nothing else. The scope is principal, action and resource in that order, "
                    "separated by commas, each the word alone, == Entity or in Entity, "
                    "principal and resource also is Path with or without in Entity, and "
                    "action also in [Entity, ...]; an identifier is no reserved word, and a "
                    "string holds only the escapes of the grammar (\\n \\r \\t \\0 \\\\ \\' "
                    '\\" \\xHH of an ASCII character, \\u{...} of a Unicode scalar value). '
                    "A scope that holds a template slot (?principal, ?resource) is not "
                    "recognized, nor is a policy with white space other than ASCII. Parts are "
                    "compared by their tokens, white space and comments dropped and string "
                    "escapes decoded, not by their text. A policy whose principal and action "
                    "are the words alone opens everything; the resource part may be "
                    "constrained. A forbid that opens everything takes back a permit that "
                    "does when its resource part is resource alone or the same tokens as the "
                    "permit's; it takes nothing of the permit back when the permit's resource "
                    "part is resource alone and its own is not, or when the two share no "
                    "entity for certain: both tell an entity type (== by its entity, is by its "
                    "path) and the types differ, or both are == of entities with different "
                    "ids; otherwise it may take the permit back, which the entities and their "
                    'hierarchy decide (resource in G::"a" holds G::"a"). A forbid that names '
                    "a narrower principal or action takes nothing of the permit back. true "
                    "when every policy is recognized and a permit that opens everything and "
                    "has no clause is left that no forbid takes back or may take back: it "
                    "allows every call no other forbid names. false when every policy is "
                    "recognized and every permit that opens everything is taken back by a "
                    "forbid with no clause, or there is none. unknown otherwise: a permit that "
                    "opens everything is left only under a clause, which is not evaluated "
                    "(when { true }), or beside a forbid that may take it back, under a clause "
                    "or on a resource that may hold the permit's; or the statement holds "
                    "anything this grammar does not recognize, as a Definition.Policy "
                    "statement may, which is Dogwood, a superset of Cedar, and is read the "
                    "same way"
                ),
                terraform_pages=_page(Kind.POLICY),
            ),
        ),
        unknown=(
            "The statement is given by a parameter or a computed value, is not set, or holds "
            "text the recognizer does not know, or its only permits that open everything have "
            "a when or unless clause, which is not evaluated, or stand beside a forbid that "
            "may take them back: one under a clause, or one on a resource that may hold "
            "theirs."
        ),
        facts=("cfn.policy.definition", "aws.policy.default-deny"),
        pages=(
            Page(
                f"{_CONTROL_API}API_PolicyDefinition.html",
                "A definition is a union of cedar and policy; policy holds a Dogwood statement.",
            ),
            Page(
                f"{_DEVGUIDE}policy-core-concepts.html",
                "Every valid Cedar policy is a valid Dogwood policy; analysis flags policies "
                "that always allow because no condition restricts access.",
            ),
        ),
    ),
    DerivedFact(
        name="attached_to",
        type=FactType.REFERENCE,
        meaning="The resource of the same input that the resource policy is attached to.",
        derivations=(
            _refers(
                Kind.RESOURCE_POLICY, "ResourceArn", "resource_arn", "runtime, gateway or memory"
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.resource-policy.shape", "aws.resource-policy.supported-resources"),
        either=("cfn.ref.runtime-value",),
    ),
    DerivedFact(
        name="attached_to_inbound_auth",
        type=FactType.ENUM,
        values=("aws_iam", "custom_jwt", "none", "authenticate_only"),
        meaning="The inbound auth of the resource the resource policy is attached to.",
        derivations=(
            Derivation(
                kind=Kind.RESOURCE_POLICY,
                readings=(),
                rule=(
                    "the inbound_auth fact of the resource that attached_to names when that is "
                    "a runtime or a gateway; the inbound_auth fact of the runtime that the "
                    "runtime fact of a runtime endpoint names; aws_iam when it is a memory, "
                    "because a memory has no authorizer property and so no inbound auth but "
                    "SigV4; unknown when attached_to is unknown or names any other resource"
                ),
                terraform_pages=_page(Kind.RESOURCE_POLICY),
            ),
        ),
        unknown=(
            "The policy is attached to a resource outside the input, or to one whose inbound "
            "auth is itself unknown."
        ),
        facts=(
            "aws.resource-policy.supported-resources",
            "aws.resource-policy.oauth-wildcard-principal",
            "cfn.resource-policy.shape",
        ),
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="allows_any_principal",
        type=FactType.TRI_STATE,
        meaning="The resource policy allows every principal, with no condition at all.",
        derivations=(
            _pair(
                Kind.RESOURCE_POLICY,
                "Policy",
                "policy",
                "Parse the document as an IAM policy. true when an Allow statement has the "
                'principal "*" or an AWS principal "*" and no Condition element; false when '
                "the document parses and no Allow statement has a wildcard principal; unknown "
                "when the only Allow statements with a wildcard principal carry a Condition, "
                "because whether a condition narrows the caller is not judged here",
            ),
        ),
        unknown=(
            "The document is given by a parameter or a computed value, does not parse, or "
            "allows a wildcard principal only under a condition."
        ),
        facts=("cfn.resource-policy.shape", "aws.resource-policy.oauth-wildcard-principal"),
    ),
    # ----- IAM roles -----
    DerivedFact(
        name="is_agentcore_execution_role",
        type=FactType.TRI_STATE,
        meaning=(
            "An AgentCore resource runs as this role, or the role trusts the AgentCore service."
        ),
        derivations=_role(
            _TRUST_READINGS,
            f"true when an AgentCore resource names the role, or the trust policy has an Allow "
            f"statement whose service principal is {AGENTCORE_SERVICE_PRINCIPAL}. false when "
            f"the trust policy is readable and has no such statement, no AgentCore resource "
            f"names the role, and {_ALL_ROLES_RESOLVED}. {_ROLE_BINDING_RULE}",
        ),
        unknown=(
            "The trust policy cannot be read, or an AgentCore resource of the input sets a "
            "role that could not be resolved and may be this one."
        ),
        facts=(
            "cfn.execution-role-properties",
            "aws.execution-role.trust-policy",
            "research.beyondtrust.agentcore-service-principal",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="trust_has_source_condition",
        type=FactType.TRI_STATE,
        meaning=(
            "Every statement that lets the AgentCore service assume the role carries a "
            "condition that pins the source account or the source ARN."
        ),
        derivations=_role(
            _TRUST_READINGS,
            f"Take the Allow statements of the trust policy that let the AgentCore service "
            f"({AGENTCORE_SERVICE_PRINCIPAL}) assume the role, as threatcode.iam.trust answers "
            "for that service. true when each has a Condition clause that pins "
            "aws:SourceAccount or aws:SourceArn (ConditionClause.restricts): its operator is "
            "StringEquals, StringEqualsIgnoreCase, StringLike, ArnEquals or ArnLike, not in "
            "an IfExists or ForAllValues form, which hold when the key is absent, and every "
            "one of its values limits the key to chosen text: any text under an equality "
            "operator, and under a pattern operator text with no wildcard or an ARN pattern "
            "with no wildcard before its fifth colon, the one that ends the account field. "
            "false when one of them has no clause that "
            "pins either key and its conditions were all read; unknown when a clause may "
            "pin and that cannot be told (a value that may be a policy variable or a "
            "wildcard), or when no statement lets the service in. Worked out for each way "
            "the conditions of the template (Fn::If) inside the trust policy can fall, up "
            "to 64 (RolePolicy.alternatives): true or false only when every way gives that "
            "answer, so a way in which the service is not let in makes it unknown; beyond "
            "64 ways it is read on the one policy over them. A pattern on aws:SourceArn "
            "counts when it fixes the account: the value AWS documents for aws:SourceArn "
            "ends in a wildcard, so true says that the account is pinned, not that one "
            "resource is",
        ),
        unknown=(
            "The trust policy cannot be read, it does not let the AgentCore service in, a "
            "clause may pin the source and that cannot be told, the ways the conditions of "
            "the template can fall do not agree, or the evaluator met one of its limits."
        ),
        facts=("aws.execution-role.trust-policy",),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="grants_all_agentcore_actions",
        type=FactType.TRI_STATE,
        meaning=(
            "A policy written in the input gives the role every bedrock-agentcore action on "
            "every resource in one statement."
        ),
        derivations=_role(
            (*_IDENTITY_POLICY_READINGS, *_ATTACHMENT_READINGS),
            "Take the identity policies of the role that the input itself holds: its inline "
            "policies, the policy resources that name the role, and the customer managed "
            "policies of the input that are attached to it. true when one has an Allow "
            "statement with no Condition whose Action (not NotAction) holds * or "
            "bedrock-agentcore:* and whose Resource (not NotResource) holds * or a pattern "
            "that covers arn:aws:bedrock-agentcore:*:*:*. false when every one of these "
            "policies is readable and none has such a statement. AWS managed policies are "
            "not read here; attaches_full_access_policy is about them",
        ),
        unknown="A policy of the role cannot be read, and no readable one has such a statement.",
        facts=(
            "iam.agentcore.service-prefix",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="allows_user_id_token",
        type=FactType.TRI_STATE,
        meaning=(
            "The role is allowed bedrock-agentcore:GetWorkloadAccessTokenForUserId, which "
            "issues a workload token for a user id the caller supplies."
        ),
        derivations=_role(
            (*_IDENTITY_POLICY_READINGS, *_ATTACHMENT_READINGS),
            "Ask the IAM evaluator what the role's identity policies, AWS managed ones "
            "included, grant for the action. true when a grant is definite on some resource; "
            "false when nothing may allow it; unknown when it is allowed only conditionally "
            "or a policy cannot be read",
        ),
        unknown=(
            "The action is allowed only under a condition, under a permissions boundary or "
            "beside a Deny that may apply, or a policy of the role cannot be read."
        ),
        facts=(
            "aws.execution-role.user-id-token",
            "iam.agentcore.workload-tokens",
            "aws.execution-role.documented",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="attaches_full_access_policy",
        type=FactType.TRI_STATE,
        meaning=(
            "The role attaches an AWS managed policy that allows every bedrock-agentcore "
            "action on every AgentCore resource."
        ),
        derivations=_role(
            _ATTACHMENT_READINGS,
            "true when a managed policy ARN attached to the role is that of "
            f"{', '.join(FULL_ACCESS_MANAGED_POLICIES[:-1])} or {FULL_ACCESS_MANAGED_POLICIES[-1]} "
            "(model.FULL_ACCESS_MANAGED_POLICIES) under the account aws; false when every "
            "attached ARN is known text and none is; unknown otherwise",
        ),
        unknown="A managed policy ARN of the role is given by a parameter or a computed value.",
        facts=("aws.managed.full-access",),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="shared_by_agentcore_resources",
        type=FactType.TRI_STATE,
        meaning="Two or more AgentCore resources run as this one role.",
        derivations=_role(
            (),
            f"true when two or more AgentCore resources name the role. false when at most one "
            f"does and {_ALL_ROLES_RESOLVED}. {_ROLE_BINDING_RULE} Every instance of a count "
            "or for_each resource is a resource of its own",
        ),
        unknown=(
            "At most one AgentCore resource is known to name the role, and another sets a "
            "role that could not be resolved and may be this one."
        ),
        facts=(
            "cfn.execution-role-properties",
            "research.beyondtrust.agentcore-service-principal",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
)
"""The facts of the typed model: every fact a class of ``threatcode.agentcore.model`` has a
field for, and ``kind``. ``facts_of_kind`` and ``role_facts`` read this table."""

_POLICY_DOCUMENT_READINGS = tuple(
    reading
    for reading in _IDENTITY_POLICY_READINGS
    if reading.path.lower().endswith(("policydocument", "policy"))
)

OTHER_FACTS: tuple[DerivedFact, ...] = (
    DerivedFact(
        name="grants_all_actions",
        type=FactType.TRI_STATE,
        meaning=(
            "An identity policy document the resource itself holds allows every action: "
            "one of its Allow statements lists the action *."
        ),
        derivations=_role(
            _POLICY_DOCUMENT_READINGS,
            "Worked out for each document the resource itself holds in each way the "
            "conditions of the template (Fn::If) inside it can fall, up to 64 "
            "(RolePolicy.alternatives). true when, for one such document, every way has an "
            "Allow statement that lists the action *, in string or list form, alone or "
            "beside other actions; the fact is about the actions, and the Resource and "
            "Condition of that statement play no part. false when every such document was "
            "read in full and no way of any of them has such a statement; an Allow with "
            "NotAction * allows nothing and leaves it false. Beyond 64 ways a document is "
            "read as one policy over them, on which only a statement that no condition of "
            "the template touches can make the fact true. Written on the resource where the "
            "statement lives: a policy resource, and a role for its inline policies",
        ),
        unknown=(
            "A document the resource holds is opaque or was not read in full, an action of "
            "an Allow statement is not known and may be *, the wildcard is there in some "
            "ways the conditions of the template can fall and not in others, an Allow "
            "statement names its actions by NotAction, which is every action but the listed "
            "ones and is not judged, or the evaluator met one of its limits."
        ),
        facts=(),
        carrier=Carrier.IAM_POLICY_HOLDER,
        deriver=Deriver.GRAPH,
        defined_in="threatcode.iam.roles.ALL_ACTIONS_FACT",
    ),
    DerivedFact(
        name="trust_allows_anyone",
        type=FactType.TRI_STATE,
        meaning=(
            "The trust policy of the role lets anyone assume it, by one of the three "
            "actions that assume a role, whatever the request."
        ),
        derivations=_role(
            _TRUST_READINGS,
            "Asked once for each of sts:AssumeRole, sts:AssumeRoleWithWebIdentity and "
            "sts:AssumeRoleWithSAML, of a caller that is nobody in particular. true when "
            "for one of them an Allow statement without a Condition names everyone: the "
            'principal * or {"AWS": "*"} for each of the three, and {"Federated": "*"} for '
            'the two federated actions; {"Service": "*"} lets nobody in, since IAM takes no '
            "such service principal. An Allow statement written with NotAction counts in the "
            "same way for each of the three actions that its list does not name or cover "
            "(NotAction sts:AssumeRoleWithSAML leaves sts:AssumeRole open); one whose list "
            "covers all three, such as NotAction sts:*, lets nobody in. false when the trust "
            "policy was read and no statement lets anyone in by any of the three. Worked out "
            "for the trust policy in each way the conditions of the template (Fn::If) inside "
            "it can fall, up to 64 "
            "(RolePolicy.alternatives): true or false only when every way gives that "
            "answer; beyond 64 ways it is read as one policy over them, on which a statement "
            "that a condition of the template touches cannot make it true. Written on every "
            "IAM role",
        ),
        unknown=(
            "The trust policy cannot be read, it names a wildcard principal only under a "
            "condition, a principal of it is not known and may be the wildcard, the ways the "
            "conditions of the template can fall do not agree, or the evaluator met one of "
            "its limits."
        ),
        facts=(),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
        defined_in="threatcode.iam.roles.OPEN_TRUST_FACT",
    ),
    DerivedFact(
        name="normalization_problem",
        type=FactType.TEXT,
        meaning=(
            "One sentence that says why the normalizer failed on the resource. Present "
            "only then; every other fact of the resource but its kind is unknown."
        ),
        derivations=tuple(
            Derivation(
                kind=kind,
                readings=(),
                rule="written by the normalizer in place of the facts it could not derive",
            )
            for kind in Kind
        ),
        unknown="Never unknown: the fact is absent unless the normalizer failed.",
        facts=(),
        defined_in="threatcode.agentcore.normalize.PROBLEM_FACT",
    ),
)
"""Facts that other modules define and write under ``_tc``, listed here so that the table
names every key that may appear there. The typed model has no field for them, and
``DerivedFact.defined_in`` names the constant that holds each name."""

ALL_FACTS: tuple[DerivedFact, ...] = (*FACTS, *OTHER_FACTS)
"""Every fact that may appear under ``_tc``."""

_BY_NAME: Mapping[str, DerivedFact] = MappingProxyType({item.name: item for item in ALL_FACTS})

FACT_NAMES: frozenset[str] = frozenset(_BY_NAME)
"""The name of every fact of ``ALL_FACTS``."""


def fact(name: str) -> DerivedFact:
    """The entry of a fact; ``name`` is the key under ``_tc``, with or without ``_tc.``.

    Raises ``KeyError`` when the table has no such fact.
    """
    prefix = f"{RESERVED_KEY}."
    return _BY_NAME[name[len(prefix) :] if name.startswith(prefix) else name]


def facts_of_kind(kind: Kind) -> tuple[DerivedFact, ...]:
    """The facts of the typed model an AgentCore resource of this kind carries, ``kind``
    itself included. ``OTHER_FACTS`` are not among them."""
    return tuple(item for item in FACTS if kind in item.kinds)


def role_facts() -> tuple[DerivedFact, ...]:
    """The facts of the typed model an IAM role carries (``model.IamRoleFacts``).

    ``OTHER_FACTS`` names two more a role may carry, which the role pass writes.
    """
    return tuple(item for item in FACTS if item.carrier is Carrier.IAM_ROLE)


def schema_rows() -> tuple[SchemaRow, ...]:
    """Everything the table says about CloudFormation, for ``validators.check_schema_rows``.

    One row per property path a derivation reads, and one per literal it maps.
    """
    rows: list[SchemaRow] = []
    for item in ALL_FACTS:
        for derivation in item.derivations:
            for reading in derivation.of(Dialect.CLOUDFORMATION):
                where = f"{item.key} ({reading.type_name})"
                rows.append(SchemaRow(reading.type_name, reading.path, None, where))
                rows.extend(
                    SchemaRow(reading.type_name, reading.path, literal, where)
                    for literal, _ in reading.values
                )
    return tuple(dict.fromkeys(rows))


def citations() -> tuple[Citation, ...]:
    """The registry facts each derived fact cites, for ``validators.check_citations``."""
    return tuple(Citation(item.key, item.facts, item.either) for item in FACTS)


def terraform_readings() -> tuple[tuple[DerivedFact, Derivation, Reading], ...]:
    """Every Terraform reading of the table: what a provider schema would have to confirm."""
    return tuple(
        (item, derivation, reading)
        for item in ALL_FACTS
        for derivation in item.derivations
        for reading in derivation.of(Dialect.TERRAFORM)
    )


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _expected_type(declared: object) -> tuple[FactType, tuple[str, ...]]:
    """The fact type, and for an enum its values, that a model field's type stands for."""
    if declared is TriState:
        return FactType.TRI_STATE, ()
    if isinstance(declared, type) and issubclass(declared, Enum):
        return FactType.ENUM, tuple(str(m.value) for m in declared if m.value != UNKNOWN)
    return FactType.REFERENCE, ()


def _reading_problems(item: DerivedFact, derivation: Derivation) -> list[str]:
    problems: list[str] = []
    where = f"{item.key} ({derivation.kind.value if derivation.kind else 'iam role'})"
    if derivation.kind is None:
        allowed = {
            Dialect.CLOUDFORMATION: _IAM_CLOUDFORMATION_TYPES,
            Dialect.TERRAFORM: _IAM_TERRAFORM_TYPES,
        }
    elif derivation.kind is Kind.OTHER:
        allowed = {Dialect.CLOUDFORMATION: (), Dialect.TERRAFORM: ()}
    else:
        names = resource_type(derivation.kind)
        allowed = {
            Dialect.CLOUDFORMATION: (names.cloudformation,),
            Dialect.TERRAFORM: (names.terraform,),
        }
    for reading in derivation.readings:
        label = f"{where}: {reading.type_name} {reading.path}"
        if reading.type_name not in allowed[reading.dialect]:
            problems.append(
                f"{label}: the type is not the {reading.dialect.value} type of the kind"
            )
        if reading.dialect is Dialect.CLOUDFORMATION and reading.computed is not None:
            problems.append(f"{label}: only a Terraform reading has a computed value")
        if item.type is FactType.REFERENCE and reading.fact_values:
            problems.append(f"{label}: a reference fact maps no values")
        stray = [value for value in reading.fact_values if value not in item.definite_values]
        if item.type is not FactType.REFERENCE and stray:
            problems.append(f"{label}: gives {', '.join(stray)}, which the fact cannot hold")
    if not derivation.rule.strip():
        problems.append(f"{where}: the derivation has no rule")
    terraform = derivation.of(Dialect.TERRAFORM)
    if terraform and derivation.terraform_gap:
        problems.append(f"{where}: has Terraform readings and a Terraform gap")
    if terraform and not derivation.terraform_pages:
        problems.append(f"{where}: Terraform readings cite no provider documentation page")
    tag = f"/v{TERRAFORM_PROVIDER_VERSION}/"
    for page in derivation.terraform_pages:
        if not page.startswith("https://github.com/hashicorp/terraform-provider-aws/") or (
            tag not in page
        ):
            problems.append(f"{where}: {page} is not a provider page at {tag.strip('/')}")
    if item.deriver is Deriver.PARSER and item.name != KIND_FACT and item.in_model:
        if not derivation.of(Dialect.CLOUDFORMATION):
            problems.append(f"{where}: a parser fact reads no CloudFormation property")
        if not terraform and not derivation.terraform_gap:
            problems.append(f"{where}: reads no Terraform argument and states no gap")
    return problems


def _model_problems() -> list[str]:
    """Where the table and the classes of ``threatcode.agentcore.model`` disagree."""
    problems: list[str] = []
    classes: list[tuple[str, Kind | None, dict[str, object]]] = [
        (cls.__name__, kind, field_types(cls)) for kind, cls in RESOURCE_CLASSES.items()
    ]
    classes.append((IamRoleFacts.__name__, None, field_types(IamRoleFacts)))
    for class_name, kind, declared in classes:
        if kind is None:
            carried = {item.name: item for item in role_facts()}
        else:
            carried = {item.name: item for item in facts_of_kind(kind) if item.name != KIND_FACT}
        for name in sorted(set(declared) - set(carried)):
            problems.append(f"model.{class_name}.{name} is not a fact of the table for it")
        for name in sorted(set(carried) - set(declared)):
            problems.append(f"{carried[name].key} has no field in model.{class_name}")
        for name in sorted(set(declared) & set(carried)):
            fact_type, values = _expected_type(declared[name])
            entry = carried[name]
            if entry.type is not fact_type:
                problems.append(
                    f"{entry.key} is {entry.type.value} in the table and {fact_type.value} in "
                    f"model.{class_name}"
                )
            elif fact_type is FactType.ENUM and set(entry.values) != set(values):
                differing = ", ".join(sorted(set(entry.values) ^ set(values)))
                problems.append(
                    f"{entry.key} and its enum in model.{class_name} differ on {differing}"
                )
    for kind in Kind:
        if kind not in RESOURCE_CLASSES:
            problems.append(f"model has no class for the kind {kind.value}")
    fields_of_the_model = {name for _, _, declared in classes for name in declared}
    for item in OTHER_FACTS:
        if item.name in fields_of_the_model:
            problems.append(f"{item.key} has a field in the model and belongs in FACTS")
    return problems


def check_fact_table() -> list[str]:
    """Problems with the table itself; an empty list means it is consistent.

    This checks what needs no snapshot: names, types and values, that every reading
    belongs to the type of its kind, that Terraform readings cite a provider page at the
    pinned release, that the table and the classes of the model name the same facts
    with the same types, and that a fact another module defines names where. It covers
    ``ALL_FACTS``. ``schema_rows`` and ``citations`` are checked by the validators.
    """
    problems: list[str] = []
    names = [item.name for item in ALL_FACTS]
    for name in sorted({name for name in names if names.count(name) > 1}):
        problems.append(f"the fact {name} is in the table twice")
    for item in FACTS:
        if item.defined_in:
            problems.append(f"{item.key}: a fact another module defines belongs in OTHER_FACTS")
    for item in OTHER_FACTS:
        if not re.fullmatch(r"threatcode(\.[a-z_]+)+\.[A-Z_]+", item.defined_in):
            problems.append(f"{item.key}: names no constant of another module that defines it")
    for item in ALL_FACTS:
        if not _NAME_RE.fullmatch(item.name):
            problems.append(f"{item.name!r} is not a fact name (lower case, digits, underscores)")
        if not item.meaning.strip() or not item.unknown.strip():
            problems.append(f"{item.key}: needs a meaning and what unknown means")
        if not item.facts and item.in_model:
            problems.append(f"{item.key}: cites no fact of the registry")
        if (item.type is FactType.ENUM) != bool(item.values):
            problems.append(f"{item.key}: an enum fact, and only an enum fact, lists values")
        if UNKNOWN in item.values:
            problems.append(f"{item.key}: unknown is not listed among the values")
        if len(set(item.values)) != len(item.values):
            problems.append(f"{item.key}: a value is listed twice")
        kinds = [d.kind for d in item.derivations]
        if len(set(kinds)) != len(kinds) or not kinds:
            problems.append(f"{item.key}: needs one derivation per kind")
        if (item.carrier is not Carrier.AGENTCORE) != (kinds == [None]):
            problems.append(
                f"{item.key}: a fact of an IAM resource has exactly one derivation, with no kind"
            )
        for page in item.pages:
            if not page.url.startswith("https://docs.aws.amazon.com/") or not page.says.strip():
                problems.append(f"{item.key}: {page.url} is not an AWS documentation page")
        for derivation in item.derivations:
            problems.extend(_reading_problems(item, derivation))
    for kind in EXECUTION_ROLE_KINDS:
        if kind not in fact("execution_role").kinds:
            problems.append(f"execution_role is not derived for {kind.value}")
    problems.extend(_model_problems())
    return problems
