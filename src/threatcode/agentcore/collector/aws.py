"""The one module of ThreatCode that talks to AWS: ``threatcode agentcore snapshot``.

It reads the configuration of one account and one Region with a named profile and
writes one redacted snapshot file. What it may call is ``ALLOWLIST``; what it keeps
of each answer is the keep-list of the call's spec. This module adds the parts that
need botocore:

- **The extra.** botocore is imported here only, and only when a snapshot is taken
  (``require_extra``); without the ``aws`` extra the rest of ThreatCode runs as before.
- **Settings** (``settle``), checked before any credential is read: a named profile
  that is not ``default``, a Region that botocore's endpoint data lists for a
  partition, and an output file that does not exist, lies outside every git work
  tree and in a private directory.
- **Credentials** (``open_session``). The session reads only ``~/.aws/config`` and
  ``~/.aws/credentials``, ignores configured endpoint URLs and the user's model
  directory, and resolves credentials with the providers that read a profile only:
  the environment's keys, the container and the instance metadata providers, and
  the files of older tools are taken out before the resolver runs. A profile whose
  chain names a ``credential_source`` (which would reach those providers through
  AssumeRole) is refused, and so is a resolved credential of any other method.
  Credential resolution (AssumeRole, SSO, ``aws login``, a credential process, which
  runs the program the profile names) runs on botocore's own internal clients; it is
  the only traffic besides the calls below. No text of it is relayed: a failure is
  named by fixed words and its class, since what a program prints can hold a token.
  The proxy and CA settings of the machine are honoured, and named before any request.
- **The guard** (``_guard``). Every client gets two handlers on its own events,
  registered first: one that raises before the request is built unless the
  operation is on the allowlist, every parameter fits its spec and every ARN among
  them is of the run's partition, account and Region (so the Filter of
  ``GetAccountAuthorizationDetails``, the ARN pattern of the IAM policy reads and the
  one account and Region of a run are enforced here, not by the IAM policy), and one
  that raises before the request is sent unless it goes over HTTPS to exactly the AWS
  host the client resolved. No client object leaves this module; ``_new_client`` is
  its only constructor.
- **Paging and outcomes** (``_Run.call``). botocore's paginators, capped at
  ``max_pages`` pages and ``max_items`` items; past a cap the outcome is
  ``truncated``. An error becomes ``absent``, ``denied``, ``throttled`` or
  ``failed``, with its code only: no message of AWS is kept or shown. A call whose ARN
  is of another account, Region or partition, and one whose answer botocore would
  follow with a request the guard refuses (an S3 redirect), is ``not_made``, and the
  run goes on.
- **Environment maps** (amendment A4). The secret-bearing reads keep only keyed
  digests of their environment values until every call is made; then a value whose
  digest equals that of a resource name collected in the run is kept, and every
  other value stays withheld (``redact.resolve_environment``).
- **The file** (``write_snapshot``): account ids replaced unless asked otherwise,
  written with mode 0600 and ``O_EXCL|O_NOFOLLOW`` into a directory opened with
  ``O_NOFOLLOW``, never over an existing file. An incomplete collection is written
  and says so; the exit code tells it apart. Where the operating system lacks a call
  this takes (Windows has no ``os.getuid``, ``O_NOFOLLOW`` or ``os.fchmod``), the
  command refuses before it reads anything (``require_private_files``).

Nothing withheld from an answer is written, logged or put into an exception message:
no record of botocore's loggers reaches a handler while a snapshot is taken
(``quiet_loggers``), and the messages of this module name operations, parameters and
error codes only, and quote a text of a file through ``allowlist.shown``.
"""

from __future__ import annotations

import contextlib
import datetime
import importlib
import logging
import os
import re
import stat
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Final, Protocol, cast
from urllib.parse import urlsplit

from threatcode import __version__
from threatcode.agentcore import snapshots as vendored
from threatcode.agentcore.collector.allowlist import (
    DENIED_CODES,
    FOLLOW_UPS,
    IAM_PREFIX,
    OPTIONAL_SOURCES,
    THROTTLING_CODES,
    AllowlistError,
    Arn,
    Fixed,
    Matching,
    OperationSpec,
    Scope,
    missing_required,
    needed_withheld,
    shown,
    spec_for,
)
from threatcode.agentcore.collector.redact import (
    Fingerprint,
    RedactedAnswer,
    RedactionError,
    collected_names,
    known_digests,
    redact_answer,
    resolve_environment,
    table_arn,
)
from threatcode.agentcore.collector.snapshot import (
    NOT_MADE_REASONS,
    VALUE_NOT_KNOWN,
    VERSION_UNKNOWN,
    Absent,
    Call,
    Denied,
    Failed,
    NotMade,
    Ok,
    Outcome,
    Page,
    RecordKey,
    Snapshot,
    Source,
    Throttled,
    Truncated,
    beyond_the_limit,
    check_not_made,
    dump_snapshot,
    record_key,
    replace_account_ids,
    values_at,
)
from threatcode.exceptions import ThreatCodeError

# ThreatCode 1.0.0's exit contract: 0 for a complete result, 2 for an incomplete one or an
# error. Only standard output tells the two kinds of 2 apart: the path of the snapshot when
# one was written, nothing otherwise. A scan of an incomplete snapshot exits 2 as well.
EXIT_COMPLETE: Final = 0
"""The snapshot was written and every call answered."""
EXIT_FAILED: Final = 2
"""Nothing was written."""
EXIT_REFUSED: Final = 2
"""The run was refused before any AWS call, or the caller is the root user."""
EXIT_INCOMPLETE: Final = 2
"""The snapshot was written, and a call was denied, throttled, failed or truncated."""

INSTALL_HINT: Final = (
    'pip install "threatcode[aws] @ git+https://github.com/ajokunu/ThreatCode.git"'
)
DEFAULT_DIRECTORY: Final = "threatcode-snapshots"
"""Under the home directory: where a snapshot goes unless ``--output`` says otherwise."""
MAX_ATTEMPTS: Final = 8

PROFILE_METHODS: Final = frozenset(
    {
        "assume-role",
        "assume-role-with-web-identity",
        "sso",
        "shared-credentials-file",
        "login",
        "custom-process",
        "config-file",
    }
)
"""The credential providers that read a profile, and the methods of what they resolve.

Left out: ``env`` (the environment's keys), ``container-role`` and ``iam-role`` (the
container and instance metadata services), ``ec2-credentials-file`` (the file
``AWS_CREDENTIAL_FILE`` names) and ``boto-config`` (``BOTO_CONFIG``, ``~/.boto``)."""

_PROFILE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+=-]{0,127}")
_REGION_NAME: Final = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")
_ERROR_CODE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,127}")
_AWS_HOST: Final = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:amazonaws\.com|amazonaws\.com\.cn|api\.aws)"
)
_QUIET_LOGGERS: Final = ("botocore", "boto3", "urllib3", "s3transfer")

logger = logging.getLogger(__name__)


class CollectorError(ThreatCodeError):
    """The collector stopped. ``exit_code`` is what the command ends with.

    A message names an operation, a parameter, a path the user gave or an error code,
    never a value that an answer held.
    """

    exit_code: int = EXIT_FAILED


class RefusedError(CollectorError):
    """A run that is refused before any AWS call, or for the root user."""

    exit_code = EXIT_REFUSED


class MissingExtraError(RefusedError):
    """botocore is not installed."""


# ---------------------------------------------------------------------------
# botocore, loaded lazily
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Botocore:
    """The parts of botocore this module uses, imported once."""

    version: str
    session: ModuleType
    config: ModuleType
    credentials: ModuleType
    exceptions: ModuleType
    loaders: ModuleType
    xform_name: Callable[[str], str]
    data_path: str


def require_extra() -> _Botocore:
    """botocore, or ``MissingExtraError`` with the install command."""
    try:
        botocore = importlib.import_module("botocore")
        loaded = _Botocore(
            version=str(botocore.__version__),
            session=importlib.import_module("botocore.session"),
            config=importlib.import_module("botocore.config"),
            credentials=importlib.import_module("botocore.credentials"),
            exceptions=importlib.import_module("botocore.exceptions"),
            loaders=importlib.import_module("botocore.loaders"),
            xform_name=botocore.xform_name,
            data_path=os.path.join(os.path.dirname(str(botocore.__file__)), "data"),
        )
    except ImportError:
        raise MissingExtraError(
            f"threatcode agentcore snapshot needs the aws extra, which is not installed: "
            f"{INSTALL_HINT}"
        ) from None
    return loaded


@contextlib.contextmanager
def quiet_loggers() -> Iterator[None]:
    """While a snapshot is taken, no record of botocore, boto3, urllib3 or s3transfer
    reaches any handler, at any level (review V1, W-5).

    botocore logs request and response bodies at DEBUG, and the error output of a
    ``credential_process`` that fails on a refresh at WARNING with its traceback; either
    can hold a value withheld from the snapshot or a token. Each of those loggers, and
    each logger below one, is disabled, raised above CRITICAL and kept from passing a
    record up, so neither its own handlers nor the root's see one; a logger made during
    the run below one of them inherits the level. Their state is restored afterwards.
    """
    saved: list[tuple[logging.Logger, int, bool, bool]] = []

    def quiet(logger: logging.Logger) -> None:
        saved.append((logger, logger.level, logger.disabled, logger.propagate))
        logger.setLevel(logging.CRITICAL + 1)
        logger.disabled = True
        logger.propagate = False

    below = tuple(f"{name}." for name in _QUIET_LOGGERS)
    for name in _QUIET_LOGGERS:
        quiet(logging.getLogger(name))
    for name, logger in list(logging.Logger.manager.loggerDict.items()):
        if isinstance(logger, logging.Logger) and name.startswith(below):
            quiet(logger)
    try:
        yield
    finally:
        for logger, level, disabled, propagate in reversed(saved):
            logger.setLevel(level)
            logger.disabled = disabled
            logger.propagate = propagate


def _builtin_loader(boto: _Botocore) -> Any:
    """botocore's own data files, without ``~/.aws/models`` or any other search path."""
    return boto.loaders.Loader(
        extra_search_paths=[boto.data_path], include_default_search_paths=False
    )


# ---------------------------------------------------------------------------
# Settings, checked before any credential is read
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    profile: str
    region: str
    partition: str
    output: Path
    create_directory: bool
    """True for the default directory, which is created (mode 0700) when missing."""
    keep_account_ids: bool


def check_profile(profile: object) -> str:
    if not isinstance(profile, str) or not profile:
        raise RefusedError(
            "no profile: pass --profile NAME. There is no default profile, and neither "
            "AWS_PROFILE nor credentials in the environment are used."
        )
    if profile.lower() == "default":
        raise RefusedError(
            "the profile named default is refused: create a profile for the collector "
            "(see threatcode agentcore policy) and name it with --profile."
        )
    if _PROFILE_NAME.fullmatch(profile) is None:
        raise RefusedError(
            "the profile name may hold letters, digits and _ . @ + = - only, and must "
            "start with a letter or a digit."
        )
    return profile


def check_region_name(region: object) -> str:
    """The Region, if it is written as one; needs no AWS library."""
    if not isinstance(region, str) or _REGION_NAME.fullmatch(region) is None:
        raise RefusedError("no Region: pass --region REGION, for example --region us-west-2.")
    return region


def partition_of(region: object, boto: _Botocore) -> tuple[str, str]:
    """The Region and its partition, as botocore's endpoint data lists them.

    botocore lists no Region for the AgentCore control plane, whose endpoints come
    from a rule set, so a Region is accepted when some partition lists it; a Region
    without AgentCore makes the AgentCore calls fail, which the snapshot records.
    """
    region = check_region_name(region)
    endpoints = _builtin_loader(boto).load_data("endpoints")
    for partition in endpoints.get("partitions", []):
        if region in partition.get("regions", {}):
            return region, str(partition["partition"])
    raise RefusedError(f"the Region {region} is not one that botocore {boto.version} knows")


def missing_for_private_files() -> tuple[str, ...]:
    """The calls of this operating system that ``write_snapshot`` and ``check_output``
    take and that it lacks; empty on Linux and macOS, not on Windows.

    Each is what keeps the file private to the user and safe from a link put in its
    place: the owner of the directory (``os.getuid``), a directory and a file opened
    without following a link (``O_DIRECTORY``, ``O_NOFOLLOW``, ``O_CLOEXEC``, and
    ``dir_fd`` for ``os.open`` and ``os.unlink``) and a mode set on the open file
    (``os.fchmod``).
    """
    missing = [
        f"os.{name}" for name in ("getuid", "fchmod") if not callable(getattr(os, name, None))
    ]
    missing += [
        f"os.{flag}" for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC") if not hasattr(os, flag)
    ]
    missing += [
        f"dir_fd of os.{call.__name__}"
        for call in (os.open, os.unlink)
        if call not in os.supports_dir_fd
    ]
    return tuple(missing)


def require_private_files() -> None:
    """Refuse a snapshot where ``missing_for_private_files`` names a call; before any
    session, file or AWS call."""
    missing = missing_for_private_files()
    if missing:
        raise RefusedError(
            "this operating system cannot write a snapshot: the file could not be made "
            "private to the user and safe from a link put in its place, which takes "
            f"{', '.join(missing)}. Take snapshots on Linux or macOS; "
            "threatcode scan reads a snapshot on every platform."
        )


NO_HOME_DIRECTORY = (
    "no home directory can be determined; it holds ~/.aws and the default output "
    "directory. Set HOME (USERPROFILE on Windows)."
)


def home_directory() -> Path:
    """The home directory, or a refusal that names what needs it."""
    try:
        return Path.home()
    except RuntimeError:
        raise RefusedError(NO_HOME_DIRECTORY) from None


def expand_home(path: Path) -> Path:
    """``path`` with a leading ``~`` made the home directory, or the same refusal."""
    try:
        return path.expanduser()
    except RuntimeError:
        raise RefusedError(NO_HOME_DIRECTORY) from None


def default_output(region: str, now: datetime.datetime) -> Path:
    stamp = now.astimezone(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return home_directory() / DEFAULT_DIRECTORY / f"agentcore-{region}-{stamp}.json"


def refuse_inside_git(path: Path) -> None:
    """Refuse ``path`` if, with every symbolic link followed, it lies in a git work tree."""
    resolved = path.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            raise RefusedError(
                f"{path} lies inside the git work tree {candidate}, directly or through a "
                "symbolic link; a snapshot describes your account and stays outside git. "
                "Pass --output with a path elsewhere, or --allow-inside-git."
            )


def _check_directory(info: os.stat_result, where: Path, *, private: bool) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise RefusedError(f"{where} is not a directory")
    if info.st_uid != os.getuid():
        raise RefusedError(f"{where} belongs to another user")
    loose = stat.S_IRWXG | stat.S_IRWXO if private else stat.S_IWGRP | stat.S_IWOTH
    if info.st_mode & loose:
        what = "readable or writable by others" if private else "writable by others"
        raise RefusedError(
            f"{where} is {what}; run chmod {'700' if private else 'go-w'} on it first"
        )


def check_output(
    output: Path | None, region: str, *, allow_inside_git: bool, now: datetime.datetime
) -> tuple[Path, bool]:
    """The file to write and whether its directory is the default one."""
    if output is None:
        path, default = default_output(region, now), True
    else:
        path, default = Path(os.path.abspath(expand_home(output))), False
    if path.exists() or path.is_symlink():
        raise RefusedError(f"{path} exists; a snapshot never overwrites a file")
    parent = path.parent
    if parent.is_symlink():
        raise RefusedError(f"{parent} is a symbolic link; name the directory it points to")
    if parent.exists():
        _check_directory(parent.lstat(), parent, private=default)
    elif not default:
        raise RefusedError(f"the directory {parent} does not exist")
    if not allow_inside_git:
        refuse_inside_git(path)
    return path, default


@dataclass(frozen=True)
class LocalChecks:
    """What ``check_locally`` settled: the options that need no AWS library to check."""

    profile: str
    region: str
    output: Path
    create_directory: bool


def check_locally(
    *,
    profile: object,
    region: object,
    output: Path | None,
    allow_inside_git: bool,
    now: datetime.datetime,
) -> LocalChecks:
    """Check every option that needs no AWS library: the profile name, the Region's
    spelling, the output path and the home directory. Reads no profile and asks AWS
    nothing; it runs before the check for the aws extra, so a mistake of the input
    reads the same with or without the extra."""
    name = check_profile(profile)
    known_region = check_region_name(region)
    path, default = check_output(output, known_region, allow_inside_git=allow_inside_git, now=now)
    return LocalChecks(profile=name, region=known_region, output=path, create_directory=default)


def settle(*, checked: LocalChecks, keep_account_ids: bool, boto: _Botocore) -> Settings:
    """The settings of a snapshot: the local checks and the Region's partition, which
    botocore's endpoint data names. Reads no profile and asks AWS nothing."""
    known_region, partition = partition_of(checked.region, boto)
    return Settings(
        profile=checked.profile,
        region=known_region,
        partition=partition,
        output=checked.output,
        create_directory=checked.create_directory,
        keep_account_ids=keep_account_ids,
    )


# ---------------------------------------------------------------------------
# The session and its credentials
# ---------------------------------------------------------------------------


class _Credentials(Protocol):
    method: str


class _Session(Protocol):
    @property
    def full_config(self) -> dict[str, Any]: ...

    def set_config_variable(self, name: str, value: object) -> None: ...

    def register_component(self, name: str, component: object) -> None: ...

    def get_credentials(self) -> _Credentials | None: ...

    def get_config_variable(self, name: str) -> object: ...

    def create_client(self, service_name: str, **kwargs: Any) -> Any: ...


def _profile_chain(profiles: Mapping[str, Any], profile: str) -> list[str]:
    """The profile and the source profiles it assumes roles from, in order.

    Refuses a ``credential_source``, which would take the credentials of the
    environment, a container or the instance, and a cycle.
    """
    chain: list[str] = []
    name: str | None = profile
    while name is not None:
        if name in chain:
            raise RefusedError(f"the profile {profile} names its source profiles in a cycle")
        chain.append(name)
        config = profiles.get(name)
        if not isinstance(config, Mapping):
            raise RefusedError(
                f"the profile {shown(name)} is not in ~/.aws/config or ~/.aws/credentials"
            )
        if "credential_source" in config:
            raise RefusedError(
                f"the profile {shown(name)} takes its credentials from credential_source, which "
                "reads the environment, a container or the instance; the collector uses "
                "credentials that a profile holds or obtains only"
            )
        source = config.get("source_profile") if "role_arn" in config else None
        name = source if isinstance(source, str) and source else None
    return chain


_PROXY_VARIABLES: Final = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY")
_CA_VARIABLES: Final = ("AWS_CA_BUNDLE", "REQUESTS_CA_BUNDLE")


def network_settings(session: _Session) -> list[str]:
    """The settings of this machine that change where or how requests go, by name only.

    botocore honours them, as every AWS tool does: a proxy from the environment (any
    spelling of case) or, where the environment names none, from the system's own
    settings (``urllib.request.getproxies``, which on macOS reads the network
    configuration); a CA bundle from ``AWS_CA_BUNDLE``, ``REQUESTS_CA_BUNDLE`` or the
    profile's ``ca_bundle``. Values are never named: a proxy URL can hold a password.
    """
    found: list[str] = []
    environment = {name.upper() for name, value in os.environ.items() if value}
    found += [name for name in _PROXY_VARIABLES if name in environment]
    if not found and urllib.request.getproxies():
        found.append("the system's proxy settings")
    found += [name for name in _CA_VARIABLES if name in environment]
    try:
        profile_bundle = session.get_config_variable("ca_bundle")
    except Exception:  # noqa: BLE001 - the setting is reported, never a reason to stop
        profile_bundle = None
    if profile_bundle and "AWS_CA_BUNDLE" not in found:
        found.append("ca_bundle of the profile")
    return found


def _ignore(_: str) -> None:
    return None


def open_session(
    settings: Settings, boto: _Botocore, say: Callable[[str], None] = _ignore
) -> _Session:
    """A botocore session pinned to the profile, with its credentials resolved.

    Raises ``RefusedError`` for a profile that is not configured, that takes credentials
    from the environment, a container or the instance, or whose credentials resolve
    through any provider that does not read a profile, and for files under ``~/.aws``
    that cannot be read. Before credentials are resolved, which may send requests (an
    AssumeRole, IAM Identity Center) or run the program a ``credential_process`` names,
    it says which network settings of the machine are honoured (``network_settings``).

    No text of botocore's exceptions, of the files or of a credential process is ever
    relayed: a failure is named by fixed words and the class of the exception, since a
    message can hold what a program printed, a token among it.
    """
    session = cast(_Session, boto.session.Session())
    session.register_component("data_loader", _builtin_loader(boto))
    home = home_directory()
    pinned: dict[str, object] = {
        "profile": settings.profile,
        "region": settings.region,
        "config_file": str(home / ".aws" / "config"),
        "credentials_file": str(home / ".aws" / "credentials"),
        "ignore_configured_endpoint_urls": True,
        "data_path": boto.data_path,
        # "auto" asks the instance metadata service which environment it runs in
        "defaults_mode": "legacy",
    }
    for name, value in pinned.items():
        session.set_config_variable(name, value)
    try:
        profiles = session.full_config.get("profiles", {})
    except Exception as exc:  # noqa: BLE001 - its message can quote the files
        raise RefusedError(
            "~/.aws/config or ~/.aws/credentials cannot be read "
            f"({type(exc).__name__}); nothing was asked of AWS"
        ) from None
    # Refuses a profile that neither file holds, and one that reaches past a profile
    known = profiles if isinstance(profiles, Mapping) else {}
    chain = _profile_chain(known, settings.profile)
    honoured = network_settings(session)
    if honoured:
        say(f"Honouring the network settings of this machine: {', '.join(honoured)}.")
    for name in chain:
        if "credential_process" in known[name]:
            # The program may not return: say so before it runs, in fixed words
            say(
                f"Resolving the credentials of the profile {shown(name)}: the program its "
                "credential_process names may run now, and the collector sets no time limit "
                "on it."
            )

    try:
        resolver = boto.credentials.create_credential_resolver(session)
        resolver.providers = [p for p in resolver.providers if p.METHOD in PROFILE_METHODS]
        if not resolver.providers:  # pragma: no cover - botocore without profile providers
            raise RefusedError(
                f"botocore {boto.version} offers no credential provider of a profile"
            )
        session.register_component("credential_provider", resolver)
        credentials = session.get_credentials()
    except CollectorError:
        raise
    except boto.exceptions.ClientError as exc:
        raise CollectorError(
            f"the credentials of the profile could not be obtained ({_error_code(exc)}); "
            "nothing was written"
        ) from None
    except Exception as exc:  # noqa: BLE001 - its message can hold what a program printed
        raise CollectorError(
            f"the credentials of the profile could not be read ({type(exc).__name__}); "
            "nothing was written"
        ) from None
    if credentials is None:
        raise RefusedError(
            f"the profile {settings.profile} holds no credentials and obtains none; "
            "credentials in the environment, of a container or of the instance are not used"
        )
    if credentials.method not in PROFILE_METHODS:  # pragma: no cover - filtered above
        raise RefusedError(f"credentials of the method {credentials.method} are refused")
    return session


# ---------------------------------------------------------------------------
# Clients and their guard
# ---------------------------------------------------------------------------


def _client_config(boto: _Botocore) -> Any:
    return boto.config.Config(
        retries={"mode": "standard", "total_max_attempts": MAX_ATTEMPTS},
        user_agent_extra=f"threatcode/{__version__}",
        ignore_configured_endpoint_urls=True,
        endpoint_discovery_enabled=False,
        inject_host_prefix=False,
        use_dualstack_endpoint=False,
        use_fips_endpoint=False,
        account_id_endpoint_mode="disabled",
        s3={"addressing_style": "path"},
        connect_timeout=10,
        read_timeout=60,
        parameter_validation=True,
    )


def _aws_host(host: object) -> bool:
    return isinstance(host, str) and _AWS_HOST.fullmatch(host) is not None


class FollowUpRefusedError(AllowlistError):
    """A request that goes to another host than its client's: the request of a redirect,
    or one a handler rewrote. The guard refuses it before it is sent.

    ``_Run.call`` takes every ``AllowlistError`` raised inside a call as such a follow-up
    and records the call as not made: it checks the call's own operation, parameters and
    scope before it makes it, as the guard does, so what the guard refuses there is a
    request botocore sends on its own (a redirect, or another operation such as the
    ``HeadBucket`` it makes to learn a bucket's Region)."""


def _guard(client: Any, service: str, scope_of: Callable[[], Scope | None]) -> None:
    """Make the client refuse every request the allowlist does not permit.

    The client must be one of ``service``: each client has an event emitter of its own,
    copied from the session's when it is made, so the handlers registered here see the
    operations of this client and of no other.

    The first handler runs when a call starts, before its parameters are built and
    long before anything is signed: the operation must be on the allowlist for this
    client's service, its parameters (paging tokens included) must fit the spec, and
    every ARN among them must be of the run's partition, account and Region
    (``scope_of``, which is None until ``GetCallerIdentity`` has answered; until then no
    ARN is sent). The second runs right before a request is sent, retries and redirects
    included: it must go over HTTPS to exactly the host the client resolved when it
    was made.
    """
    if getattr(client.meta.service_model, "service_name", None) != service:
        raise AllowlistError(f"{service}: the client made is of another service")
    endpoint = urlsplit(str(client.meta.endpoint_url))
    host = endpoint.hostname
    if endpoint.scheme != "https" or not _aws_host(host):
        raise AllowlistError(f"{service}: the client did not resolve an AWS endpoint")

    def check_call(params: object, model: Any, **_: object) -> None:
        spec = spec_for(service, str(model.name))
        if not isinstance(params, Mapping):
            raise AllowlistError(f"{service} {model.name}: the parameters are not a map")
        spec.check_parameters(params, request=True)
        if not any(
            isinstance(rule, Arn) and name in params for name, rule in spec.parameters.items()
        ):
            return
        scope = scope_of()
        if scope is None:
            raise AllowlistError(
                f"{service} {model.name}: an ARN is sent before the caller's account is known"
            )
        refused = scope.refusal(spec, params)
        if refused is not None:
            raise AllowlistError(
                f"{service} {model.name}: a parameter names {refused.replace('_', ' ')} "
                "than the run's"
            )

    def check_send(request: Any, **_: object) -> None:
        sent = urlsplit(str(request.url))
        if (
            sent.scheme != "https"
            or sent.hostname != host
            or sent.port not in (None, 443)
            or sent.username is not None
            or sent.password is not None
        ):
            raise FollowUpRefusedError(
                f"{service}: a request to a host other than its AWS endpoint"
            )

    client.meta.events.register_first("provide-client-params", check_call)
    client.meta.events.register_first("before-send", check_send)


def _new_client(
    session: _Session,
    service: str,
    region: str,
    boto: _Botocore,
    scope_of: Callable[[], Scope | None],
) -> Any:
    """The only place a client is made; each gets the guard before it is used."""
    if service not in IAM_PREFIX:
        raise AllowlistError(f"{service} is not a service the collector calls")
    client = session.create_client(service, region_name=region, config=_client_config(boto))
    _guard(client, service, scope_of)
    return client


# ---------------------------------------------------------------------------
# Calls and their outcomes
# ---------------------------------------------------------------------------


def _client_error_outcome(spec: OperationSpec, code: str) -> str:
    """The outcome of a call AWS answered with the error ``code``."""
    if code in spec.absent_codes:
        return "absent"
    if code in DENIED_CODES:
        return "denied"
    if code in THROTTLING_CODES:
        return "throttled"
    return "failed"


def _error_code(exc: BaseException) -> str:
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, Mapping) else None
    code = error.get("Code") if isinstance(error, Mapping) else None
    if isinstance(code, str) and _ERROR_CODE.fullmatch(code):
        return code
    return "UnknownError"


@dataclass
class _Made:
    """One call as it was made: its pages stay redacted answers until the run ends."""

    spec: OperationSpec
    parameters: dict[str, Any]
    pages: list[RedactedAnswer] = field(default_factory=list)
    outcome: str = "ok"
    code: str = ""
    cap: str = ""
    reason: str = ""
    """For ``not_made``: why the call was not made (``snapshot.NotMadeReason``)."""

    @property
    def answered(self) -> bool:
        return self.outcome in ("ok", "truncated")


def _items(data: Mapping[str, object]) -> int:
    return sum(len(value) for value in data.values() if isinstance(value, list))


class _Run:
    """One collection: the clients, the calls in order, and the digests' key."""

    def __init__(
        self, session: _Session, settings: Settings, boto: _Botocore, say: Callable[[str], None]
    ) -> None:
        self._session = session
        self._settings = settings
        self._boto = boto
        self._clients: dict[tuple[str, str], Any] = {}
        self._fingerprint = Fingerprint()
        self._say = say
        self.made: list[_Made] = []
        self._recorded: dict[RecordKey, _Made] = {}
        """Each record of ``made`` by its ``snapshot.record_key``: a call is made, or
        recorded as not made, once, and a second ask for it is given the first record, so
        that no collection writes a snapshot that the loader refuses (review V4b, J-1)."""
        self.scope: Scope | None = None
        """The run's partition, Region and account, once ``identify`` has read them."""

    def record(self, made: _Made) -> _Made:
        """Add a call to the run's records; the caller has checked that it is new."""
        spec = made.spec
        reason = made.reason if made.outcome == "not_made" else None
        self._recorded[record_key(spec.service, spec.operation, made.parameters, reason)] = made
        self.made.append(made)
        return made

    def recorded(
        self, service: str, operation: str, parameters: Mapping[str, Any], reason: str | None
    ) -> _Made | None:
        """The record of the call, made or not made for ``reason``, when there is one."""
        return self._recorded.get(record_key(service, operation, parameters, reason))

    def _client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self._settings.region)
        if key not in self._clients:
            self._clients[key] = _new_client(
                self._session, service, key[1], self._boto, lambda: self.scope
            )
        return self._clients[key]

    def call(
        self, service: str, operation: str, *, in_region: str | None = None, **parameters: Any
    ) -> _Made:
        """Make one call (every page of a paged one) and record its outcome.

        ``in_region`` is for a bucket of another Region, whose policy is read from
        that Region's endpoint, so that no redirect is followed.
        """
        spec = spec_for(service, operation)
        try:
            spec.check_parameters(parameters)
        except AllowlistError as exc:
            if not _only_a_value_refused(spec, parameters):
                # A call the collector's own code gets wrong: stop
                raise CollectorError(f"{exc}; nothing was written") from None
            # A value of an earlier answer that the call may not carry (a bucket's
            # legacy name): that one read is not made, and the snapshot says so
            return self.not_made(service, operation, "parameter_refused")
        if self.scope is None:
            raise CollectorError(f"{service} {operation}: called before the caller is known")
        refused = self.scope.refusal(spec, parameters)
        if refused is not None:
            # An ARN of an earlier answer that names another account, Region or
            # partition (a gateway target's Lambda function): one account and one
            # Region per run, so that one read is not made
            return self.not_made(service, operation, refused, **parameters)
        earlier = self.recorded(service, operation, parameters, None)
        if earlier is not None:
            # Asked for twice (a bucket listed twice): the one record of the call
            return earlier
        made = self.record(_Made(spec, dict(parameters)))
        self._send(made, service, operation, in_region, parameters)
        self._tell(made, service, operation)
        return made

    def _send(
        self,
        made: _Made,
        service: str,
        operation: str,
        in_region: str | None,
        parameters: dict[str, Any],
    ) -> None:
        """Send the call (every page of a paged one) and keep its pages or its outcome."""
        spec = made.spec
        client = self._client(service, in_region)
        name = self._boto.xform_name(operation)
        errors = self._boto.exceptions
        try:
            if spec.paginated:
                size = spec.page_size_sent
                # A page size the spec always sends goes on every request of the pages
                config = {} if size is None else {"PaginationConfig": {"PageSize": size}}
                self._pages(client.get_paginator(name).paginate(**parameters, **config), made)
            else:
                made.pages.append(self._redact(spec, getattr(client, name)(**parameters)))
        except errors.ClientError as exc:
            made.pages.clear()
            made.code = _error_code(exc)
            made.outcome = _client_error_outcome(spec, made.code)
        except errors.BotoCoreError as exc:
            made.pages.clear()
            made.outcome, made.code = "failed", type(exc).__name__
        except RedactionError:
            made.pages.clear()
            made.outcome, made.code = "failed", "UnreadableAnswer"
        except AllowlistError:
            # The call itself fits its spec and the run's scope (checked above, as the
            # guard checks it): what the guard refused is a request botocore would have
            # sent on its own after it, such as the redirect of an S3 answer. Nothing of
            # the answer is kept, and the run goes on
            made.pages.clear()
            made.outcome, made.reason = "not_made", "follow_up_refused"

    def _tell(self, made: _Made, service: str, operation: str) -> None:
        """Say what of the call's answer was withheld or left out, and how it ended."""
        spec = made.spec
        withheld = {
            path: None for page in made.pages for path in needed_withheld(spec, page.withheld)
        }
        if withheld:
            self._say(f"  {service} {operation}: withheld ({', '.join(withheld)})")
        left_out = {
            path: None
            for page in made.pages
            for path in missing_required(spec, page.data, page.withheld)
        }
        if left_out:
            self._say(f"  {service} {operation}: left out ({', '.join(left_out)})")
        if made.outcome == "not_made":
            self._say(f"  {service} {operation}: not made ({made.reason})")
        elif made.outcome not in ("ok", "absent"):
            self._say(f"  {service} {operation}: {made.outcome} ({made.code or made.cap})")

    def not_made(self, service: str, operation: str, reason: str, **parameters: Any) -> _Made:
        """Record a call the collector decided not to make, with the reason.

        Its parameters must be those the snapshot holds for it (``snapshot.check_not_made``):
        those it would have carried, none for a call not made because a value it would
        carry does not fit, and all but the value that is not known for one not made
        because of that.
        """
        spec = spec_for(service, operation)
        if reason not in NOT_MADE_REASONS:
            raise AssertionError(f"{service} {operation}: not a reason a call is not made")
        if reason == "parameter_refused":
            parameters = {}
        check_not_made(spec, reason, parameters)
        earlier = self.recorded(service, operation, parameters, reason)
        if earlier is not None:
            # The same read, not made again (two values of one item, two buckets whose
            # names the call may not carry), or a call already recorded: one record
            return earlier
        made = _Made(spec, dict(parameters))
        made.outcome, made.reason = "not_made", reason
        self.record(made)
        self._say(f"  {service} {operation}: not made ({reason})")
        return made

    def was_not_made(self, service: str, operation: str, **parameters: Any) -> bool:
        """Whether a call of the operation with these parameters was recorded as not made
        for a value that is not known (``VALUE_NOT_KNOWN``)."""
        return any(
            self.recorded(service, operation, parameters, reason) is not None
            for reason in sorted(VALUE_NOT_KNOWN)
        )

    def _redact(self, spec: OperationSpec, answer: object) -> RedactedAnswer:
        if not isinstance(answer, Mapping):
            raise RedactionError(f"{spec.service} {spec.operation}: the answer is not a map")
        return redact_answer(spec, answer, fingerprint=self._fingerprint)

    def _pages(self, pages: Any, made: _Made) -> None:
        spec = made.spec
        items = 0
        for number, answer in enumerate(pages):
            if number >= spec.max_pages:
                made.outcome, made.cap = "truncated", "pages"
                return
            page = self._redact(spec, answer)
            made.pages.append(page)
            items += _items(page.data)
            if items > spec.max_items:
                made.outcome, made.cap = "truncated", "items"
                return

    # -- what the answers name ---------------------------------------------

    def follow(self, made: _Made, path: str, **known: Any) -> list[str]:
        """The values at ``path`` of the kept pages of ``made`` that a later read takes,
        distinct and in order: the one way the collector derives a read from an answer.

        ``path`` must be a source of ``allowlist.FOLLOW_UPS``, which names the reads it
        leads to. Each value there that is not known is recorded here, for each of those
        reads, as a call not made with the parameters that are known (``known``):
        ``value_withheld`` for a value redaction withheld (or a list or a structure on
        the way to it), ``value_missing`` for an item that does not hold it. The caller
        makes one call for each value returned, and the call itself records a value
        that does not fit (``parameter_refused``) or names another account, Region or
        partition. So each value ends as a call or as a record of a call not made, and
        no third outcome exists.
        """
        reads = FOLLOW_UPS.get(made.spec.key, {}).get(path)
        if reads is None:
            raise AssertionError(f"{made.spec.operation} {path}: not a source of a later read")
        optional = path in OPTIONAL_SOURCES.get(made.spec.key, frozenset())
        found: dict[str, None] = {}
        unknown: dict[str, None] = {}
        for page in made.pages:
            for value in _values_at(page.data, frozenset(page.withheld), path, optional):
                if isinstance(value, str):
                    found[value] = None
                else:
                    unknown[value.reason] = None
        for reason in unknown:
            for read in reads:
                self.not_made(read.service, read.operation, reason, **known)
        return list(found)

    @staticmethod
    def items(made: _Made, path: str) -> Iterator[Mapping[str, object]]:
        """Every item of a list the kept pages of a call hold (``path`` names the list)."""
        for page in made.pages:
            value = page.data.get(path)
            for item in value if isinstance(value, list) else []:
                if isinstance(item, Mapping):
                    yield item


_values_at: Final = values_at
"""Each value a kept page holds at a keep path, or why one is not known
(``snapshot.values_at``)."""


# ---------------------------------------------------------------------------
# What is collected, in order
# ---------------------------------------------------------------------------

_AC: Final = "bedrock-agentcore-control"
_AWS_MANAGED: Final = re.compile(r"arn:aws(?:-[a-z]+)*:iam::aws:policy/.+")


@dataclass(frozen=True)
class Caller:
    account: str
    partition: str


def identify(run: _Run, partition: str) -> Caller:
    """Who the credentials belong to; refuses the root user and another partition.

    The answer is read here and never written: the snapshot keeps the call's outcome
    with an empty page.
    """
    client = run._client("sts")
    spec = spec_for("sts", "GetCallerIdentity")
    errors = run._boto.exceptions
    try:
        answer = client.get_caller_identity()
    except errors.ClientError as exc:
        raise CollectorError(
            f"sts GetCallerIdentity failed ({_error_code(exc)}); nothing was written"
        ) from None
    except errors.BotoCoreError as exc:
        raise CollectorError(
            f"sts GetCallerIdentity failed ({type(exc).__name__}); nothing was written"
        ) from None
    arn = answer.get("Arn") if isinstance(answer, Mapping) else None
    account = answer.get("Account") if isinstance(answer, Mapping) else None
    found = re.fullmatch(r"arn:(aws(?:-[a-z]+)*):(?:iam|sts)::([0-9]{12}):(.+)", str(arn))
    if found is None or account != found.group(2):
        raise CollectorError("sts GetCallerIdentity gave no caller ARN; nothing was written")
    if found.group(3) == "root":
        raise RefusedError(
            "the profile is the root user of the account. The collector does not need root "
            "and refuses it: use an identity that holds the policy of threatcode agentcore "
            "policy."
        )
    if found.group(1) != partition:
        raise RefusedError(
            f"the profile's credentials are of the partition {found.group(1)}, the Region "
            f"of {partition}"
        )
    run.record(_Made(spec, {}, [redact_answer(spec, {})]))
    run.scope = Scope(partition=partition, region=run._settings.region, account=found.group(2))
    return Caller(account=found.group(2), partition=partition)


def _collect_iam(run: _Run) -> None:
    details = run.call(
        "iam", "GetAccountAuthorizationDetails", Filter=["Role", "LocalManagedPolicy"]
    )
    attached = run.follow(details, "RoleDetailList[].AttachedManagedPolicies[].PolicyArn")
    boundaries = run.follow(details, "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn")
    for arn in dict.fromkeys([*attached, *boundaries]):
        if _AWS_MANAGED.fullmatch(arn) is None or vendored.managed_policy(arn).policy is not None:
            continue
        policy = run.call("iam", "GetPolicy", PolicyArn=arn)
        for version in run.follow(policy, "Policy.DefaultVersionId", PolicyArn=arn):
            run.call("iam", "GetPolicyVersion", PolicyArn=arn, VersionId=version)


def _collect_runtimes(run: _Run) -> None:
    runtimes = run.call(_AC, "ListAgentRuntimes")
    # Each runtime's policy is read after its versions, in the order of the listing; an
    # ARN whose runtime's id is not known is read at the end
    policies = {
        arn.rsplit("/", 1)[-1]: arn
        for arn in run.follow(runtimes, "agentRuntimes[].agentRuntimeArn")
    }
    for runtime_id in run.follow(runtimes, "agentRuntimes[].agentRuntimeId"):
        endpoints = run.call(_AC, "ListAgentRuntimeEndpoints", agentRuntimeId=runtime_id)
        served = run.follow(
            endpoints, "runtimeEndpoints[].liveVersion", agentRuntimeId=runtime_id
        ) + run.follow(endpoints, "runtimeEndpoints[].targetVersion", agentRuntimeId=runtime_id)
        for version in sorted(set(served), key=lambda text: (len(text), text)):
            run.call(_AC, "GetAgentRuntime", agentRuntimeId=runtime_id, agentRuntimeVersion=version)
        if (
            endpoints.outcome == "ok"
            and not served
            and not run.was_not_made(_AC, "GetAgentRuntime", agentRuntimeId=runtime_id)
        ):
            # The listing is fine and no endpoint names a version, and an invoke without a
            # qualifier goes to the default endpoint: which version is served is not known,
            # so the read of the runtime is not made, and the collection says so. When a
            # version was withheld, that is the one reason, recorded by ``follow`` (C-3)
            run.not_made(_AC, "GetAgentRuntime", VERSION_UNKNOWN, agentRuntimeId=runtime_id)
        runtime_arn = policies.pop(runtime_id, None)
        if runtime_arn is not None:
            run.call(_AC, "GetResourcePolicy", resourceArn=runtime_arn)
        for endpoint_arn in run.follow(endpoints, "runtimeEndpoints[].agentRuntimeEndpointArn"):
            run.call(_AC, "GetResourcePolicy", resourceArn=endpoint_arn)
    for runtime_arn in policies.values():
        run.call(_AC, "GetResourcePolicy", resourceArn=runtime_arn)


def _collect_gateways(run: _Run) -> list[str]:
    """The gateways and their targets; returns the Lambda functions the targets name."""
    functions: list[str] = []
    gateways = run.call(_AC, "ListGateways")
    for gateway_id in run.follow(gateways, "items[].gatewayId"):
        gateway = run.call(_AC, "GetGateway", gatewayIdentifier=gateway_id)
        for gateway_arn in run.follow(gateway, "gatewayArn"):
            run.call(_AC, "GetResourcePolicy", resourceArn=gateway_arn)
        targets = run.call(_AC, "ListGatewayTargets", gatewayIdentifier=gateway_id)
        for target_id in run.follow(targets, "items[].targetId", gatewayIdentifier=gateway_id):
            target = run.call(
                _AC, "GetGatewayTarget", gatewayIdentifier=gateway_id, targetId=target_id
            )
            functions += run.follow(target, "targetConfiguration.mcp.lambda.lambdaArn")
    return list(dict.fromkeys(functions))


def _collect_agentcore(run: _Run) -> list[str]:
    _collect_runtimes(run)
    harnesses = run.call(_AC, "ListHarnesses")
    for harness_id in run.follow(harnesses, "harnesses[].harnessId"):
        run.call(_AC, "GetHarness", harnessId=harness_id)
    functions = _collect_gateways(run)
    interpreters = run.call(_AC, "ListCodeInterpreters", type="CUSTOM")
    for interpreter_id in run.follow(interpreters, "codeInterpreterSummaries[].codeInterpreterId"):
        run.call(_AC, "GetCodeInterpreter", codeInterpreterId=interpreter_id)
    browsers = run.call(_AC, "ListBrowsers", type="CUSTOM")
    for browser_id in run.follow(browsers, "browserSummaries[].browserId"):
        run.call(_AC, "GetBrowser", browserId=browser_id)
    memories = run.call(_AC, "ListMemories")
    for memory_id in run.follow(memories, "memories[].id"):
        run.call(_AC, "GetMemory", memoryId=memory_id)
    engines = run.call(_AC, "ListPolicyEngines")
    for engine_id in run.follow(engines, "policyEngines[].policyEngineId"):
        run.call(_AC, "GetPolicyEngine", policyEngineId=engine_id)
        run.call(_AC, "ListPolicies", policyEngineId=engine_id)
    run.call(_AC, "ListWorkloadIdentities")
    run.call(_AC, "ListOauth2CredentialProviders")
    run.call(_AC, "ListApiKeyCredentialProviders")
    return functions


def _table_arn(caller: Caller, region: str, name: str) -> str:
    return table_arn(caller.partition, region, caller.account, name)


def _collect_targets(run: _Run, caller: Caller, region: str, functions: Sequence[str]) -> None:
    secrets = run.call("secretsmanager", "ListSecrets")
    for secret_arn in run.follow(secrets, "SecretList[].ARN"):
        run.call("secretsmanager", "GetResourcePolicy", SecretId=secret_arn)
    repositories = run.call("ecr", "DescribeRepositories")
    for name in run.follow(repositories, "repositories[].repositoryName"):
        run.call("ecr", "GetRepositoryPolicy", repositoryName=name)
    buckets = run.call("s3", "ListBuckets")
    policy = spec_for("s3", "GetBucketPolicy")
    named = set(run.follow(buckets, "Buckets[].Name"))
    for bucket in run.items(buckets, "Buckets"):
        bucket_name, bucket_region = bucket.get("Name"), bucket.get("BucketRegion")
        if not isinstance(bucket_name, str) or bucket_name not in named:
            continue
        try:
            policy.check_parameters({"Bucket": bucket_name})
        except AllowlistError:
            # A name the call may not carry, whatever its Region: not made
            run.not_made("s3", "GetBucketPolicy", "parameter_refused")
            continue
        # Each policy is read from the endpoint of the bucket's own Region: asked
        # elsewhere, S3 redirects, and botocore follows with a HeadBucket that the
        # guard refuses
        in_region = _bucket_region(run, bucket_region)
        if in_region in NOT_MADE_REASONS:
            run.not_made("s3", "GetBucketPolicy", in_region, Bucket=bucket_name)
            continue
        run.call("s3", "GetBucketPolicy", in_region=in_region, Bucket=bucket_name)
    tables = run.call("dynamodb", "ListTables")
    for name in run.follow(tables, "TableNames[]"):
        run.call("dynamodb", "GetResourcePolicy", ResourceArn=_table_arn(caller, region, name))
    for function_arn in functions:
        run.call("lambda", "GetFunctionConfiguration", FunctionName=function_arn)


def _only_a_value_refused(spec: OperationSpec, parameters: Mapping[str, Any]) -> bool:
    """Whether the spec refuses ``parameters`` only for the value of a ``Matching`` one.

    True when every name is the spec's, every required one is given and every fixed one
    holds its value: the value refused came from an earlier answer. Anything else is a
    mistake of the collector's own code.
    """
    if any(name not in spec.parameters for name in parameters):
        return False
    for name, rule in spec.parameters.items():
        if isinstance(rule, Fixed):
            given = parameters.get(name)
            if isinstance(rule.value, tuple):
                given = tuple(given) if isinstance(given, (list, tuple)) else given
            if given != rule.value:
                return False
        elif isinstance(rule, Matching) and rule.required and name not in parameters:
            return False
    return True


def _bucket_region(run: _Run, bucket_region: object) -> str:
    """The Region of a bucket as ListBuckets gives it, in the partition of the run; else
    the reason its policy is not read (``region_unknown``, ``region_of_another_partition``),
    which leaves that one bucket's policy unknown and the run going on."""
    try:
        known, partition = partition_of(bucket_region, run._boto)
    except RefusedError:
        return "region_unknown"
    if partition != run._settings.partition:
        return "region_of_another_partition"
    return known


def _known_names(run: _Run, caller: Caller, region: str) -> list[str]:
    """Every name, id and ARN of a resource collected, and the ARNs built from names."""
    return collected_names(
        ((made.spec, page.data) for made in run.made for page in made.pages),
        partition=caller.partition,
        region=region,
        account=caller.account,
    )


def _outcome(made: _Made) -> Outcome:
    pages = tuple(Page.from_redacted(page) for page in made.pages)
    if made.outcome == "ok":
        return Ok(outcome="ok", pages=pages)
    if made.outcome == "truncated":
        return Truncated(outcome="truncated", pages=pages, cap=cast(Any, made.cap))
    if made.outcome == "not_made":
        return NotMade(outcome="not_made", reason=cast(Any, made.reason))
    kinds: dict[str, type[Absent | Denied | Throttled | Failed]] = {
        "absent": Absent,
        "denied": Denied,
        "throttled": Throttled,
        "failed": Failed,
    }
    return kinds[made.outcome](outcome=cast(Any, made.outcome), code=made.code)


def collect(
    session: _Session,
    settings: Settings,
    boto: _Botocore,
    *,
    now: datetime.datetime,
    say: Callable[[str], None],
) -> Snapshot:
    """Make every call of a collection and build the snapshot, ids not yet replaced."""
    run = _Run(session, settings, boto, say)
    caller = identify(run, settings.partition)
    say(f"Reading IAM, AgentCore and the resources they name in {settings.region}.")
    _collect_iam(run)
    functions = _collect_agentcore(run)
    _collect_targets(run, caller, settings.region, functions)

    known = known_digests(_known_names(run, caller, settings.region), run._fingerprint)
    calls: list[Call] = []
    for made in run.made:
        made.pages = [resolve_environment(page, known) for page in made.pages]
        calls.append(
            Call(
                service=made.spec.service,
                operation=made.spec.operation,
                parameters={
                    name: tuple(value) if isinstance(value, list) else value
                    for name, value in made.parameters.items()
                },
                result=_outcome(made),
            )
        )
    source = Source(
        region=settings.region,
        partition=caller.partition,
        account=caller.account,
        account_ids="kept",
        threatcode_version=__version__,
        botocore_version=boto.version,
        collected_utc=now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return Snapshot(
        format="threatcode.agentcore.snapshot", version=1, source=source, calls=tuple(calls)
    )


# ---------------------------------------------------------------------------
# The file
# ---------------------------------------------------------------------------


def write_snapshot(path: Path, content: bytes, *, create_directory: bool) -> None:
    """Write a new file with mode 0600; never over a file, never through a link.

    The directory is opened with ``O_NOFOLLOW`` and checked again; the file is
    created in it with ``O_CREAT|O_EXCL|O_NOFOLLOW``. A write that fails partway
    removes the file.
    """
    parent = path.parent
    if create_directory and not parent.exists() and not parent.is_symlink():
        os.mkdir(parent, 0o700)
        os.chmod(parent, 0o700)
    try:
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise CollectorError(
            f"the directory {parent} cannot be opened ({type(exc).__name__}); nothing was written"
        ) from None
    try:
        _check_directory(os.fstat(directory), parent, private=create_directory)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            handle = os.open(path.name, flags, 0o600, dir_fd=directory)
        except FileExistsError:
            raise RefusedError(f"{path} exists; a snapshot never overwrites a file") from None
        try:
            os.fchmod(handle, 0o600)
            view = memoryview(content)
            while view:
                view = view[os.write(handle, view) :]
            os.fsync(handle)
        except BaseException:
            os.close(handle)
            os.unlink(path.name, dir_fd=directory)
            raise
        os.close(handle)
    finally:
        os.close(directory)


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    path: Path
    complete: bool
    calls: int
    gaps: tuple[str, ...]
    """One line per call that is not ``ok`` or ``absent`` (service, operation, outcome), one
    per call whose kept answer withholds a value the analysis needs (its paths), and one per
    call whose answer leaves out a member its model requires that the analysis reads (its
    paths, ``Call.missing_required``); when there is none, the gaps a scan of the file
    reports."""
    account_ids: str

    @property
    def exit_code(self) -> int:
        return EXIT_COMPLETE if self.complete else EXIT_INCOMPLETE


def _gap_line(call: Call) -> str:
    result = call.result
    detail: str
    if isinstance(result, Truncated):
        detail = result.cap
    elif isinstance(result, NotMade):
        detail = result.reason
    else:
        detail = getattr(result, "code", "")
    return f"{call.service} {call.operation}: {result.outcome} ({detail})"


def _withheld_line(call: Call) -> str:
    return f"{call.service} {call.operation}: withheld ({', '.join(call.needed_withheld)})"


def _left_out_line(call: Call) -> str:
    """A call whose answer leaves out members its model requires (``Call.missing_required``)."""
    return f"{call.service} {call.operation}: left out ({', '.join(call.missing_required)})"


def _scan_gaps(snapshot: Snapshot) -> list[str]:
    """The gaps a scan of a snapshot whose every call was answered would report: those
    of the converter, which reads the file as the scan does."""
    from threatcode.agentcore.collector.convert import convert

    try:
        converted = convert(snapshot)
    except Exception as exc:  # noqa: BLE001 - its message may hold a value of the snapshot
        return [f"the snapshot cannot be converted for a scan ({type(exc).__name__})"]
    return [gap.sentence for gap in converted.gaps]


def take_snapshot(
    *,
    profile: object,
    region: object,
    output: Path | None,
    allow_inside_git: bool,
    keep_account_ids: bool,
    say: Callable[[str], None],
    now: datetime.datetime | None = None,
) -> Result:
    """``threatcode agentcore snapshot``: check, collect, redact and write one file.

    Raises ``CollectorError`` (or ``RefusedError``) with the exit code to end with.
    """
    # First: on a platform that cannot write the file, nothing else is worth asking for
    require_private_files()
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    # Then every refusal that needs no AWS library, so an input error reads the same with or
    # without the aws extra
    checked = check_locally(
        profile=profile,
        region=region,
        output=output,
        allow_inside_git=allow_inside_git,
        now=moment,
    )
    boto = require_extra()
    with quiet_loggers():
        return _take_snapshot(
            boto,
            checked=checked,
            keep_account_ids=keep_account_ids,
            say=say,
            now=moment,
        )


def _take_snapshot(
    boto: _Botocore,
    *,
    checked: LocalChecks,
    keep_account_ids: bool,
    say: Callable[[str], None],
    now: datetime.datetime,
) -> Result:
    settings = settle(checked=checked, keep_account_ids=keep_account_ids, boto=boto)
    session = open_session(settings, boto, say)
    try:
        snapshot = collect(session, settings, boto, now=now, say=say)
        if not settings.keep_account_ids:
            snapshot = replace_account_ids(snapshot)
        content = dump_snapshot(snapshot)
        beyond = beyond_the_limit(len(content))
        if beyond is not None:
            # A file no scan would read (``load_snapshot``) is not written
            raise CollectorError(
                f"the snapshot would take {beyond}, and no scan reads a larger file; "
                "nothing was written"
            )
        write_snapshot(settings.output, content, create_directory=settings.create_directory)
    except CollectorError:
        raise
    except (AllowlistError, RedactionError) as exc:
        # Their messages name operations, parameters and paths only
        raise CollectorError(f"{exc}; nothing was written") from None
    except Exception as exc:  # noqa: BLE001 - reported by its class, never its message
        # Any other error may carry a value of an answer in its message: the class only
        raise CollectorError(
            f"the collection stopped ({type(exc).__name__}); nothing was written"
        ) from None
    gaps: list[str] = []
    for call in snapshot.calls:
        if not isinstance(call.result, (Ok, Absent)):
            gaps.append(_gap_line(call))
        if call.needed_withheld:
            gaps.append(_withheld_line(call))
        if call.missing_required:
            gaps.append(_left_out_line(call))
    if not gaps:
        # Every call answered in full: what a scan of the file can still leave out is
        # what the converter cannot place, such as more resources than one scan takes.
        # The collection ends as incomplete exactly when the scan of it does (W-2)
        gaps += _scan_gaps(snapshot)
    return Result(
        path=settings.output,
        complete=not gaps,
        calls=len(snapshot.calls),
        gaps=tuple(gaps),
        account_ids=snapshot.source.account_ids,
    )
