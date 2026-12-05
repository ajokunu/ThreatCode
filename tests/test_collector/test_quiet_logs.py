"""No record of botocore reaches a handler while a snapshot is taken (review V1, W-5).

botocore logs the error output of a ``credential_process`` that fails on a refresh at
WARNING with its traceback, and request and response bodies at DEBUG. A handler that
somebody configured, on the root logger or on botocore's own, would receive that text,
which can hold a token. ``aws.quiet_loggers`` keeps every record of botocore, boto3,
urllib3 and s3transfer from every handler for the run and restores their state after.

The helper programs here print invented canary strings and nothing else.
"""

from __future__ import annotations

import datetime
import json
import logging
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.test_collector.botocore_support import require_botocore
from tests.test_collector.test_aws import FAKE_KEY, FAKE_SECRET, REGION, settings
from tests.test_collector.test_aws import home as home  # noqa: F401 - a fixture
from tests.test_collector.test_aws import no_network as no_network  # noqa: F401 - a fixture
from tests.test_collector.test_aws import out_dir as out_dir  # noqa: F401 - a fixture
from tests.test_collector.test_aws import (  # noqa: F401 - a fixture
    quiet_loggers_reset as quiet_loggers_reset,
)
from threatcode.agentcore.collector import aws

CANARY = "CANARY-5e1d-process-error-output"
NAMES = ("botocore", "boto3", "urllib3", "s3transfer")


class Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def text(self) -> str:
        formatter = logging.Formatter("%(name)s %(message)s")
        return "\n".join(formatter.format(record) for record in self.records)


@pytest.fixture
def handlers() -> Iterator[tuple[Records, Records]]:
    """A handler on the root logger and one on botocore's own, both at DEBUG."""
    root, own = Records(), Records()
    credentials = logging.getLogger("botocore.credentials")
    logging.getLogger().addHandler(root)
    credentials.addHandler(own)
    before = logging.getLogger().level, credentials.level
    # A level of its own, as a user who debugs credentials sets it
    logging.getLogger().setLevel(logging.DEBUG)
    credentials.setLevel(logging.DEBUG)
    yield root, own
    logging.getLogger().setLevel(before[0])
    credentials.setLevel(before[1])
    logging.getLogger().removeHandler(root)
    credentials.removeHandler(own)


def _state(
    names: list[tuple[str, int, bool, bool]] | None = None,
) -> list[tuple[str, int, bool, bool]]:
    """Each logger of those libraries with its level, whether disabled, and whether it
    passes records up; with ``names``, only the loggers that state holds (a logger made
    during the run, by a module botocore imports late, starts in the default state)."""
    known = None if names is None else {name for name, *_ in names}
    return [
        (name, logger.level, logger.disabled, logger.propagate)
        for name, logger in sorted(logging.Logger.manager.loggerDict.items())
        if isinstance(logger, logging.Logger)
        and name.split(".")[0] in NAMES
        and (known is None or name in known)
    ]


def _helper(directory: Path, *, first: str) -> Path:
    """A credential process that answers ``first`` on its first run and, on every later
    run, prints the canary to its error output and fails."""
    marker = directory / "credential-helper-ran"
    path = directory / "credential-helper"
    path.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        "if marker.exists():\n"
        f"    sys.stderr.write({CANARY!r})\n"
        "    sys.exit(1)\n"
        "marker.write_text('1')\n"
        f"print({first!r})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def _profile(home: Path, helper: Path) -> None:
    with (home / ".aws" / "config").open("a", encoding="utf-8") as config:
        config.write(f"\n[profile process]\ncredential_process = {helper}\n")


def _expiring() -> str:
    """Credentials inside botocore's advisory refresh window (15 minutes), outside its
    mandatory one (10): botocore tries a refresh, logs its failure and goes on."""
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=12)
    return json.dumps(
        {
            "Version": 1,
            "AccessKeyId": FAKE_KEY,
            "SecretAccessKey": FAKE_SECRET,
            "SessionToken": "fake-session-token",
            "Expiration": soon.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )


def test_a_process_that_fails_at_first_use_reaches_no_handler(
    home: Path, out_dir: Path, handlers: tuple[Records, Records]
) -> None:
    require_botocore()
    (home / "credential-helper-ran").write_text(
        "1", encoding="utf-8"
    )  # it fails from its first run
    _profile(home, _helper(home, first=""))
    before = _state()
    said: list[str] = []
    with pytest.raises(aws.CollectorError) as raised:
        aws.take_snapshot(
            profile="process",
            region=REGION,
            output=out_dir / "snap.json",
            allow_inside_git=False,
            keep_account_ids=False,
            say=said.append,
        )
    assert CANARY not in str(raised.value)
    for handler in handlers:
        assert [r.name for r in handler.records if r.name.split(".")[0] in NAMES] == []
        assert CANARY not in handler.text()
    assert _state(before) == before
    # One line, in fixed words, before the program runs
    assert said[-1] == (
        "Resolving the credentials of the profile process: the program its "
        "credential_process names may run now, and the collector sets no time limit on it."
    )


def test_a_process_that_fails_at_a_refresh_reaches_no_handler(
    home: Path, out_dir: Path, handlers: tuple[Records, Records]
) -> None:
    """The refresh botocore makes before it signs a request, inside the run."""
    require_botocore()
    boto = aws.require_extra()
    _profile(home, _helper(home, first=_expiring()))
    before = _state()
    with aws.quiet_loggers():
        session = aws.open_session(settings(out_dir, profile="process"), boto)
        credentials = session.get_credentials()
        assert credentials is not None
        frozen = credentials.get_frozen_credentials()  # type: ignore[attr-defined]
    assert frozen.access_key == FAKE_KEY  # the refresh failed, the old ones are used
    assert (home / "credential-helper-ran").exists()
    for handler in handlers:
        assert [r.name for r in handler.records if r.name.split(".")[0] in NAMES] == []
        assert CANARY not in handler.text()
    assert _state(before) == before


def test_without_the_quiet_loggers_the_refresh_would_reach_a_handler(
    home: Path, out_dir: Path, handlers: tuple[Records, Records]
) -> None:
    """The test above means something: botocore does log the program's error output."""
    require_botocore()
    boto = aws.require_extra()
    _profile(home, _helper(home, first=_expiring()))
    session = aws.open_session(settings(out_dir, profile="process"), boto)
    credentials = session.get_credentials()
    assert credentials is not None
    credentials.get_frozen_credentials()  # type: ignore[attr-defined]
    root, _ = handlers
    assert CANARY in root.text() or any(
        CANARY in str(record.exc_info) for record in root.records if record.exc_info
    )


def test_no_logger_of_those_libraries_passes_a_record_on_during_a_run(
    handlers: tuple[Records, Records],
) -> None:
    """Each library's own logger, a logger below one that exists, and one made during the
    run: none reaches a handler at any level, and each logs as before afterwards."""
    before = _state()
    with aws.quiet_loggers():
        for name in (*NAMES, "botocore.credentials", f"botocore.made_during_the_run_{id(before)}"):
            logger = logging.getLogger(name)
            for level in (logging.DEBUG, logging.WARNING, logging.CRITICAL):
                logger.log(level, "%s %s", CANARY, name)
    for handler in handlers:
        assert CANARY not in handler.text()
    assert _state(before) == before
    logging.getLogger("botocore.credentials").warning("after the run")
    root, own = handlers
    assert "after the run" in root.text() and "after the run" in own.text()
