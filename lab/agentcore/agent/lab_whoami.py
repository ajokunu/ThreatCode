"""The one command the runtime command proof runs inside a lab runtime.

It prints which lab agent's container it ran in and which role that container
holds, with the account id masked. It takes no arguments and reads nothing
but the agent's own name, so it shows that a command ran there and as whom,
and nothing else.
"""

from __future__ import annotations

import json
import os
import re
import sys

STATE_FILE = "/tmp/tc-lab-agent.json"  # noqa: S108 - the runtime's own container
_ACCOUNT = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
_NAME = re.compile(r"[a-z0-9_]{1,40}")
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")


def _settings() -> dict[str, str]:
    found = {
        "agent": os.environ.get("TC_LAB_AGENT", ""),
        "run_id": os.environ.get("TC_LAB_RUN_ID", ""),
        "region": os.environ.get("TC_LAB_REGION", ""),
    }
    if not all(found.values()):
        # A command may not inherit the environment of the agent process
        try:
            with open(STATE_FILE, encoding="utf-8") as stream:
                stored = json.load(stream)
        except (OSError, ValueError):
            stored = {}
        if isinstance(stored, dict):
            for key in found:
                found[key] = found[key] or str(stored.get(key, ""))
    return found


def main() -> int:
    settings = _settings()
    agent = settings["agent"] if _NAME.fullmatch(settings["agent"]) else "unknown"
    run_id = settings["run_id"] if _NAME.fullmatch(settings["run_id"]) else "unknown"
    region = settings["region"] if _REGION.fullmatch(settings["region"]) else None
    try:
        import boto3  # type: ignore[import-not-found,unused-ignore]

        arn = boto3.client("sts", region_name=region).get_caller_identity()["Arn"]
        identity = _ACCOUNT.sub("<account>", str(arn))
    except Exception as exc:  # noqa: BLE001 - whatever fails, the answer says so
        response = getattr(exc, "response", None)
        code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
        identity = f"unavailable:{code or type(exc).__name__}"
    sys.stdout.write(f"tc-lab-whoami agent={agent} run={run_id} identity={identity}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
