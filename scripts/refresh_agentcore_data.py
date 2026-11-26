#!/usr/bin/env python3
"""Refresh the AWS data vendored in ``src/threatcode/agentcore/data/snapshots``.

The AgentCore rules and the capability catalog rest on four kinds of public,
machine-readable AWS data, which this script downloads, reduces to the fields
ThreatCode reads and stores next to a manifest:

- CloudFormation resource type schemas, from the public schema archive, and
  the return values (``Ref`` example and ``Fn::GetAtt`` attribute names) that
  the CloudFormation template reference documents for the same types;
- the IAM service reference (actions, resource types, condition keys);
- AWS managed policies, from the AWS managed policy reference: the full
  document of a short list, and for every policy the reference lists whether
  it holds a Deny. The reference does not list every AWS managed policy;
- the AWS partitions with the codes of their Regions and their URL suffixes,
  from ``partitions.json`` of botocore, the AWS SDK for Python, on the default
  branch of its public repository, which the analysis reads to tell a Region
  code from a name. A new Region there is drift.

Usage::

    python scripts/refresh_agentcore_data.py            # download and rewrite
    python scripts/refresh_agentcore_data.py --check    # report drift, write nothing

``--check`` exits 0 when the stored files match what AWS serves today, 1 when
anything differs and 2 when the data could not be fetched or parsed.

The script uses the standard library only. It sends unauthenticated HTTPS GET
requests to the hosts in ``ALLOWED_HOSTS`` and to nothing else, and on a host that
serves anyone's files (``ALLOWED_PATHS``) only for the paths listed there; it reads
no AWS credentials and starts no other program.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import io
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Any

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "schema.cloudformation.us-east-1.amazonaws.com",
        "servicereference.us-east-1.amazonaws.com",
        "docs.aws.amazon.com",
        "raw.githubusercontent.com",
    }
)
# A host that serves the files of anyone is allowed for these exact paths only, with no
# query and no fragment, so that neither a URL nor a redirect can leave them
ALLOWED_PATHS: dict[str, frozenset[str]] = {
    "raw.githubusercontent.com": frozenset(
        {"/boto/botocore/develop/botocore/data/partitions.json"}
    ),
}

CFN_SCHEMA_ZIP_URL = (
    "https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip"
)
CFN_REFERENCE_URL = "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/"
IAM_REFERENCE_URL = "https://servicereference.us-east-1.amazonaws.com/v1/{service}/{service}.json"
MANAGED_POLICY_URL = "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/"
# botocore's partitions.json on the branch its releases are made from, so that a Region it
# lists in a release is drift by the next check
PARTITIONS_URL = (
    "https://raw.githubusercontent.com/boto/botocore/develop/botocore/data/partitions.json"
)
PARTITIONS_PATH = "partitions/partitions.json"
PARTITIONS_FORMAT = "1.1"
MAX_REGION_REGEX_LENGTH = 256

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = 1
GENERATOR = "scripts/refresh_agentcore_data.py"
USER_AGENT = "aws-data-snapshot-refresh/1 (python-urllib)"

MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_ZIP_MEMBER_BYTES = 8 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 60
FETCH_ATTEMPTS = 4
FETCH_WORKERS = 8
MAX_DRIFT_LINES_PER_FILE = 12

# What each stored form keeps. Everything else in the upstream file is dropped,
# so a field AWS adds later never changes a stored file until it is listed here.
TRANSFORMS: dict[str, str] = {
    "cfn-schema-v1": (
        "CloudFormation resource type schema reduced to typeName, properties, definitions, "
        "required, primaryIdentifier, readOnlyProperties, writeOnlyProperties and "
        "createOnlyProperties; inside property schemas only type, enum, const, default, "
        "pattern, $ref, items, properties, patternProperties, additionalProperties, required, "
        "oneOf, anyOf and allOf are kept. Everything else is dropped: descriptions, handler "
        "metadata, tagging, and additionalIdentifiers, which the analysis does not read (it "
        "takes what Ref returns from primaryIdentifier and the template reference page, and "
        "the Fn::GetAtt attributes from readOnlyProperties). "
        "Stored as canonical JSON (sorted keys, no insignificant whitespace, one trailing newline)."
    ),
    "cfn-return-values-v1": (
        "For each vendored resource type, the example value that the CloudFormation template "
        "reference page shows for Ref (null when the page shows none) and the attribute names "
        "it lists for Fn::GetAtt. No prose is stored. Canonical JSON."
    ),
    "iam-service-v2": (
        "IAM service reference reduced to Name, ServiceName, Version, Actions (Name, Resources, "
        "ActionConditionKeys, Annotations), Resources (Name, ARNFormats, ConditionKeys), "
        "ConditionKeys (Name, Types) and Operations (Name, AuthorizedActions with Service, Name "
        "and Context), which say which IAM actions authorize an API operation. The SDK method "
        "names of an operation and SupportedBy are dropped. Canonical JSON."
    ),
    "managed-policy-v1": (
        "One AWS managed policy as the managed policy reference page gives it: name, arn, "
        "default version, creation and last-edit time (UTC, ISO 8601) and the policy document. "
        "Canonical JSON."
    ),
    "aws-partitions-v1": (
        "botocore's partitions.json reduced to, for each partition, its id, the codes of the "
        "Regions it lists that its own regionRegex matches, which leaves out the global "
        "endpoints such as aws-global, and the dnsSuffix of its outputs, stored as url_suffix "
        "(what AWS::URLSuffix is in it). The descriptions of the Regions and every other "
        "output are dropped. Another format version, and a kept code that does not have the "
        "shape of a Region code (letters, hyphens and a final number), are errors. "
        "Canonical JSON."
    ),
    "managed-policy-index-v1": (
        "The names of the AWS managed policies that the managed policy reference lists, split "
        "by whether the document of the default version holds a statement with Effect Deny. "
        "The reference is not a list of every AWS managed policy: it leaves out deprecated "
        "policies and some others, so a name that is absent here is unknown, not customer "
        "managed. Canonical JSON."
    ),
}

_SCHEMA_TOP_KEYS = frozenset(
    {
        "typeName",
        "properties",
        "definitions",
        "required",
        "primaryIdentifier",
        "readOnlyProperties",
        "writeOnlyProperties",
        "createOnlyProperties",
    }
)
_SCHEMA_NODE_KEYS = frozenset({"type", "enum", "const", "default", "pattern", "$ref", "required"})
_SCHEMA_CHILD_KEYS = frozenset({"items", "additionalProperties"})
_SCHEMA_MAP_KEYS = frozenset({"properties", "patternProperties", "definitions"})
_SCHEMA_LIST_KEYS = frozenset({"oneOf", "anyOf", "allOf"})

_POLICY_NAME_RE = re.compile(r"[A-Za-z0-9+=,.@_-]{1,128}")
_TYPE_NAME_RE = re.compile(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+")
_SERVICE_RE = re.compile(r"[a-z0-9-]{1,64}")
_TAG_RE = re.compile(r"<[^>]*>")
_CODE_RE = re.compile(r'<code class="code">(.*?)</code>', re.S)
_TERM_RE = re.compile(r'<dt[^>]*>\s*<span class="term">\s*<code class="code">(.*?)</code>', re.S)
_PARTITION_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_REGION_CODE_RE = re.compile(r"[a-z]+(?:-[a-z]+)+-[0-9]+")
_DNS_SUFFIX_RE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*")
_LIST_LINK_RE = re.compile(r'href="\./([A-Za-z0-9+=,.@_-]+)\.html"')
_JSON_BLOCK_RE = re.compile(r'<code class="json\s*">(.*?)</code>', re.S)
_ARN_RE = re.compile(r'<code class="code">(arn:aws:iam::aws:policy/[A-Za-z0-9+=,.@_/-]+)</code>')
_VERSION_RE = re.compile(r"<b>Policy version:</b>\s*(v[0-9]+)\s*\(default\)")
_CREATED_RE = re.compile(r"<b>Creation time</b>:\s*([^<]+?)\s*<")
_EDITED_RE = re.compile(r"<b>Edited time:</b>\s*([^<]+?)\s*<")


class RefreshError(Exception):
    """The data could not be fetched, or was not in the shape this script reads."""


class DisallowedUrlError(RefreshError):
    """A URL is not an HTTPS URL on one of the allowed hosts."""


Fetch = Callable[[str], bytes]


@dataclass(frozen=True)
class Plan:
    """What to vendor."""

    cloudformation_prefixes: tuple[str, ...] = ("AWS::BedrockAgentCore::",)
    cloudformation_types: tuple[str, ...] = (
        "AWS::DynamoDB::Table",
        "AWS::ECR::Repository",
        "AWS::IAM::ManagedPolicy",
        "AWS::IAM::Policy",
        "AWS::IAM::Role",
        "AWS::IAM::RolePolicy",
        "AWS::KMS::Key",
        "AWS::Lambda::Function",
        "AWS::S3::Bucket",
        "AWS::SecretsManager::Secret",
    )
    iam_services: tuple[str, ...] = (
        "bedrock",
        "bedrock-agentcore",
        "dynamodb",
        "ecr",
        "iam",
        "kms",
        "lambda",
        "s3",
        "secretsmanager",
        "sts",
    )
    # Managed policies stored in full: the ones an agent execution role plausibly carries.
    managed_policy_documents: tuple[str, ...] = (
        "AWSKeyManagementServicePowerUser",
        "AWSLambdaBasicExecutionRole",
        "AWSLambda_FullAccess",
        "AWSLambda_ReadOnlyAccess",
        "AWSXRayDaemonWriteAccess",
        "AdministratorAccess",
        "AmazonBedrockFullAccess",
        "AmazonBedrockLimitedAccess",
        "AmazonBedrockReadOnly",
        "AmazonDynamoDBFullAccess",
        "AmazonDynamoDBFullAccess_v2",
        "AmazonDynamoDBReadOnlyAccess",
        "AmazonEC2ContainerRegistryFullAccess",
        "AmazonEC2ContainerRegistryPowerUser",
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEC2ContainerRegistryReadOnly",
        "AmazonS3FullAccess",
        "AmazonS3ReadOnlyAccess",
        "CloudWatchFullAccess",
        "CloudWatchFullAccessV2",
        "CloudWatchLogsFullAccess",
        "IAMFullAccess",
        "IAMReadOnlyAccess",
        "PowerUserAccess",
        "ReadOnlyAccess",
        "SecretsManagerReadWrite",
    )
    # Also stored in full: every managed policy whose name matches one of these.
    managed_policy_document_patterns: tuple[str, ...] = (r"AgentCore", r"^AgentRegistry")


DEFAULT_PLAN = Plan()


@dataclass(frozen=True)
class StoredFile:
    """One file of the snapshot and what the manifest says about it."""

    path: str
    data: bytes
    kind: str
    describes: str
    source_url: str
    transform: str
    source_member: str | None = None
    upstream_sha256: str | None = None

    def entry(self, retrieved: str) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "describes": self.describes,
            "source_url": self.source_url,
            "retrieved": retrieved,
            "transform": self.transform,
            "sha256": sha256_hex(self.data),
            "bytes": len(self.data),
        }
        if self.source_member is not None:
            entry["source_member"] = self.source_member
        if self.upstream_sha256 is not None:
            entry["upstream_sha256"] = self.upstream_sha256
        return entry


@dataclass(frozen=True)
class ManagedPolicyPage:
    name: str
    arn: str
    version: str
    created: str
    edited: str
    document: dict[str, Any]

    @property
    def has_deny(self) -> bool:
        statements = self.document.get("Statement")
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            raise RefreshError(f"managed policy {self.name}: the document has no Statement")
        return any(isinstance(s, dict) and s.get("Effect") == "Deny" for s in statements)


@dataclass
class CheckResult:
    integrity: list[str] = field(default_factory=list)
    drift: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.integrity and not self.drift


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------


def check_url(url: str) -> str:
    """Return ``url`` if it is an HTTPS URL on an allowed host, or raise."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise DisallowedUrlError(f"refusing {url!r}: not a valid URL ({exc})") from exc
    host = parts.hostname or ""
    if parts.scheme != "https":
        raise DisallowedUrlError(f"refusing {url!r}: only https URLs are fetched")
    if parts.username is not None or parts.password is not None:
        raise DisallowedUrlError(f"refusing {url!r}: a URL must not carry credentials")
    if port not in (None, 443):
        raise DisallowedUrlError(f"refusing {url!r}: only the default HTTPS port is used")
    if host not in ALLOWED_HOSTS:
        allowed = ", ".join(sorted(ALLOWED_HOSTS))
        raise DisallowedUrlError(f"refusing {url!r}: host {host!r} is not one of {allowed}")
    paths = ALLOWED_PATHS.get(host)
    if paths is not None and (parts.path not in paths or parts.query or parts.fragment):
        raise DisallowedUrlError(f"refusing {url!r}: only {', '.join(sorted(paths))} on {host}")
    return url


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when its target passes ``check_url``."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_https(url: str) -> bytes:
    """GET ``url`` without credentials. Transient failures are retried with backoff."""
    check_url(url)
    opener = urllib.request.build_opener(_AllowlistRedirects())
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    last = "no attempt was made"
    for attempt in range(FETCH_ATTEMPTS):
        if attempt:
            time.sleep(2.0**attempt)
        try:
            with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
                data: bytes = response.read(MAX_DOWNLOAD_BYTES + 1)
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
            if exc.code in (408, 500, 502, 503, 504):
                continue
            break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = str(exc)
            continue
        if len(data) > MAX_DOWNLOAD_BYTES:
            raise RefreshError(f"{url}: the response is larger than {MAX_DOWNLOAD_BYTES} bytes")
        return data
    raise RefreshError(f"{url}: {last}")


def offline_fetcher(root: Path) -> Fetch:
    """A fetcher that reads ``root/<host>/<path>`` and never opens a connection."""

    def fetch(url: str) -> bytes:
        parts = urllib.parse.urlsplit(check_url(url))
        relative = Path(parts.hostname or "", *[p for p in parts.path.split("/") if p])
        if ".." in relative.parts:
            raise DisallowedUrlError(f"refusing {url!r}: the path leaves the offline directory")
        try:
            return (root / relative).read_bytes()
        except OSError as exc:
            raise RefreshError(f"{url}: no offline copy at {root / relative} ({exc})") from exc

    return fetch


def _fetch_many(fetch: Fetch, urls: Sequence[str]) -> list[bytes]:
    pool = ThreadPoolExecutor(max_workers=FETCH_WORKERS)
    try:
        return list(pool.map(fetch, urls))
    finally:
        pool.shutdown(wait=True, cancel_futures=True)  # after a failure, do not fetch the rest


# ---------------------------------------------------------------------------
# Stored forms
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no insignificant whitespace, ASCII, one trailing newline."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return (text + "\n").encode("ascii")


def _load_json_object(raw: bytes, what: str) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RefreshError(f"{what}: not valid JSON ({exc})") from exc
    if not isinstance(value, dict):
        raise RefreshError(f"{what}: expected a JSON object")
    return value


def _prune_schema_node(node: Any) -> Any:
    """Keep the keywords ThreatCode reads; property names are never touched."""
    if not isinstance(node, dict):
        return node
    kept: dict[str, Any] = {}
    for key, value in node.items():
        if key in _SCHEMA_NODE_KEYS:
            kept[key] = value
        elif key in _SCHEMA_CHILD_KEYS:
            kept[key] = _prune_schema_node(value)
        elif key in _SCHEMA_MAP_KEYS and isinstance(value, dict):
            kept[key] = {name: _prune_schema_node(child) for name, child in value.items()}
        elif key in _SCHEMA_LIST_KEYS and isinstance(value, list):
            kept[key] = [_prune_schema_node(child) for child in value]
    return kept


def reduce_cfn_schema(raw: bytes, what: str) -> dict[str, Any]:
    schema = _load_json_object(raw, what)
    type_name = schema.get("typeName")
    if not isinstance(type_name, str) or not isinstance(schema.get("properties"), dict):
        raise RefreshError(f"{what}: not a CloudFormation resource type schema")
    reduced: dict[str, Any] = {}
    for key in sorted(_SCHEMA_TOP_KEYS & schema.keys()):
        value = schema[key]
        reduced[key] = (
            {name: _prune_schema_node(child) for name, child in value.items()}
            if key in _SCHEMA_MAP_KEYS and isinstance(value, dict)
            else value
        )
    return reduced


def _named(items: Any, what: str) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list) or not all(
        isinstance(item, dict) and isinstance(item.get("Name"), str) for item in items
    ):
        raise RefreshError(f"{what}: expected a list of named objects")
    return list(items)


def _reduce_iam_operations(operations: Any, what: str) -> list[dict[str, Any]]:
    """Each API operation with the IAM actions that authorize it; SDK method names are dropped."""
    reduced: list[dict[str, Any]] = []
    for operation in _named(operations, what):
        authorized: list[dict[str, Any]] = []
        for action in _named(operation.get("AuthorizedActions"), what):
            if not isinstance(action.get("Service"), str):
                raise RefreshError(f"{what}: operation {operation['Name']} has an odd action")
            kept: dict[str, Any] = {"Name": action["Name"], "Service": action["Service"]}
            context = action.get("Context")
            if context:
                if not isinstance(context, dict) or not all(
                    isinstance(values, list) and all(isinstance(value, str) for value in values)
                    for values in context.values()
                ):
                    raise RefreshError(
                        f"{what}: operation {operation['Name']} has an unreadable Context"
                    )
                kept["Context"] = context
            authorized.append(kept)
        reduced.append({"Name": operation["Name"], "AuthorizedActions": authorized})
    return reduced


def reduce_iam_service(raw: bytes, service: str) -> dict[str, Any]:
    what = f"IAM service reference for {service}"
    data = _load_json_object(raw, what)
    if data.get("Name") != service:
        raise RefreshError(f"{what}: the file describes {data.get('Name')!r}")
    actions = []
    for action in _named(data.get("Actions"), what):
        kept: dict[str, Any] = {"Name": action["Name"]}
        resources = _named(action.get("Resources"), what)
        if resources:
            kept["Resources"] = [{"Name": resource["Name"]} for resource in resources]
        if action.get("ActionConditionKeys"):
            kept["ActionConditionKeys"] = action["ActionConditionKeys"]
        if action.get("Annotations"):
            kept["Annotations"] = action["Annotations"]
        actions.append(kept)
    if not actions:
        raise RefreshError(f"{what}: the file lists no actions")
    resources_out = []
    for resource in _named(data.get("Resources"), what):
        kept = {"Name": resource["Name"], "ARNFormats": resource.get("ARNFormats", [])}
        if resource.get("ConditionKeys"):
            kept["ConditionKeys"] = resource["ConditionKeys"]
        resources_out.append(kept)
    condition_keys = [
        {"Name": key["Name"], "Types": key.get("Types", [])}
        for key in _named(data.get("ConditionKeys"), what)
    ]
    reduced: dict[str, Any] = {
        "Name": service,
        "Actions": actions,
        "Resources": resources_out,
        "ConditionKeys": condition_keys,
        "Operations": _reduce_iam_operations(data.get("Operations"), what),
    }
    for key in ("ServiceName", "Version"):
        if isinstance(data.get(key), str):
            reduced[key] = data[key]
    return reduced


def _text(fragment: str) -> str:
    return html.unescape(_TAG_RE.sub("", fragment)).strip()


def _iso_time(text: str, what: str) -> str:
    try:
        parsed = datetime.strptime(" ".join(text.split()), "%B %d, %Y, %H:%M UTC")
    except ValueError as exc:
        raise RefreshError(f"{what}: unreadable time {text!r}") from exc
    return parsed.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _one(pattern: re.Pattern[str], page: str, what: str, label: str) -> str:
    found = pattern.findall(page)
    if len(found) != 1:
        raise RefreshError(f"{what}: expected one {label}, found {len(found)}")
    return _text(str(found[0]))


def parse_managed_policy_page(raw: bytes, name: str) -> ManagedPolicyPage:
    """Read one page of the AWS managed policy reference."""
    what = f"managed policy page {name}"
    page = raw.decode("utf-8", errors="replace")
    if f'<h1 class="topictitle" id="{name}">' not in page:
        raise RefreshError(f"{what}: the page is not about this policy")
    arn = _one(_ARN_RE, page, what, "policy ARN")
    if arn.rsplit("/", 1)[-1] != name:
        raise RefreshError(f"{what}: the ARN {arn} names another policy")
    try:
        document = json.loads(_one(_JSON_BLOCK_RE, page, what, "JSON policy document"))
    except json.JSONDecodeError as exc:
        raise RefreshError(f"{what}: the policy document is not valid JSON ({exc})") from exc
    if not isinstance(document, dict) or "Statement" not in document:
        raise RefreshError(f"{what}: the policy document has no Statement")
    return ManagedPolicyPage(
        name=name,
        arn=arn,
        version=_one(_VERSION_RE, page, what, "default policy version"),
        created=_iso_time(_one(_CREATED_RE, page, what, "creation time"), what),
        edited=_iso_time(_one(_EDITED_RE, page, what, "edit time"), what),
        document=document,
    )


def parse_managed_policy_names(toc_raw: bytes, list_page_raw: bytes) -> list[str]:
    """Every policy name, from the table of contents, cross-checked with the list page."""
    toc = _load_json_object(toc_raw, "managed policy table of contents")
    sections = toc.get("contents")
    listing = next(
        (
            section
            for section in sections or []
            if isinstance(section, dict) and section.get("href") == "policy-list.html"
        ),
        None,
    )
    if listing is None or not isinstance(listing.get("contents"), list):
        raise RefreshError("managed policy table of contents: no policy list section")
    names: list[str] = []
    for item in listing["contents"]:
        title = item.get("title") if isinstance(item, dict) else None
        if not isinstance(title, str) or not _POLICY_NAME_RE.fullmatch(title):
            raise RefreshError(f"managed policy table of contents: unexpected entry {item!r}")
        if item.get("href") != f"{title}.html":
            raise RefreshError(f"managed policy table of contents: {title} has an odd link")
        names.append(title)
    if not names or len(set(names)) != len(names):
        raise RefreshError("managed policy table of contents: empty or repeated names")
    page = list_page_raw.decode("utf-8", errors="replace")
    start, end = page.find('id="main-col-body"'), page.find('id="main-col-footer"')
    if start < 0 or end < start:
        raise RefreshError("managed policy list page: no main column")
    listed = set(_LIST_LINK_RE.findall(page[start:end]))
    if listed != set(names):
        difference = sorted(listed ^ set(names))[:10]
        raise RefreshError(
            "the managed policy list page and the table of contents name different policies, "
            f"so the index would not hold all the reference lists: {', '.join(difference)}"
        )
    return sorted(names)


def cfn_reference_page(type_name: str) -> str:
    _, service, resource = type_name.split("::")
    return f"aws-resource-{service.lower()}-{resource.lower()}.html"


def parse_cfn_return_values(raw: bytes, type_name: str) -> dict[str, Any]:
    """The Ref example and the Fn::GetAtt attribute names of one reference page."""
    what = f"CloudFormation reference page of {type_name}"
    page = raw.decode("utf-8", errors="replace")
    if f">{type_name}</h1>" not in page:
        raise RefreshError(f"{what}: the page is not about this type")
    anchor = cfn_reference_page(type_name)[: -len(".html")] + "-return-values"
    start = page.find(f'<h2 id="{anchor}">')
    if start < 0:
        return {"ref_example": None, "getatt": []}
    end = page.find('id="main-col-footer"', start)
    section = page[start : end if end > start else len(page)]
    getatt_at = section.find(f'<h3 id="{anchor}-fn--getatt">')
    ref_part = section if getatt_at < 0 else section[:getatt_at]
    getatt_part = "" if getatt_at < 0 else section[getatt_at:]
    example: str | None = None
    marker = ref_part.find("For example:")
    if marker >= 0:
        found = _CODE_RE.search(ref_part, marker)
        example = _text(found.group(1)) if found else None
        if example is not None and example.startswith("{"):
            example = None  # a usage snippet such as { "Ref": "MyRole" }, not a value
    attributes = sorted({_text(term) for term in _TERM_RE.findall(getatt_part)})
    return {"ref_example": example or None, "getatt": attributes}


# ---------------------------------------------------------------------------
# Building the snapshot
# ---------------------------------------------------------------------------


def _schema_file_name(type_name: str) -> str:
    return type_name.replace("::", "-").lower() + ".json"


def _build_cloudformation(fetch: Fetch, plan: Plan) -> list[StoredFile]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(fetch(CFN_SCHEMA_ZIP_URL)))
    except zipfile.BadZipFile as exc:
        raise RefreshError(f"{CFN_SCHEMA_ZIP_URL}: not a zip archive ({exc})") from exc
    members = {info.filename: info for info in archive.infolist()}
    wanted = {_schema_file_name(type_name): type_name for type_name in plan.cloudformation_types}
    for prefix in plan.cloudformation_prefixes:
        member_prefix = prefix.replace("::", "-").lower()
        for name in members:
            if name.startswith(member_prefix) and name.endswith(".json"):
                wanted.setdefault(name, "")
    files: list[StoredFile] = []
    type_names: list[str] = []
    for member in sorted(wanted):
        info = members.get(member)
        if info is None:
            raise RefreshError(f"{CFN_SCHEMA_ZIP_URL}: no schema {member} for {wanted[member]}")
        if info.file_size > MAX_ZIP_MEMBER_BYTES:
            raise RefreshError(f"{CFN_SCHEMA_ZIP_URL}: {member} is larger than expected")
        raw = archive.read(info)
        schema = reduce_cfn_schema(raw, member)
        type_name = str(schema["typeName"])
        if not _TYPE_NAME_RE.fullmatch(type_name) or _schema_file_name(type_name) != member:
            raise RefreshError(f"{member}: unexpected type name {type_name!r}")
        if wanted[member] and wanted[member] != type_name:
            raise RefreshError(f"{member}: expected {wanted[member]}, found {type_name}")
        type_names.append(type_name)
        files.append(
            StoredFile(
                path=f"cloudformation/{member}",
                data=canonical_json(schema),
                kind="cloudformation-schema",
                describes=f"CloudFormation resource type schema of {type_name}",
                source_url=CFN_SCHEMA_ZIP_URL,
                source_member=member,
                transform="cfn-schema-v1",
                upstream_sha256=sha256_hex(raw),
            )
        )
    for prefix in plan.cloudformation_prefixes:
        if not any(type_name.startswith(prefix) for type_name in type_names):
            raise RefreshError(f"{CFN_SCHEMA_ZIP_URL}: no resource type starts with {prefix}")
    pages = _fetch_many(fetch, [CFN_REFERENCE_URL + cfn_reference_page(t) for t in type_names])
    return_values = {
        type_name: parse_cfn_return_values(page, type_name)
        for type_name, page in zip(type_names, pages)
    }
    files.append(
        StoredFile(
            path="cloudformation/return-values.json",
            data=canonical_json(return_values),
            kind="cloudformation-return-values",
            describes=(
                "Ref example and Fn::GetAtt attribute names that the CloudFormation template "
                "reference documents for each vendored resource type"
            ),
            source_url=CFN_REFERENCE_URL,
            transform="cfn-return-values-v1",
        )
    )
    return files


def _build_iam(fetch: Fetch, plan: Plan) -> list[StoredFile]:
    files: list[StoredFile] = []
    for service in sorted(plan.iam_services):
        if not _SERVICE_RE.fullmatch(service):
            raise RefreshError(f"unexpected IAM service prefix {service!r}")
        url = IAM_REFERENCE_URL.format(service=service)
        raw = fetch(url)
        files.append(
            StoredFile(
                path=f"iam/{service}.json",
                data=canonical_json(reduce_iam_service(raw, service)),
                kind="iam-service-reference",
                describes=(
                    f"IAM actions, resource types with ARN formats, condition keys and API "
                    f"operations with their authorizing actions of the {service} service prefix"
                ),
                source_url=url,
                transform="iam-service-v2",
                upstream_sha256=sha256_hex(raw),
            )
        )
    return files


def _build_managed_policies(fetch: Fetch, plan: Plan) -> list[StoredFile]:
    names = parse_managed_policy_names(
        fetch(MANAGED_POLICY_URL + "toc-contents.json"),
        fetch(MANAGED_POLICY_URL + "policy-list.html"),
    )
    raw_pages = _fetch_many(fetch, [f"{MANAGED_POLICY_URL}{name}.html" for name in names])
    pages = [parse_managed_policy_page(raw, name) for name, raw in zip(names, raw_pages)]
    patterns = [re.compile(pattern) for pattern in plan.managed_policy_document_patterns]
    in_full = set(plan.managed_policy_documents)
    missing = sorted(in_full - set(names))
    if missing:
        raise RefreshError(
            "these managed policies are to be stored in full but are not in the AWS managed "
            f"policy reference: {', '.join(missing)}"
        )
    in_full.update(name for name in names if any(p.search(name) for p in patterns))
    files = [
        StoredFile(
            path=f"managed_policies/documents/{page.name}.json",
            data=canonical_json(
                {
                    "name": page.name,
                    "arn": page.arn,
                    "version": page.version,
                    "created": page.created,
                    "edited": page.edited,
                    "document": page.document,
                }
            ),
            kind="managed-policy",
            describes=f"AWS managed policy {page.name}: document of the default version",
            source_url=f"{MANAGED_POLICY_URL}{page.name}.html",
            transform="managed-policy-v1",
        )
        for page in pages
        if page.name in in_full
    ]
    index = {
        "allow_only": [page.name for page in pages if not page.has_deny],
        "has_deny": [page.name for page in pages if page.has_deny],
    }
    files.append(
        StoredFile(
            path="managed_policies/index.json",
            data=canonical_json(index),
            kind="managed-policy-index",
            describes=(
                f"The {len(pages)} AWS managed policies that the managed policy reference "
                "lists, split by whether the default version holds a Deny statement; read "
                "from each policy's own page on the retrieval date. Not every AWS managed "
                "policy: the reference leaves out deprecated policies and some others"
            ),
            source_url=MANAGED_POLICY_URL + "toc-contents.json",
            transform="managed-policy-index-v1",
        )
    )
    return files


def reduce_partitions(raw: bytes, what: str) -> dict[str, Any]:
    """botocore's ``partitions.json`` reduced to what the analysis reads (``aws-partitions-v1``).

    For each partition its id, the codes of the Regions it lists that its own
    ``regionRegex`` matches, which leaves out the global endpoints such as ``aws-global``,
    and the ``dnsSuffix`` of its ``outputs``. A file of another format version, a
    partition without these, and a kept code that does not have the shape of a Region
    code (letters, hyphens, and a number at the end, which the analysis relies on) are
    errors, so that a change of form is reported and never read as fewer Regions.
    """
    data = _load_json_object(raw, what)
    if data.get("version") != PARTITIONS_FORMAT:
        raise RefreshError(
            f"{what}: format version {data.get('version')!r}, this script reads "
            f"{PARTITIONS_FORMAT!r}"
        )
    items = data.get("partitions")
    if not isinstance(items, list) or not items:
        raise RefreshError(f"{what}: no list of partitions")
    reduced: dict[str, Any] = {}
    for item in items:
        if not isinstance(item, dict):
            raise RefreshError(f"{what}: a partition is not an object")
        partition = item.get("id")
        if not isinstance(partition, str) or not _PARTITION_RE.fullmatch(partition):
            raise RefreshError(f"{what}: unexpected partition id {partition!r}")
        if partition in reduced:
            raise RefreshError(f"{what}: partition {partition} is listed twice")
        regex, regions, outputs = item.get("regionRegex"), item.get("regions"), item.get("outputs")
        if not isinstance(regex, str) or len(regex) > MAX_REGION_REGEX_LENGTH:
            raise RefreshError(f"{what}: partition {partition} has no regionRegex")
        try:
            pattern = re.compile(regex)
        except re.error as exc:
            raise RefreshError(
                f"{what}: the regionRegex of {partition} is not one ({exc})"
            ) from exc
        if not isinstance(regions, dict) or not isinstance(outputs, dict):
            raise RefreshError(f"{what}: partition {partition} has no regions or outputs")
        suffix = outputs.get("dnsSuffix")
        if not isinstance(suffix, str) or not _DNS_SUFFIX_RE.fullmatch(suffix):
            raise RefreshError(f"{what}: unexpected dnsSuffix {suffix!r} of {partition}")
        codes = sorted(
            code for code in regions if isinstance(code, str) and pattern.fullmatch(code)
        )
        if not codes:
            raise RefreshError(f"{what}: partition {partition} lists no Region")
        for code in codes:
            if not _REGION_CODE_RE.fullmatch(code):
                raise RefreshError(
                    f"{what}: {code!r} of {partition} does not have the shape of a Region code"
                )
        reduced[partition] = {"regions": codes, "url_suffix": suffix}
    if "aws" not in reduced:
        raise RefreshError(f"{what}: no partition aws")
    return reduced


def _build_partitions(fetch: Fetch) -> list[StoredFile]:
    raw = fetch(PARTITIONS_URL)
    return [
        StoredFile(
            path=PARTITIONS_PATH,
            data=canonical_json(reduce_partitions(raw, PARTITIONS_URL)),
            kind="aws-partitions",
            describes=(
                "The AWS partitions, the codes of the Regions each lists and its URL suffix, as "
                "botocore's partitions.json lists them"
            ),
            source_url=PARTITIONS_URL,
            transform="aws-partitions-v1",
            upstream_sha256=sha256_hex(raw),
        )
    ]


def build_snapshot(fetch: Fetch, plan: Plan = DEFAULT_PLAN) -> list[StoredFile]:
    """Download everything in ``plan`` and return the files to store, sorted by path."""
    files = [
        *_build_cloudformation(fetch, plan),
        *_build_iam(fetch, plan),
        *_build_managed_policies(fetch, plan),
        *_build_partitions(fetch),
    ]
    files.sort(key=lambda stored: stored.path)
    paths = [stored.path for stored in files]
    if len(set(paths)) != len(paths):
        raise RefreshError("two snapshot files have the same path")
    return files


def build_manifest(files: Sequence[StoredFile], retrieved: str) -> bytes:
    used = sorted({stored.transform for stored in files})
    manifest = {
        "format": MANIFEST_FORMAT,
        "generated_by": GENERATOR,
        "retrieved": retrieved,
        "allowed_hosts": sorted(ALLOWED_HOSTS),
        "allowed_paths": {host: sorted(paths) for host, paths in sorted(ALLOWED_PATHS.items())},
        "transforms": {name: TRANSFORMS[name] for name in used},
        "total_bytes": sum(len(stored.data) for stored in files),
        "files": [stored.entry(retrieved) for stored in files],
    }
    text = json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=True)
    return (text + "\n").encode("ascii")


# ---------------------------------------------------------------------------
# Writing and checking
# ---------------------------------------------------------------------------


def _read_manifest(data_dir: Path) -> dict[str, dict[str, Any]]:
    """The manifest entries of ``data_dir`` by path; empty when there is no manifest."""
    path = data_dir / MANIFEST_NAME
    if not path.is_file():
        return {}
    manifest = _load_json_object(path.read_bytes(), str(path))
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise RefreshError(f"{path}: no file list")
    by_path: dict[str, dict[str, Any]] = {}
    for entry in entries:
        relative = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(relative, str) or not _is_safe_relative(relative):
            raise RefreshError(f"{path}: unexpected entry {entry!r}")
        by_path[relative] = entry
    return by_path


def _is_safe_relative(relative: str) -> bool:
    parts = relative.split("/")
    return (
        bool(relative)
        and not relative.startswith("/")
        and all(part not in ("", ".", "..") and "\\" not in part for part in parts)
    )


def _stored_paths(data_dir: Path) -> set[str]:
    if not data_dir.is_dir():
        return set()
    return {
        path.relative_to(data_dir).as_posix()
        for path in data_dir.rglob("*")
        if path.is_file() and path.name != MANIFEST_NAME
    }


def write_snapshot(data_dir: Path, files: Sequence[StoredFile], retrieved: str) -> None:
    """Write every file and the manifest; remove files an earlier manifest listed."""
    stale = set(_read_manifest(data_dir)) - {stored.path for stored in files}
    for stored in files:
        if not _is_safe_relative(stored.path):
            raise RefreshError(f"unsafe snapshot path {stored.path!r}")
        target = data_dir / stored.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(stored.data)
    for relative in sorted(stale):
        (data_dir / relative).unlink(missing_ok=True)
    (data_dir / MANIFEST_NAME).write_bytes(build_manifest(files, retrieved))


def _leaves(value: Any, prefix: str = "") -> Iterator[str]:
    """Flatten JSON into ``path=value`` lines; list items with a Name are keyed by it."""
    if isinstance(value, dict):
        for key in sorted(value):
            yield from _leaves(value[key], f"{prefix}/{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, dict) and isinstance(item.get("Name"), str):
                yield from _leaves(item, f"{prefix}[{item['Name']}]")
            elif isinstance(item, (dict, list)):
                yield from _leaves(item, f"{prefix}[{index}]")
            else:
                yield f"{prefix}[]={json.dumps(item)}"
    else:
        yield f"{prefix}={json.dumps(value)}"


def describe_change(old: bytes, new: bytes) -> list[str]:
    """A short list of what differs between two stored JSON files."""
    try:
        before, after = set(_leaves(json.loads(old))), set(_leaves(json.loads(new)))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ["  (not comparable as JSON)"]
    lines = [f"  - {leaf}" for leaf in sorted(before - after)]
    lines += [f"  + {leaf}" for leaf in sorted(after - before)]
    if len(lines) > MAX_DRIFT_LINES_PER_FILE:
        more = len(lines) - MAX_DRIFT_LINES_PER_FILE
        lines = [*lines[:MAX_DRIFT_LINES_PER_FILE], f"  ... and {more} more differences"]
    return [line if len(line) <= 240 else line[:237] + "..." for line in lines]


def check_snapshot(data_dir: Path, files: Sequence[StoredFile]) -> CheckResult:
    """Compare ``data_dir`` with its own manifest and with a freshly built snapshot."""
    result = CheckResult()
    recorded = _read_manifest(data_dir)
    if not recorded:
        result.integrity.append(f"{data_dir / MANIFEST_NAME}: missing or empty manifest")
    on_disk = _stored_paths(data_dir)
    for relative in sorted(on_disk - set(recorded)):
        result.integrity.append(f"{relative}: stored but not listed in the manifest")
    stored_bytes: dict[str, bytes] = {}
    for relative, entry in sorted(recorded.items()):
        if relative not in on_disk:
            result.integrity.append(f"{relative}: listed in the manifest but not stored")
            continue
        stored_bytes[relative] = (data_dir / relative).read_bytes()
        if sha256_hex(stored_bytes[relative]) != entry.get("sha256"):
            result.integrity.append(f"{relative}: the stored bytes do not match the manifest")
    fresh = {stored.path: stored for stored in files}
    for relative in sorted(set(recorded) - set(fresh)):
        result.drift.append(f"{relative}: no longer part of the snapshot")
    for relative, stored in sorted(fresh.items()):
        if relative not in recorded:
            result.drift.append(f"{relative}: new, {stored.describes}")
        elif sha256_hex(stored.data) != recorded[relative].get("sha256"):
            result.drift.append(
                f"{relative}: changed upstream since {recorded[relative].get('retrieved')}"
            )
            if relative in stored_bytes:
                result.drift.extend(describe_change(stored_bytes[relative], stored.data))
    return result


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def default_data_dir() -> Path:
    root = Path(__file__).resolve().parent.parent
    return root / "src" / "threatcode" / "agentcore" / "data" / "snapshots"


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Refresh or check the AWS data snapshots vendored for the AgentCore rules.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="report differences between the stored snapshot and AWS, and write nothing",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=default_data_dir(),
        help="snapshot directory (default: the one inside the package)",
    )
    parser.add_argument(
        "--offline-from",
        type=Path,
        default=None,
        metavar="DIR",
        help="read every URL from DIR/<host>/<path> instead of the network",
    )
    parser.add_argument(
        "--date",
        default=None,
        metavar="YYYY-MM-DD",
        help="retrieval date to record (default: today, UTC)",
    )
    return parser.parse_args(argv)


def _print(lines: Iterable[str], stream: IO[str]) -> None:
    for line in lines:
        print(line, file=stream)


def run(
    argv: Sequence[str] | None = None,
    *,
    plan: Plan = DEFAULT_PLAN,
    fetch: Fetch | None = None,
    out: IO[str] | None = None,
    err: IO[str] | None = None,
) -> int:
    """Run the command line; ``plan`` and ``fetch`` exist so tests need no network."""
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    args = _parse_args(argv)
    retrieved = args.date or _today()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", retrieved):
        print(f"error: --date must look like 2026-01-31, got {retrieved!r}", file=err)
        return 2
    if fetch is None:
        fetch = offline_fetcher(args.offline_from) if args.offline_from else fetch_https
    try:
        files = build_snapshot(fetch, plan)
        if args.check:
            result = check_snapshot(args.data_dir, files)
        else:
            write_snapshot(args.data_dir, files, retrieved)
    except RefreshError as exc:
        print(f"error: {exc}", file=err)
        return 2
    total = sum(len(stored.data) for stored in files)
    if not args.check:
        print(f"wrote {len(files)} files, {total} bytes, to {args.data_dir}", file=out)
        return 0
    if result.clean:
        print(f"no drift: {len(files)} files, {total} bytes, match AWS", file=out)
        return 0
    if result.integrity:
        print("The stored snapshot does not match its own manifest:", file=out)
        _print(result.integrity, out)
    if result.drift:
        print("AWS serves different data than the stored snapshot:", file=out)
        _print(result.drift, out)
        print(f"Run {GENERATOR} without --check, review the diff and commit it.", file=out)
    return 1


if __name__ == "__main__":
    sys.exit(run())
