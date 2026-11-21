# Security

ThreatCode is designed to be safe in enterprise environments with strict security requirements. This page documents the security controls built in to the tool itself.

---

## Code Safety

### No `eval()` Policy

The rule condition evaluator uses explicit Python comparison functions for every operator (`equals`, `contains`, `matches_any`, etc.). There is no `eval()`, `exec()`, `compile()`, `pickle`, or `marshal` anywhere in the codebase. Unknown operators fail closed (return False rather than raising).

### YAML `safe_load` Only

All YAML parsing uses PyYAML's safe loaders, so there is no arbitrary Python object deserialization.
Rule and config files are read with the standard tags of `yaml.safe_load()` and nothing more.
ThreatCode resolves their merge keys (`<<`) itself, under a budget, so a rule file means the same on every supported PyYAML release and a merge bomb is rejected.
Scanned input is read with a `SafeLoader` subclass that adds an exact allowlist of CloudFormation short-form tags such as `!Ref` and `!GetAtt`, and rejects every other tag.

### Rule File Sandboxing

| Control | Value |
|---------|-------|
| Max file size | 1 MB |
| Max rules per file | 100 |
| Max total rules (all files) | 1000 |
| Symlinks in extra rule paths | Blocked |
| Rule ID uniqueness | Enforced globally |
| MITRE ID validation | Against known TECHNIQUE_DB and TACTIC_DB |

### LLM Response Handling

LLM responses are parsed as JSON only — never executed or passed to `eval()`. The schema is validated before any field is used. Unknown MITRE IDs are rejected. Unknown resource addresses from LLM output are capped at 0.5 confidence.

---

## SSRF Protection

All outbound HTTP calls (LLM API, registry API, vulnerability DB download) validate the resolved hostname against:

- Loopback (`127.0.0.0/8`, `::1`)
- Private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
- Link-local (`169.254.0.0/16`, `fe80::/10`) — including AWS EC2 metadata endpoint
- Multicast and reserved ranges
- Unspecified address (`0.0.0.0`)
- IPv4-mapped IPv6 addresses

Validation uses DNS resolution + Python's `ipaddress` module so no private address reachable by hostname can be called (cloud metadata endpoint: `169.254.169.254`).

LLM base URLs must also use HTTPS.

The `ollama` and `local` LLM providers can opt in to local model servers with `llm.allow_local_network: true`.
The opt-in accepts loopback, private and shared (`100.64.0.0/10`) addresses over plain HTTP or HTTPS.
Link-local, multicast, reserved and unspecified addresses stay blocked, plain HTTP to a public address is rejected, and redirects always get the strict default check.
The `openai` and `anthropic` providers reject the option.
ThreatCode reads it only from a `--config` file, because the whole `llm` section is stripped from auto-discovered configs.

Container registry connections additionally support `--insecure` for HTTP (opt-in only).

---

## Data Redaction

Before any data is sent to an external LLM:

1. A regex pass replaces AWS account IDs, ARNs, IPv4/IPv6 addresses, and email addresses with placeholders
2. Fields named in the sensitive key list are redacted (`secret`, `password`, `token`, `api_key`, `access_key`, `secret_key`, `connection_string`, `credentials`, `private_key`, `certificate`, and more)
3. A bidirectional mapping table is maintained — placeholders are reversed back into real values in the LLM's output

Placeholder format: `__REDACTED_ARN_1__` (or `__HASH_a1b2c3d4__` if hash strategy is configured).

**API keys should be passed via environment variable**, not stored in `.threatcode.yml`. ThreatCode warns to stderr if `api_key` is found in a config file.

---

## Prompt Injection Hardening

- Rule IDs are sanitized before inclusion in LLM prompts
- Graph data is wrapped in XML-style delimiters to separate it from instructions
- Bidirectional Unicode override characters (U+200E–U+202E, U+2066–U+2069) are stripped from all prompt content
- LLM response length is capped at 512 KB
- Maximum 100 threats per LLM response

---

## OCI Layer Extraction Security

When pulling container images:

- **Digest verification**: Every downloaded layer blob has its SHA-256 hash verified against the manifest before extraction
- **Path traversal protection**: Tar entries containing `..` path components are rejected before any normalization, preventing writes outside the extraction root
- **Symlink restrictions**: Symlinks are created but their targets are not followed during extraction to prevent TOCTOU issues
- **Size limits**: 2 GB per layer, 10 GB total extraction, 500K files maximum

---

## Configuration Security

**Auto-discovered configs** (`.threatcode.yml` in CWD or `~/.threatcode.yml`) are restricted to safe fields only:
- Allowed: `min_severity`, `output_format`, `no_llm`, `dry_run`, `redaction`
- Stripped with warning: `llm.api_key`, `llm.base_url`, `extra_rule_paths`

The `CI` environment variable disables home-directory config discovery in CI environments.

Use explicit `--config` for full config control.

---

## Input Validation

- IaC files larger than 50 MB are rejected
- Every YAML and JSON input is read by one hardened loader (`parsers/loading.py`): the file a scan is given, the templates a Helm chart renders to, and the lockfiles that the lockfile parser loads itself (`pubspec.lock`, `Pipfile.lock`, `composer.lock`, `conan.lock`)
- The loader works under a node budget of one value per input character, never fewer than 100,000, and stops with an error when the budget is spent
- YAML aliases are counted when the loaded data is copied into a plain tree, before any parser sees it, so an alias bomb ("billion laughs") is cut off after work proportional to the size of the file
- YAML merge keys (`<<`) are counted while the file is loaded, because the YAML library expands them itself: every key-value pair a merge copies is charged against the same budget, so a chain of mappings that each merge the previous one twice is cut off as well
- A value that contains itself through an alias is rejected, and so is input nested more than 200 levels deep
- YAML tags are limited to the CloudFormation intrinsic function tags; any other tag is an error, and no tag can construct a Python object
- Mapping keys are turned into text as each mapping is built, and a `!!set` is built as a sorted list, so integer keys chosen to share one hash value cost no more than any other keys; in the YAML library they took time that grows with the square of their number (a 0.9 MB file took 9 seconds)
- An integer written with more than 1,000 characters is rejected, because converting one takes time that grows with the square of its length, in decimal and in base 60 (a single number of 0.6 MB with `:` separated parts took 36 seconds)
- A `%TAG` directive whose prefix is longer than 64 characters is rejected, because the YAML library writes the prefix out again in the tag of every node that uses it, so memory grows with the square of the size of the file (a 270 KB file took 1.7 GB), and no tag the loader accepts is that long
- The fallback that reads a Helm chart when the Helm CLI is not installed strips template directives in time proportional to the size of each template; a long line of unclosed directives took time that grows with the square of its length (40 KB took 3.7 seconds)
- Not covered: the YAML library spends time on every token in proportion to how deeply flow collections (`[...]`, `{...}`) are nested around it, so a file of collections nested 190 levels deep loads about five times slower per byte than a flat one, and one nested 450 levels deep, which is refused once it is loaded, about ten times slower; the time still grows in step with the size of the file, and the library cannot load more than a few hundred levels
- Not covered: the YAML library builds an object for every value before a parser sees any of them, at 150 to 350 bytes of memory and 3 to 5 microseconds for each byte of densely written input, so a YAML file at the 50 MB limit can need more than 8 GB and several minutes; that cost grows in step with the size of the file, and the size limit is the only bound on it
- LLM prompts are capped at 256 KB
- LLM `max_tokens` is clamped to `[1, 8192]`
- API timeouts enforced: 120 seconds
- Graph node limit: 10,000 (error), edge limit: 50,000 (warn and skip)

---

## Dependency Audit

Run a vulnerability scan on ThreatCode's own dependencies:

```bash
pip-audit --strict -r requirements.txt
```

All CI runs include `pip-audit --strict` as a required gate.

---

## Reporting Security Issues

Please report security vulnerabilities via GitHub Issues (tag: `security`). Do not include exploit code in public issues.
