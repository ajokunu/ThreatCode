# ThreatCode Threat Model Report

**Scanned resources:** 16
**Total threats:** 17
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 2 |
| :orange_circle: High | 4 |
| :yellow_circle: Medium | 3 |
| :blue_circle: Low | 8 |

## Denial Of Service

### :blue_circle: apt-get install without --no-install-recommends

**Severity:** Low | **Resource:** `dockerfile.run.3` | **Source:** rule
**MITRE ATT&CK:** T1195.002

apt-get install is used without --no-install-recommends, pulling unnecessary packages that increase image size and attack surface.

> **Mitigation:** Add --no-install-recommends to apt-get install commands.

### :blue_circle: Missing HEALTHCHECK instruction

**Severity:** Low | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1499

The Dockerfile does not include a HEALTHCHECK instruction. Without health checks, container orchestrators cannot detect unhealthy containers.

> **Mitigation:** Add a HEALTHCHECK instruction to enable container health monitoring.

## Elevation Of Privilege

### :orange_circle: No non-root USER instruction

**Severity:** High | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1611

The Dockerfile does not contain a USER instruction to switch from root. Containers will run as root by default, increasing attack surface.

> **Mitigation:** Add a USER instruction to run the container as a non-root user.

### :yellow_circle: sudo used in RUN instruction

**Severity:** Medium | **Resource:** `dockerfile.run.5` | **Source:** rule
**MITRE ATT&CK:** T1611

The RUN instruction uses sudo, which is unnecessary in Docker \(commands already run as root by default during build\).

> **Mitigation:** Remove sudo from RUN instructions. Docker builds run as root by default.

### :blue_circle: COPY without --chown flag

**Severity:** Low | **Resource:** `dockerfile.copy.8` | **Source:** rule
**MITRE ATT&CK:** T1611

A COPY instruction does not use the --chown flag. Files are copied with root ownership, which may be inappropriate.

> **Mitigation:** Use --chown=user:group with COPY to set proper file ownership.

### :blue_circle: COPY without --chown flag

**Severity:** Low | **Resource:** `dockerfile.copy.9` | **Source:** rule
**MITRE ATT&CK:** T1611

A COPY instruction does not use the --chown flag. Files are copied with root ownership, which may be inappropriate.

> **Mitigation:** Use --chown=user:group with COPY to set proper file ownership.

### :blue_circle: Privileged port exposed

**Severity:** Low | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1611

A port below 1024 is exposed, requiring elevated privileges.

> **Mitigation:** Use non-privileged ports \(\>= 1024\) when possible.

## Information Disclosure

### :red_circle: Secret-looking ARG variable

**Severity:** Critical | **Resource:** `dockerfile.arg.1` | **Source:** rule
**MITRE ATT&CK:** T1552.001

An ARG instruction contains a key that looks like it holds a secret. Build args are visible in image history.

> **Mitigation:** Use Docker BuildKit secrets \(--mount=type=secret\) instead of ARG.

### :red_circle: Secret-looking ENV or ARG variable

**Severity:** Critical | **Resource:** `dockerfile.env.2` | **Source:** rule
**MITRE ATT&CK:** T1552.001

An ENV or ARG instruction contains a key that looks like it holds a secret \(password, token, key, etc.\). Secrets in ENV/ARG are visible in image history and container inspection.

> **Mitigation:** Use Docker BuildKit secrets \(--mount=type=secret\) or runtime secret management instead of ENV/ARG for sensitive values.

### :orange_circle: Sensitive file added to image

**Severity:** High | **Resource:** `dockerfile.add.7` | **Source:** rule
**MITRE ATT&CK:** T1552.001

A private key or certificate file is added via ADD instruction.

> **Mitigation:** Use Docker BuildKit secrets or multi-stage builds.

### :orange_circle: Sensitive file copied into image

**Severity:** High | **Resource:** `dockerfile.copy.8` | **Source:** rule
**MITRE ATT&CK:** T1552.001

A private key, certificate, or environment file is being copied into the image. These secrets will persist in the image layers.

> **Mitigation:** Use Docker BuildKit secrets or multi-stage builds to avoid embedding sensitive files in the final image.

### :yellow_circle: SSH port 22 exposed

**Severity:** Medium | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1021

Port 22 \(SSH\) is exposed in the Dockerfile. SSH in containers is an anti-pattern and increases attack surface.

> **Mitigation:** Remove port 22 exposure. Use docker exec or kubectl exec instead of SSH.

## Tampering

### :orange_circle: curl piped to shell in RUN instruction

**Severity:** High | **Resource:** `dockerfile.run.4` | **Source:** rule
**MITRE ATT&CK:** T1195.002

A RUN instruction pipes curl or wget output to a shell. This pattern executes remote code without verification.

> **Mitigation:** Download files first, verify checksums, then execute.

### :yellow_circle: Base image uses latest or unspecified tag

**Severity:** Medium | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1195.002

The base image uses the 'latest' tag or no tag at all. This makes builds non-reproducible and may pull vulnerable versions.

> **Mitigation:** Pin the base image to a specific version tag or SHA256 digest.

### :blue_circle: ADD used for local files instead of COPY

**Severity:** Low | **Resource:** `dockerfile.add.6` | **Source:** rule
**MITRE ATT&CK:** T1195.002

The ADD instruction is used for local file copying. ADD has unexpected behaviors like auto-extracting archives. COPY is more transparent and predictable.

> **Mitigation:** Use COPY instead of ADD for local files. Use ADD only for URLs or auto-extraction.

### :blue_circle: ADD used for local files instead of COPY

**Severity:** Low | **Resource:** `dockerfile.add.7` | **Source:** rule
**MITRE ATT&CK:** T1195.002

The ADD instruction is used for local file copying. ADD has unexpected behaviors like auto-extracting archives. COPY is more transparent and predictable.

> **Mitigation:** Use COPY instead of ADD for local files. Use ADD only for URLs or auto-extraction.

### :blue_circle: No WORKDIR set

**Severity:** Low | **Resource:** `dockerfile.image.summary` | **Source:** rule
**MITRE ATT&CK:** T1565.001

The Dockerfile does not set a WORKDIR instruction. Commands will execute in the root directory, which may cause unexpected behavior.

> **Mitigation:** Add a WORKDIR instruction to set an explicit working directory.
