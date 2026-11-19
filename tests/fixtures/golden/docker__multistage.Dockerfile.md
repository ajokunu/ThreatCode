# ThreatCode Threat Model Report

**Scanned resources:** 15
**Total threats:** 2
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :blue_circle: Low | 2 |

## Elevation Of Privilege

### :blue_circle: COPY without --chown flag

**Severity:** Low | **Resource:** `dockerfile.copy.2` | **Source:** rule
**MITRE ATT&CK:** T1611

A COPY instruction does not use the --chown flag. Files are copied with root ownership, which may be inappropriate.

> **Mitigation:** Use --chown=user:group with COPY to set proper file ownership.

### :blue_circle: COPY without --chown flag

**Severity:** Low | **Resource:** `dockerfile.copy.4` | **Source:** rule
**MITRE ATT&CK:** T1611

A COPY instruction does not use the --chown flag. Files are copied with root ownership, which may be inappropriate.

> **Mitigation:** Use --chown=user:group with COPY to set proper file ownership.
