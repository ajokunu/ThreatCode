# ThreatCode Threat Model Report

**Scanned resources:** 1
**Total threats:** 2
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 2 |

## Elevation Of Privilege

### :yellow_circle: Pod uses default service account

**Severity:** Medium | **Resource:** `kubernetes_deployment.production.secure-app` | **Source:** rule
**MITRE ATT&CK:** T1078

The pod uses the default service account. Default service accounts may have overly broad permissions in some cluster configurations.

> **Mitigation:** Create and use a dedicated service account with minimal permissions.

### :yellow_circle: Container without seccomp profile

**Severity:** Medium | **Resource:** `kubernetes_deployment.production.secure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

No seccomp profile is configured for the pod or container. System calls are not restricted, expanding the attack surface.

> **Mitigation:** Set seccomp profile to RuntimeDefault or a custom profile.
