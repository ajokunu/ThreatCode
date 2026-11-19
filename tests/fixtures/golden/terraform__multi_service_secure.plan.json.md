# ThreatCode Threat Model Report

**Scanned resources:** 22
**Total threats:** 1
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |

## Tampering

### :orange_circle: Trust boundary crossing: internet -\> private

**Severity:** High | **Resource:** `aws_internet_gateway.igw` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_internet_gateway.igw \(internet zone\) to aws_vpc.secure_vpc \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.
