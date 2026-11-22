# ThreatCode Threat Model Report

**Scanned resources:** 5
**Total threats:** 11
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 1 |
| :orange_circle: High | 4 |
| :yellow_circle: Medium | 6 |

## Elevation Of Privilege

### :red_circle: IAM policy with wildcard actions

**Severity:** Critical | **Resource:** `WildcardPolicy` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The IAM policy grants wildcard \(*\) actions, providing unrestricted access to AWS services. This violates least privilege and could allow an attacker to escalate privileges across the account.

> **Mitigation:** Replace wildcard actions with specific, scoped actions following the principle of least privilege. Use AWS Access Analyzer to identify required permissions.

### :orange_circle: IAM role with overly broad assume role policy

**Severity:** High | **Resource:** `OverpermissiveRole` | **Source:** rule
**MITRE ATT&CK:** T1078.004, T1098

The IAM role's trust policy allows assumption by overly broad principals \(e.g., all accounts, all services\). This could allow unintended entities to assume the role.

> **Mitigation:** Restrict the assume role policy to specific, known principals. Use conditions \(e.g., aws:SourceAccount, aws:SourceArn\) to further limit role assumption.

## Information Disclosure

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `UnencryptedBucket` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `PublicBucket` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: RDS instance without encryption at rest

**Severity:** High | **Resource:** `PublicDatabase` | **Source:** rule
**MITRE ATT&CK:** T1530

The RDS instance does not have storage encryption enabled. Data stored in the database can be read if the underlying storage is compromised.

> **Mitigation:** Enable storage encryption using AWS KMS. Note: encryption must be enabled at creation time and cannot be added to existing instances without migration.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `UnencryptedBucket` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `PublicBucket` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `UnencryptedBucket` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `PublicBucket` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: RDS instance without automated backups

**Severity:** Medium | **Resource:** `PublicDatabase` | **Source:** rule
**MITRE ATT&CK:** T1485

The RDS instance has backup retention set to 0 or not configured. Without backups, data loss from deletion or corruption cannot be recovered.

> **Mitigation:** Set backup_retention_period to at least 7 days. Enable automated backups and consider cross-region backup replication.

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `PublicDatabase` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from PublicDatabase \(private zone\) to UnencryptedBucket \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.
