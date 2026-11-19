# ThreatCode Threat Model Report

**Scanned resources:** 7
**Total threats:** 15
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 3 |
| :orange_circle: High | 5 |
| :yellow_circle: Medium | 6 |
| :blue_circle: Low | 1 |

## Elevation Of Privilege

### :red_circle: IAM policy with wildcard actions

**Severity:** Critical | **Resource:** `aws_iam_policy.s3_full` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The IAM policy grants wildcard \(*\) actions, providing unrestricted access to AWS services. This violates least privilege and could allow an attacker to escalate privileges across the account.

> **Mitigation:** Replace wildcard actions with specific, scoped actions following the principle of least privilege. Use AWS Access Analyzer to identify required permissions.

## Information Disclosure

### :red_circle: S3 bucket allows public access

**Severity:** Critical | **Resource:** `aws_s3_bucket.public_assets` | **Source:** rule
**MITRE ATT&CK:** T1530, T1190

The S3 bucket ACL or policy allows public read or write access. This can lead to data exposure or unauthorized data modification.

> **Mitigation:** Set ACL to 'private' and use aws_s3_bucket_public_access_block to block all public access at the bucket level.

### :red_circle: RDS instance is publicly accessible

**Severity:** Critical | **Resource:** `aws_db_instance.main` | **Source:** rule
**MITRE ATT&CK:** T1190

The RDS database instance has publicly_accessible set to true, allowing direct connections from the internet. Database endpoints should never be exposed to the public internet.

> **Mitigation:** Set publicly_accessible to false and place the RDS instance in a private subnet. Use a bastion host or VPN for admin access.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.data` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.public_assets` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: EC2 instance with public IP address

**Severity:** High | **Resource:** `aws_instance.web` | **Source:** rule
**MITRE ATT&CK:** T1190

The EC2 instance is configured with a public IP address, directly exposing it to internet traffic. This increases the attack surface significantly.

> **Mitigation:** Remove public IP association and use a load balancer or bastion host for access. Place instances in private subnets.

### :orange_circle: RDS instance without encryption at rest

**Severity:** High | **Resource:** `aws_db_instance.main` | **Source:** rule
**MITRE ATT&CK:** T1530

The RDS instance does not have storage encryption enabled. Data stored in the database can be read if the underlying storage is compromised.

> **Mitigation:** Enable storage encryption using AWS KMS. Note: encryption must be enabled at creation time and cannot be added to existing instances without migration.

### :yellow_circle: EC2 instance with unencrypted root volume

**Severity:** Medium | **Resource:** `aws_instance.web` | **Source:** rule
**MITRE ATT&CK:** T1530

The EC2 instance root block device is not encrypted. Data on the volume can be accessed if the underlying storage media is compromised.

> **Mitigation:** Enable EBS encryption on all volumes using AWS-managed or customer-managed KMS keys.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.data` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.public_assets` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :blue_circle: EC2 instance without detailed monitoring

**Severity:** Low | **Resource:** `aws_instance.web` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The EC2 instance does not have detailed monitoring enabled. Without monitoring, unauthorized access or resource abuse may go undetected and actions cannot be attributed.

> **Mitigation:** Enable detailed monitoring and configure CloudWatch alarms for suspicious activity patterns.

## Tampering

### :orange_circle: Trust boundary crossing: dmz -\> data

**Severity:** High | **Resource:** `aws_instance.web` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_instance.web \(dmz zone\) to aws_s3_bucket.data \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.data` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.public_assets` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: RDS instance without automated backups

**Severity:** Medium | **Resource:** `aws_db_instance.main` | **Source:** rule
**MITRE ATT&CK:** T1485

The RDS instance has backup retention set to 0 or not configured. Without backups, data loss from deletion or corruption cannot be recovered.

> **Mitigation:** Set backup_retention_period to at least 7 days. Enable automated backups and consider cross-region backup replication.
