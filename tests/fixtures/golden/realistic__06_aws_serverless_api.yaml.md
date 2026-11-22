# ThreatCode Threat Model Report

**Scanned resources:** 36
**Total threats:** 41
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 1 |
| :orange_circle: High | 3 |
| :yellow_circle: Medium | 24 |
| :blue_circle: Low | 13 |

## Denial Of Service

### :yellow_circle: DynamoDB without point-in-time recovery

**Severity:** Medium | **Resource:** `UsersTable` | **Source:** rule
**MITRE ATT&CK:** T1485

Point-in-time recovery is not enabled for the DynamoDB table.

> **Mitigation:** Enable point-in-time recovery.

### :yellow_circle: DynamoDB without point-in-time recovery

**Severity:** Medium | **Resource:** `TransactionsTable` | **Source:** rule
**MITRE ATT&CK:** T1485

Point-in-time recovery is not enabled for the DynamoDB table.

> **Mitigation:** Enable point-in-time recovery.

### :yellow_circle: DynamoDB without point-in-time recovery

**Severity:** Medium | **Resource:** `AuditLogTable` | **Source:** rule
**MITRE ATT&CK:** T1485

Point-in-time recovery is not enabled for the DynamoDB table.

> **Mitigation:** Enable point-in-time recovery.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `AuthFunction` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: SQS queue without dead-letter queue

**Severity:** Low | **Resource:** `AuthDLQ` | **Source:** rule
**MITRE ATT&CK:** T1499

The SQS queue does not have a dead-letter queue configured. Failed messages will be lost.

> **Mitigation:** Configure a dead-letter queue for failed message handling.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `AccountsFunction` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `TransfersFunction` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `NotificationsFunction` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `AuditLogFunction` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: SQS queue without dead-letter queue

**Severity:** Low | **Resource:** `AuditDLQ` | **Source:** rule
**MITRE ATT&CK:** T1499

The SQS queue does not have a dead-letter queue configured. Failed messages will be lost.

> **Mitigation:** Configure a dead-letter queue for failed message handling.

### :blue_circle: DynamoDB without auto scaling

**Severity:** Low | **Resource:** `UsersTable` | **Source:** rule
**MITRE ATT&CK:** T1499

The DynamoDB table does not have auto scaling configured.

> **Mitigation:** Configure auto scaling or use PAY_PER_REQUEST billing.

### :blue_circle: DynamoDB without auto scaling

**Severity:** Low | **Resource:** `TransactionsTable` | **Source:** rule
**MITRE ATT&CK:** T1499

The DynamoDB table does not have auto scaling configured.

> **Mitigation:** Configure auto scaling or use PAY_PER_REQUEST billing.

### :blue_circle: DynamoDB without auto scaling

**Severity:** Low | **Resource:** `AuditLogTable` | **Source:** rule
**MITRE ATT&CK:** T1499

The DynamoDB table does not have auto scaling configured.

> **Mitigation:** Configure auto scaling or use PAY_PER_REQUEST billing.

### :blue_circle: SQS queue without dead-letter queue

**Severity:** Low | **Resource:** `TransactionDeadLetterQueue` | **Source:** rule
**MITRE ATT&CK:** T1499

The SQS queue does not have a dead-letter queue configured. Failed messages will be lost.

> **Mitigation:** Configure a dead-letter queue for failed message handling.

### :blue_circle: SQS queue without dead-letter queue

**Severity:** Low | **Resource:** `TransactionQueue` | **Source:** rule
**MITRE ATT&CK:** T1499

The SQS queue does not have a dead-letter queue configured. Failed messages will be lost.

> **Mitigation:** Configure a dead-letter queue for failed message handling.

### :blue_circle: SQS queue without dead-letter queue

**Severity:** Low | **Resource:** `NotificationQueue` | **Source:** rule
**MITRE ATT&CK:** T1499

The SQS queue does not have a dead-letter queue configured. Failed messages will be lost.

> **Mitigation:** Configure a dead-letter queue for failed message handling.

## Elevation Of Privilege

### :red_circle: IAM policy with wildcard actions

**Severity:** Critical | **Resource:** `AuditLogAdminRole` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The IAM policy grants wildcard \(*\) actions, providing unrestricted access to AWS services. This violates least privilege and could allow an attacker to escalate privileges across the account.

> **Mitigation:** Replace wildcard actions with specific, scoped actions following the principle of least privilege. Use AWS Access Analyzer to identify required permissions.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `AuthFunction` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `AccountsFunction` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `TransfersFunction` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `NotificationsFunction` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `AuditLogFunction` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

## Information Disclosure

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `StatementsBucket` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `PartnerDocsBucket` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `PartnerDocsBucketPolicy` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :yellow_circle: SQS queue without encryption

**Severity:** Medium | **Resource:** `AuthDLQ` | **Source:** rule
**MITRE ATT&CK:** T1530

The SQS queue is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SQS queue.

### :yellow_circle: SQS queue without encryption

**Severity:** Medium | **Resource:** `AuditDLQ` | **Source:** rule
**MITRE ATT&CK:** T1530

The SQS queue is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SQS queue.

### :yellow_circle: DynamoDB table without encryption

**Severity:** Medium | **Resource:** `UsersTable` | **Source:** rule
**MITRE ATT&CK:** T1530

The DynamoDB table does not use KMS encryption.

> **Mitigation:** Enable server-side encryption with KMS.

### :yellow_circle: DynamoDB table without encryption

**Severity:** Medium | **Resource:** `TransactionsTable` | **Source:** rule
**MITRE ATT&CK:** T1530

The DynamoDB table does not use KMS encryption.

> **Mitigation:** Enable server-side encryption with KMS.

### :yellow_circle: DynamoDB table without encryption

**Severity:** Medium | **Resource:** `AuditLogTable` | **Source:** rule
**MITRE ATT&CK:** T1530

The DynamoDB table does not use KMS encryption.

> **Mitigation:** Enable server-side encryption with KMS.

### :yellow_circle: SQS queue without encryption

**Severity:** Medium | **Resource:** `TransactionDeadLetterQueue` | **Source:** rule
**MITRE ATT&CK:** T1530

The SQS queue is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SQS queue.

### :yellow_circle: SQS queue without encryption

**Severity:** Medium | **Resource:** `TransactionQueue` | **Source:** rule
**MITRE ATT&CK:** T1530

The SQS queue is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SQS queue.

### :yellow_circle: SQS queue without encryption

**Severity:** Medium | **Resource:** `NotificationQueue` | **Source:** rule
**MITRE ATT&CK:** T1530

The SQS queue is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SQS queue.

### :yellow_circle: SNS topic without encryption

**Severity:** Medium | **Resource:** `AlertsTopic` | **Source:** rule
**MITRE ATT&CK:** T1530

The SNS topic is not encrypted with KMS.

> **Mitigation:** Enable KMS encryption for the SNS topic.

### :yellow_circle: SNS topic subscription without HTTPS

**Severity:** Medium | **Resource:** `AlertsTopic` | **Source:** rule
**MITRE ATT&CK:** T1557

SNS subscriptions should enforce HTTPS for delivery.

> **Mitigation:** Configure SNS to require HTTPS delivery.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `StatementsBucket` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `PartnerDocsBucket` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `PartnerDocsBucketPolicy` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `StatementsBucket` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `PartnerDocsBucket` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `PartnerDocsBucketPolicy` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.
