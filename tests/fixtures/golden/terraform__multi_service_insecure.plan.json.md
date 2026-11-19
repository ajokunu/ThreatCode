# ThreatCode Threat Model Report

**Scanned resources:** 22
**Total threats:** 42
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 3 |
| :orange_circle: High | 14 |
| :yellow_circle: Medium | 19 |
| :blue_circle: Low | 6 |

## Denial Of Service

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `aws_lambda_function.no_vpc_lambda` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `aws_lambda_function.admin_lambda` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `aws_lambda_function.no_dlq_lambda` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

## Elevation Of Privilege

### :red_circle: IAM policy with wildcard actions

**Severity:** Critical | **Resource:** `aws_iam_policy.wildcard_policy` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The IAM policy grants wildcard \(*\) actions, providing unrestricted access to AWS services. This violates least privilege and could allow an attacker to escalate privileges across the account.

> **Mitigation:** Replace wildcard actions with specific, scoped actions following the principle of least privilege. Use AWS Access Analyzer to identify required permissions.

### :orange_circle: IAM role with overly broad assume role policy

**Severity:** High | **Resource:** `aws_iam_role.overpermissive_role` | **Source:** rule
**MITRE ATT&CK:** T1078.004, T1098

The IAM role's trust policy allows assumption by overly broad principals \(e.g., all accounts, all services\). This could allow unintended entities to assume the role.

> **Mitigation:** Restrict the assume role policy to specific, known principals. Use conditions \(e.g., aws:SourceAccount, aws:SourceArn\) to further limit role assumption.

### :orange_circle: Lambda function with broad execution role

**Severity:** High | **Resource:** `aws_lambda_function.no_vpc_lambda` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The Lambda function's execution role may have overly broad permissions, allowing it to access resources beyond its intended scope.

> **Mitigation:** Apply the principle of least privilege to the Lambda execution role. Use separate roles per function with only the permissions needed for that function's purpose.

### :orange_circle: Lambda function with broad execution role

**Severity:** High | **Resource:** `aws_lambda_function.admin_lambda` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The Lambda function's execution role may have overly broad permissions, allowing it to access resources beyond its intended scope.

> **Mitigation:** Apply the principle of least privilege to the Lambda execution role. Use separate roles per function with only the permissions needed for that function's purpose.

### :yellow_circle: Default security group allows traffic

**Severity:** Medium | **Resource:** `aws_default_security_group.default_open` | **Source:** rule
**MITRE ATT&CK:** T1190

The default security group has not been locked down. Any resource inadvertently placed in the default SG may have unintended network access.

> **Mitigation:** Remove all ingress and egress rules from the default security group. Use dedicated security groups for each workload.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `aws_lambda_function.no_vpc_lambda` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `aws_lambda_function.admin_lambda` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

## Information Disclosure

### :red_circle: S3 bucket allows public access

**Severity:** Critical | **Resource:** `aws_s3_bucket.public_bucket` | **Source:** rule
**MITRE ATT&CK:** T1530, T1190

The S3 bucket ACL or policy allows public read or write access. This can lead to data exposure or unauthorized data modification.

> **Mitigation:** Set ACL to 'private' and use aws_s3_bucket_public_access_block to block all public access at the bucket level.

### :red_circle: RDS instance is publicly accessible

**Severity:** Critical | **Resource:** `aws_db_instance.public_db` | **Source:** rule
**MITRE ATT&CK:** T1190

The RDS database instance has publicly_accessible set to true, allowing direct connections from the internet. Database endpoints should never be exposed to the public internet.

> **Mitigation:** Set publicly_accessible to false and place the RDS instance in a private subnet. Use a bastion host or VPN for admin access.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.unencrypted` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.public_bucket` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: EC2 instance with public IP address

**Severity:** High | **Resource:** `aws_instance.public_web` | **Source:** rule
**MITRE ATT&CK:** T1190

The EC2 instance is configured with a public IP address, directly exposing it to internet traffic. This increases the attack surface significantly.

> **Mitigation:** Remove public IP association and use a load balancer or bastion host for access. Place instances in private subnets.

### :orange_circle: EC2 instance with public IP address

**Severity:** High | **Resource:** `aws_instance.unmonitored` | **Source:** rule
**MITRE ATT&CK:** T1190

The EC2 instance is configured with a public IP address, directly exposing it to internet traffic. This increases the attack surface significantly.

> **Mitigation:** Remove public IP association and use a load balancer or bastion host for access. Place instances in private subnets.

### :orange_circle: RDS instance without encryption at rest

**Severity:** High | **Resource:** `aws_db_instance.public_db` | **Source:** rule
**MITRE ATT&CK:** T1530

The RDS instance does not have storage encryption enabled. Data stored in the database can be read if the underlying storage is compromised.

> **Mitigation:** Enable storage encryption using AWS KMS. Note: encryption must be enabled at creation time and cannot be added to existing instances without migration.

### :orange_circle: RDS instance without encryption at rest

**Severity:** High | **Resource:** `aws_db_instance.no_backup_db` | **Source:** rule
**MITRE ATT&CK:** T1530

The RDS instance does not have storage encryption enabled. Data stored in the database can be read if the underlying storage is compromised.

> **Mitigation:** Enable storage encryption using AWS KMS. Note: encryption must be enabled at creation time and cannot be added to existing instances without migration.

### :yellow_circle: EC2 instance with unencrypted root volume

**Severity:** Medium | **Resource:** `aws_instance.public_web` | **Source:** rule
**MITRE ATT&CK:** T1530

The EC2 instance root block device is not encrypted. Data on the volume can be accessed if the underlying storage media is compromised.

> **Mitigation:** Enable EBS encryption on all volumes using AWS-managed or customer-managed KMS keys.

### :yellow_circle: EC2 instance with unencrypted root volume

**Severity:** Medium | **Resource:** `aws_instance.unmonitored` | **Source:** rule
**MITRE ATT&CK:** T1530

The EC2 instance root block device is not encrypted. Data on the volume can be accessed if the underlying storage media is compromised.

> **Mitigation:** Enable EBS encryption on all volumes using AWS-managed or customer-managed KMS keys.

### :yellow_circle: EC2 instance with unencrypted root volume

**Severity:** Medium | **Resource:** `aws_instance.unencrypted_ebs` | **Source:** rule
**MITRE ATT&CK:** T1530

The EC2 instance root block device is not encrypted. Data on the volume can be accessed if the underlying storage media is compromised.

> **Mitigation:** Enable EBS encryption on all volumes using AWS-managed or customer-managed KMS keys.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.unencrypted` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.public_bucket` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.no_versioning` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: VPC without flow logs enabled

**Severity:** Medium | **Resource:** `aws_vpc.main` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The VPC does not have flow logs configured. Without flow logs, network traffic patterns cannot be analyzed for security incidents or anomalies.

> **Mitigation:** Enable VPC flow logs and direct them to CloudWatch Logs or S3 for analysis. Consider using a REJECT-only filter to reduce log volume while capturing blocked traffic.

### :yellow_circle: VPC without flow logs enabled

**Severity:** Medium | **Resource:** `aws_vpc.secondary` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The VPC does not have flow logs configured. Without flow logs, network traffic patterns cannot be analyzed for security incidents or anomalies.

> **Mitigation:** Enable VPC flow logs and direct them to CloudWatch Logs or S3 for analysis. Consider using a REJECT-only filter to reduce log volume while capturing blocked traffic.

### :blue_circle: EC2 instance without detailed monitoring

**Severity:** Low | **Resource:** `aws_instance.public_web` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The EC2 instance does not have detailed monitoring enabled. Without monitoring, unauthorized access or resource abuse may go undetected and actions cannot be attributed.

> **Mitigation:** Enable detailed monitoring and configure CloudWatch alarms for suspicious activity patterns.

### :blue_circle: EC2 instance without detailed monitoring

**Severity:** Low | **Resource:** `aws_instance.unmonitored` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The EC2 instance does not have detailed monitoring enabled. Without monitoring, unauthorized access or resource abuse may go undetected and actions cannot be attributed.

> **Mitigation:** Enable detailed monitoring and configure CloudWatch alarms for suspicious activity patterns.

### :blue_circle: EC2 instance without detailed monitoring

**Severity:** Low | **Resource:** `aws_instance.unencrypted_ebs` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The EC2 instance does not have detailed monitoring enabled. Without monitoring, unauthorized access or resource abuse may go undetected and actions cannot be attributed.

> **Mitigation:** Enable detailed monitoring and configure CloudWatch alarms for suspicious activity patterns.

## Spoofing

### :orange_circle: IAM user without MFA requirement

**Severity:** High | **Resource:** `aws_iam_user.no_mfa_user` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The IAM user or login profile does not enforce multi-factor authentication. Without MFA, compromised credentials alone grant full access.

> **Mitigation:** Enforce MFA for all IAM users via IAM policy conditions \(aws:MultiFactorAuthPresent\). Use virtual or hardware MFA devices.

### :orange_circle: Security group allows unrestricted ingress

**Severity:** High | **Resource:** `aws_security_group.wide_open` | **Source:** rule
**MITRE ATT&CK:** T1190, T1046

The security group allows inbound traffic from 0.0.0.0/0 or ::/0, potentially exposing services to the entire internet.

> **Mitigation:** Restrict ingress rules to specific, known CIDR blocks or security group references. Use VPC endpoints for AWS service access.

### :orange_circle: Security group allows unrestricted ingress

**Severity:** High | **Resource:** `aws_security_group.ipv6_open` | **Source:** rule
**MITRE ATT&CK:** T1190, T1046

The security group allows inbound traffic from 0.0.0.0/0 or ::/0, potentially exposing services to the entire internet.

> **Mitigation:** Restrict ingress rules to specific, known CIDR blocks or security group references. Use VPC endpoints for AWS service access.

## Tampering

### :orange_circle: Trust boundary crossing: internet -\> private

**Severity:** High | **Resource:** `aws_internet_gateway.igw` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_internet_gateway.igw \(internet zone\) to aws_vpc.main \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :orange_circle: Trust boundary crossing: internet -\> private

**Severity:** High | **Resource:** `aws_internet_gateway.igw` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_internet_gateway.igw \(internet zone\) to aws_vpc.main \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.unencrypted` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.public_bucket` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.no_versioning` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: RDS instance without automated backups

**Severity:** Medium | **Resource:** `aws_db_instance.public_db` | **Source:** rule
**MITRE ATT&CK:** T1485

The RDS instance has backup retention set to 0 or not configured. Without backups, data loss from deletion or corruption cannot be recovered.

> **Mitigation:** Set backup_retention_period to at least 7 days. Enable automated backups and consider cross-region backup replication.

### :yellow_circle: RDS instance without automated backups

**Severity:** Medium | **Resource:** `aws_db_instance.no_backup_db` | **Source:** rule
**MITRE ATT&CK:** T1485

The RDS instance has backup retention set to 0 or not configured. Without backups, data loss from deletion or corruption cannot be recovered.

> **Mitigation:** Set backup_retention_period to at least 7 days. Enable automated backups and consider cross-region backup replication.

### :yellow_circle: Trust boundary crossing: dmz -\> private

**Severity:** Medium | **Resource:** `aws_db_instance.public_db` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_db_instance.public_db \(dmz zone\) to aws_vpc.main \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: dmz -\> private

**Severity:** Medium | **Resource:** `aws_subnet.public` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_subnet.public \(dmz zone\) to aws_vpc.main \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: dmz -\> private

**Severity:** Medium | **Resource:** `aws_subnet.public` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_subnet.public \(dmz zone\) to aws_vpc.main \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.
