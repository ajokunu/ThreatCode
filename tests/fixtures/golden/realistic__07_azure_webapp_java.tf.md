# ThreatCode Threat Model Report

**Scanned resources:** 22
**Total threats:** 14
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 8 |
| :yellow_circle: Medium | 6 |

## Denial Of Service

### :orange_circle: Key Vault without soft delete

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.app_service` | **Source:** rule
**MITRE ATT&CK:** T1485

Soft delete is not enabled on the Key Vault. Deleted secrets, keys, and certificates cannot be recovered.

> **Mitigation:** Enable soft delete with a retention period of at least 7 days.

### :orange_circle: Key Vault without soft delete

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.dba_team` | **Source:** rule
**MITRE ATT&CK:** T1485

Soft delete is not enabled on the Key Vault. Deleted secrets, keys, and certificates cannot be recovered.

> **Mitigation:** Enable soft delete with a retention period of at least 7 days.

### :orange_circle: Key Vault without soft delete

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.terraform` | **Source:** rule
**MITRE ATT&CK:** T1485

Soft delete is not enabled on the Key Vault. Deleted secrets, keys, and certificates cannot be recovered.

> **Mitigation:** Enable soft delete with a retention period of at least 7 days.

### :yellow_circle: Azure virtual network without DDoS protection

**Severity:** Medium | **Resource:** `azurerm_virtual_network.main` | **Source:** rule
**MITRE ATT&CK:** T1499

The virtual network does not have DDoS protection enabled.

> **Mitigation:** Enable Azure DDoS Protection.

## Information Disclosure

### :orange_circle: Azure storage account allows HTTP

**Severity:** High | **Resource:** `azurerm_storage_account.main` | **Source:** rule
**MITRE ATT&CK:** T1557

The storage account allows non-HTTPS traffic.

> **Mitigation:** Set enable_https_traffic_only to true.

### :orange_circle: Key Vault without network restrictions

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.app_service` | **Source:** rule
**MITRE ATT&CK:** T1530

The Key Vault does not have network ACLs configured. It is accessible from all networks by default.

> **Mitigation:** Configure network ACLs to restrict Key Vault access to specific networks.

### :orange_circle: Key Vault without network restrictions

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.dba_team` | **Source:** rule
**MITRE ATT&CK:** T1530

The Key Vault does not have network ACLs configured. It is accessible from all networks by default.

> **Mitigation:** Configure network ACLs to restrict Key Vault access to specific networks.

### :orange_circle: Key Vault without network restrictions

**Severity:** High | **Resource:** `azurerm_key_vault_access_policy.terraform` | **Source:** rule
**MITRE ATT&CK:** T1530

The Key Vault does not have network ACLs configured. It is accessible from all networks by default.

> **Mitigation:** Configure network ACLs to restrict Key Vault access to specific networks.

## Repudiation

### :orange_circle: SQL Server without auditing

**Severity:** High | **Resource:** `azurerm_mssql_server.main` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The SQL Server does not have auditing enabled. Database operations cannot be tracked for compliance.

> **Mitigation:** Enable extended auditing policy on the SQL Server.

### :yellow_circle: Key Vault without diagnostic settings

**Severity:** Medium | **Resource:** `azurerm_key_vault.main` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The Key Vault does not have diagnostic settings enabled. Access to secrets and keys is not being audited.

> **Mitigation:** Enable diagnostic settings to log Key Vault operations.

### :yellow_circle: Key Vault without diagnostic settings

**Severity:** Medium | **Resource:** `azurerm_key_vault_access_policy.app_service` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The Key Vault does not have diagnostic settings enabled. Access to secrets and keys is not being audited.

> **Mitigation:** Enable diagnostic settings to log Key Vault operations.

### :yellow_circle: Key Vault without diagnostic settings

**Severity:** Medium | **Resource:** `azurerm_key_vault_access_policy.dba_team` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The Key Vault does not have diagnostic settings enabled. Access to secrets and keys is not being audited.

> **Mitigation:** Enable diagnostic settings to log Key Vault operations.

### :yellow_circle: Key Vault without diagnostic settings

**Severity:** Medium | **Resource:** `azurerm_key_vault_access_policy.terraform` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The Key Vault does not have diagnostic settings enabled. Access to secrets and keys is not being audited.

> **Mitigation:** Enable diagnostic settings to log Key Vault operations.

## Tampering

### :yellow_circle: SQL Server without threat detection

**Severity:** Medium | **Resource:** `azurerm_mssql_server.main` | **Source:** rule
**MITRE ATT&CK:** T1190

Advanced Threat Protection is not enabled on the SQL Server. SQL injection and anomalous activities will not be detected.

> **Mitigation:** Enable Advanced Threat Protection for SQL Server.
