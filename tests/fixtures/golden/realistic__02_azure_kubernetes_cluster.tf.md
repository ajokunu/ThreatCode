# ThreatCode Threat Model Report

**Scanned resources:** 15
**Total threats:** 8
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 2 |
| :yellow_circle: Medium | 6 |

## Denial Of Service

### :yellow_circle: Azure virtual network without DDoS protection

**Severity:** Medium | **Resource:** `azurerm_virtual_network.platform` | **Source:** rule
**MITRE ATT&CK:** T1499

The virtual network does not have DDoS protection enabled.

> **Mitigation:** Enable Azure DDoS Protection.

## Information Disclosure

### :orange_circle: Key Vault without network restrictions

**Severity:** High | **Resource:** `azurerm_key_vault.platform` | **Source:** rule
**MITRE ATT&CK:** T1530

The Key Vault does not have network ACLs configured. It is accessible from all networks by default.

> **Mitigation:** Configure network ACLs to restrict Key Vault access to specific networks.

### :yellow_circle: AKS without network policy

**Severity:** Medium | **Resource:** `azurerm_kubernetes_cluster_node_pool.workloads` | **Source:** rule
**MITRE ATT&CK:** T1040

The AKS cluster does not have a network policy configured.

> **Mitigation:** Configure a network policy \(calico or azure\).

### :yellow_circle: Azure storage without network rules

**Severity:** Medium | **Resource:** `azurerm_storage_account.data_lake` | **Source:** rule
**MITRE ATT&CK:** T1190

The storage account has no network access restrictions.

> **Mitigation:** Configure network rules to restrict access.

## Repudiation

### :orange_circle: SQL Server without auditing

**Severity:** High | **Resource:** `azurerm_mssql_server.platform` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The SQL Server does not have auditing enabled. Database operations cannot be tracked for compliance.

> **Mitigation:** Enable extended auditing policy on the SQL Server.

### :yellow_circle: Key Vault without diagnostic settings

**Severity:** Medium | **Resource:** `azurerm_key_vault.platform` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The Key Vault does not have diagnostic settings enabled. Access to secrets and keys is not being audited.

> **Mitigation:** Enable diagnostic settings to log Key Vault operations.

## Spoofing

### :yellow_circle: Azure VM without managed identity

**Severity:** Medium | **Resource:** `azurerm_linux_virtual_machine.jumpbox` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The VM does not use a managed identity for Azure service access.

> **Mitigation:** Assign a managed identity to the VM.

## Tampering

### :yellow_circle: SQL Server without threat detection

**Severity:** Medium | **Resource:** `azurerm_mssql_server.platform` | **Source:** rule
**MITRE ATT&CK:** T1190

Advanced Threat Protection is not enabled on the SQL Server. SQL injection and anomalous activities will not be detected.

> **Mitigation:** Enable Advanced Threat Protection for SQL Server.
