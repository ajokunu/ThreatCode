# MITRE ATT&CK Integration

Every rule-based and boundary finding carries [MITRE ATT&CK](https://attack.mitre.org/) technique and tactic IDs.

---

## Coverage

Across the builtin rules, the AgentCore capability catalog and the boundary analysis, ThreatCode maps to **39 ATT&CK techniques** in **12 tactics**.
The table lists each technique under every tactic ATT&CK assigns it to, so some techniques appear more than once.

| Tactic | ID | Techniques Covered |
|--------|----|--------------------|
| Initial Access | TA0001 | T1078, T1078.004, T1189, T1190, T1195.002, T1199 |
| Execution | TA0002 | T1059, T1609, T1648, T1651 |
| Persistence | TA0003 | T1078, T1078.004, T1098, T1098.003 |
| Privilege Escalation | TA0004 | T1068, T1078, T1078.004, T1098, T1098.003, T1548, T1548.005, T1611 |
| Defense Evasion | TA0005 | T1078, T1078.004, T1548, T1562.008 |
| Credential Access | TA0006 | T1040, T1528, T1552.001, T1552.005, T1555.006, T1557, T1606 |
| Discovery | TA0007 | T1040, T1046, T1580, T1613 |
| Lateral Movement | TA0008 | T1021, T1550.001 |
| Collection | TA0009 | T1005, T1213, T1530, T1557 |
| Exfiltration | TA0010 | T1048, T1567 |
| Impact | TA0040 | T1485, T1499, T1565.001, T1657 |
| Resource Development | TA0042 | T1587.001 |

Each rule names its own techniques and tactics, so there is no fixed STRIDE-to-tactic mapping.

---

## How Technique IDs Are Assigned

**1. Built-in rule metadata** — Every built-in rule specifies techniques and tactics directly:

```yaml
metadata:
  mitre:
    techniques: ["T1530"]
    tactics: ["TA0009"]
```

**2. Trust boundary crossing detection** — Boundary crossing findings get default techniques T1040 (Network Sniffing) and T1557 (Adversary-in-the-Middle).

**3. Attack path findings** - A path or a role finding takes its techniques from the capability it reports, which the capability catalog (`agentcore/capabilities.py`) lists with the capability.
`secrets.read` carries T1555.006, `memory.read` T1213, `runtime.exec` T1651 and T1552.005, and the four ways to create a resource that runs as a role the cited `iam:PassRole` grant lets the caller pass carry T1548.005 and T1098.003.

**4. LLM-generated threats** - The LLM is prompted to return MITRE technique IDs. All IDs are validated against `TECHNIQUE_DB` and `TACTIC_DB` before being included in findings - invalid IDs are rejected.

**5. STRIDE fallback** - If no explicit techniques are specified, the STRIDE-to-tactic mapping above is used to populate `mitre_tactics`.

---

## ATT&CK Navigator Export

Export a layer JSON file for visualization in the MITRE ATT&CK Navigator:

```bash
threatcode scan tfplan.json --no-llm --format matrix -o layer.json
```

Load `layer.json` at [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/).

### Layer format

```json
{
  "name": "ThreatCode Threat Model",
  "versions": {"attack": "16", "navigator": "5.1", "layer": "4.5"},
  "domain": "enterprise-attack",
  "techniques": [
    {
      "techniqueID": "T1530",
      "score": 75,
      "color": "#ff6600",
      "comment": "3 finding(s): S3 no encryption, S3 public access, ...",
      "metadata": [{"name": "findings", "value": "3"}]
    }
  ]
}
```

### Severity → color mapping

| Severity | Score | Color |
|----------|-------|-------|
| Critical | 100 | `#ff0000` (red) |
| High | 75 | `#ff6600` (orange) |
| Medium | 50 | `#ffcc00` (yellow) |
| Low | 25 | `#66ccff` (blue) |
| Info | 10 | `#cccccc` (gray) |

When multiple findings map to the same technique, the highest severity determines the color. The score reflects the highest severity finding.

---

## Technique Reference

Selected techniques frequently detected by ThreatCode:

| ID | Name | Detected By |
|----|------|-------------|
| T1530 | Data from Cloud Storage | S3/Blob without encryption or public access rules |
| T1537 | Transfer Data to Cloud Account | CloudTrail disabled, no logging |
| T1580 | Cloud Infrastructure Discovery | Overly permissive IAM with `*:*` actions |
| T1078.004 | Valid Accounts: Cloud Accounts | IAM without MFA, overly broad assume-role |
| T1190 | Exploit Public-Facing Application | RDS/Elasticsearch publicly accessible |
| T1562.008 | Disable Cloud Logs | CloudTrail/CloudWatch disabled |
| T1611 | Escape to Host | Kubernetes privileged container |
| T1610 | Deploy Container | Kubernetes missing securityContext |
| T1552.001 | Credentials in Files | Secrets in ENV variables, Dockerfiles |
| T1195.002 | Supply Chain Compromise: Software | Outdated/vulnerable dependencies |
| T1068 | Exploitation for Privilege Escalation | Kernel-level capabilities (SYS_ADMIN, etc.) |
| T1548 | Abuse Elevation Control | Privilege escalation allowed in containers |
| T1040 | Network Sniffing | Trust boundary crossing (DMZ → Data) |
| T1557 | Adversary-in-the-Middle | Trust boundary crossing (Internet → Private) |
| T1098.003 | Account Manipulation: Additional Cloud Roles | AgentCore path: an agent passes a role to a resource it creates |
| T1199 | Trusted Relationship | AgentCore gateway target that is a remote MCP server |
| T1213 | Data from Information Repositories | AgentCore path: an agent reads a memory that is not its own |
| T1548.005 | Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access | AgentCore path: PassRole to a new resource, or `sts:AssumeRole` |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | AgentCore JWT authorizer that accepts any token of the issuer |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | AgentCore code interpreter or browser with an execution role; paths that run code under another role |
| T1555.006 | Credentials from Password Stores: Cloud Secrets Management Stores | AgentCore path: an agent reads a secret or a credential vault |
| T1567 | Exfiltration Over Web Service | AgentCore runtime, code interpreter or browser in PUBLIC network mode |
| T1606 | Forge Web Credentials | AgentCore role that may mint workload tokens for any user id |
| T1648 | Serverless Execution | AgentCore path: an agent changes the code of a Lambda target |
| T1651 | Cloud Administration Command | AgentCore path: a shell command in another agent's runtime |
| T1657 | Financial Theft | AgentCore path: an agent can process payments |
