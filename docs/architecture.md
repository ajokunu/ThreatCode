# Architecture

ThreatCode is a multi-scanner security analysis pipeline. Input flows through auto-detection, parsing, graph construction, and parallel scanning engines before being serialized to one of eight output formats.

---

## Pipeline Overview

```
Input Files / Container Images
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│                  Auto-Detection Layer                   │
│  Priority-ordered parser registry detects format        │
│  from filename, extension, and content heuristics       │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                    Parser Layer                         │
│  Terraform Plan JSON  ▸  HCL  ▸  CloudFormation         │
│  Dockerfile  ▸  Kubernetes  ▸  Lockfiles (10 formats)   │
│  OCI Registry Client  ▸  Layer Extractor                │
│                                                         │
│  CloudFormation and plan values are resolved: each      │
│  reference is followed to the resource it reads         │
│  AgentCore facts are derived under _tc                  │
│                                                         │
│  Output: ParsedOutput { resources: ParsedResource[] }   │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│           Infrastructure Graph (NetworkX)               │
│                                                         │
│  InfraNode:                                             │
│    resource_type, category (NodeCategory enum)          │
│    trust_zone (TrustZone enum), properties, provider    │
│                                                         │
│  Edges: DEPENDENCY, CONTAINMENT, NETWORK_FLOW,          │
│         IAM_BINDING, DATA_FLOW                          │
│                                                         │
│  Trust zones: internet → dmz → private → data → mgmt    │
│                                                         │
│  Role pass: one RoleModel per IAM role (threatcode.iam) │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                  Scanning Engines                       │
│                                                         │
│  ① HybridEngine (threat modeling)                       │
│     - YAML rule matching (254 built-in rules)           │
│     - Trust boundary crossing detection                 │
│     - Agent access analysis (AgentCore attack paths)    │
│     - Optional LLM architectural analysis               │
│                                                         │
│  ② SecretScanner                                        │
│     - 24 regex patterns + keyword pre-filter            │
│     - Binary detection, allow-list, redaction           │
│                                                         │
│  ③ VulnerabilityScanner                                 │
│     - SQLite offline DB (OSV bulk data)                 │
│     - semver / PEP 440 / RPM version comparison         │
│                                                         │
│  ④ ImageScanner                                         │
│     - OS detection + APK/DPKG/RPM package parsing       │
│     - OS advisory matching                              │
│     - Application lockfile detection in images          │
│                                                         │
│  ⑤ LicenseScanner                                       │
│     - SPDX classification                               │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                  Output Formatters                      │
│                                                         │
│  JSON  ▸  SARIF 2.1.0  ▸  Markdown  ▸  Bitbucket        │
│  ATT&CK Navigator  ▸  SVG Diagram  ▸  CycloneDX 1.5     │
│  Table (image)  ▸  Diff                                 │
└─────────────────────────────────────────────────────────┘
```

---

## Parser Layer

### Auto-Detection Registry

Parsers are registered with a priority value. Lower priority = tried first.

| Priority | Parser | Detection |
|----------|--------|-----------|
| 5 | LockfileParser | Filename matches known lockfile names |
| 8 | HelmParser | `Chart.yaml` with `apiVersion` and `name` or `version` |
| 9 | TerraformStateParser | Terraform state in a JSON file: a string `format_version` with a `values.root_module` object and no `planned_values`, or an integer `version` and `serial` with a string `lineage` next to `resources`, `modules` or `terraform_version`; refused with a message, state is not supported yet |
| 10 | TerraformPlanParser | JSON with `planned_values` or `format_version` |
| 15 | MCPConfigParser | JSON with `mcpServers`, or `servers` in `mcp.json` |
| 20 | CloudFormationParser | YAML/JSON with `AWSTemplateFormatVersion`, `Resources` + descriptor, or a `Resources` map whose entries all have CloudFormation resource types |
| 22 | KubernetesParser | YAML with `apiVersion` AND `kind` |
| 25 | DockerfileParser | Filename `Dockerfile`, `Dockerfile.*`, `*.dockerfile` |
| 30 | TerraformHCLParser | `.tf` extension |

Register custom parsers:

```python
from threatcode.parsers import register_parser
register_parser(
    name="my_format",
    detector=my_detect_fn,   # (path, content, parsed_data) -> bool
    factory=MyParser,        # returns a BaseParser
    extensions={".myext"},
    priority=50,             # lower is checked first; built-ins use 5-30
    text_detector=my_text_fn,  # optional: (path, content) -> bool, see below
)
```

A detector sees the loaded data, so it never runs for a JSON or YAML file that fails to load.
`detect_and_parse` raises `MalformedInputError` for such a file and asks each parser's `text_detector` whether the raw text looks like its input; the first parser that says yes is named in the error's `looks_like` attribute.
`threatcode fs` uses that to decide what to do with a file it cannot load: named in `failed_files` when some parser claims the text, passed over as unrelated when none does.
The built-in text detectors look for the keys a format cannot do without, such as `AWSTemplateFormatVersion`, or `Resources` next to a `Type` with the shape of a resource type.

### ParsedResource Structure

Every parser normalizes resources into `ParsedResource`:

```python
@dataclass
class ParsedResource:
    resource_type: str       # e.g. "aws_s3_bucket", "kubernetes_pod"
    address: str             # Unique address within the file
    name: str                # Human-readable name
    provider: str            # "aws", "docker", "kubernetes", "npm", ...
    properties: dict         # All resource attributes
    dependencies: list[str]  # Addresses of resources this depends on
    module: str              # Terraform module path (if applicable)
    source_location: str     # "file.tf:42"
    trust_zone: str | None   # zone declared by the input; None infers it
    boundary: str            # declared boundary id, finer than the zone
    evidence: str            # "config" (IaC) or "design" (diagram, threat model)
    references: dict         # attribute path -> what the attribute reads
    resolved: MapValue | None  # properties with every reference followed
    dependency_certainty: dict  # address -> certainty, for dependencies that are not definite
    existence: Certainty     # conditional for a CloudFormation resource with a Condition
```

A parser can also state edges directly in `ParsedOutput.edges`, as `ParsedEdge(source, target, edge_type="data_flow", metadata={})`.
Design inputs use this for data flows, which configuration only implies.

`evidence` records where a resource's properties came from.
In a design a missing property is unknown, and the engine treats it that way.
In configuration a property is absent only when the input shows that it is not set.
A Terraform plan leaves out an attribute whose value is computed at apply, so a plan parser reads `after_unknown` as well, and such an attribute is unknown, not absent.

### Reference Resolution

The CloudFormation and Terraform plan parsers record what each attribute reads in `references`, and the properties with every reference followed in `resolved`.
`attribute(path)` returns the resolved value at a path, and `attribute_state(path)` says whether it is known, unknown or absent.
Known means that the value is exactly what will be deployed, absent means that the input shows the attribute is not set, and everything else is unknown, with a reason.
The types are in `threatcode.ir.values`: a value is a tree of scalars, lists and maps, and a scalar is a run of segments (literal text, an attribute of another node, a pseudo parameter, or an unknown part).
For CloudFormation the resolver handles `Ref`, `Fn::GetAtt`, `Fn::Sub`, `Fn::Join` and `Fn::If`; parameters and `Fn::ImportValue` are unknown.
For a plan it follows the `configuration` section, per `count` and `for_each` instance and through module calls, and it recovers `aws_iam_policy_document` statements from the configuration where they stay readable.

### IAM Role Model

`threatcode.iam` reads policy documents without calling AWS.
`parse_policy` turns a policy into typed values, `decide` says whether an action on an ARN is allowed and by which statements, and every answer is `definite`, `conditional` or `unknown`.
A policy that cannot be read is opaque: it counts as "may allow and may deny anything", never as "allows nothing".
At the end of graph construction a role pass (`threatcode.iam.assembly`) builds one `RoleModel` per IAM role from its inline policies, policy resources, attachments, managed policy ARNs, trust policy and permissions boundary, and writes the role facts that the IAM rules read.
A role that cannot be assembled completely is listed as not evaluated.

### AgentCore Facts

`threatcode.agentcore` maps the CloudFormation and Terraform spellings of the AgentCore types to one model, and a normalizer inside each parser writes facts about every such resource under the reserved key `_tc` in a copy of its properties.
Every fact is true, false, a lower-case string or `"unknown"`, and rules fire only on definite values; see [Writing Rules](writing-rules.md#rules-on-derived-facts).
The package also holds the vendored AWS data (`agentcore/data`), the capability catalog and the access analysis described in [Amazon Bedrock AgentCore](agentcore.md).

---

## Infrastructure Graph (InfraGraph)

The graph is a NetworkX `DiGraph`. Each node is an `InfraNode`:

### NodeCategory Enum

| Value | Maps to (DFD) | Example Resources |
|-------|--------------|-------------------|
| `compute` | Process | EC2, VM, Lambda, Pod, ECS |
| `storage` | Data Store | S3, Blob, GCS bucket |
| `network` | Data Flow | VPC, Subnet, Load Balancer, SG |
| `database` | Data Store | RDS, DynamoDB, CosmosDB, Cloud SQL |
| `iam` | External Entity | IAM Role, Service Account, RBAC |
| `serverless` | Process | Lambda, Azure Functions, Cloud Functions |
| `cdn` | Data Flow | CloudFront, Azure CDN |
| `dns` | Data Flow | Route53, Azure DNS |
| `monitoring` | Process | CloudWatch, Azure Monitor |
| `messaging` | Data Flow | SNS, SQS, Pub/Sub, Service Bus |
| `container` | Process | EKS, AKS, GKE, K8s workloads |
| `unknown` | Process | Unclassified resources |

### TrustZone Enum

| Zone | Description |
|------|-------------|
| `internet` | Untrusted — externally reachable, no auth |
| `dmz` | Semi-trusted — edge services, load balancers, public APIs |
| `private` | Trusted — internal services, private subnets |
| `data` | Sensitive — databases, file storage, data warehouses |
| `management` | Administrative — IAM, monitoring, bastion hosts |

AgentCore resources are placed by their kind and not by type prefix.
Runtimes, harnesses, code interpreters and browsers are `serverless` in the `private` zone; runtime endpoints are `network` in the `private` zone; gateways and gateway targets are `network`, in the `dmz` and the `private` zone; memories are `database` in the `data` zone; policies, policy engines, workload identities and credential providers are `iam` in the `management` zone.
A gateway whose inbound authentication is none for certain, and a gateway target that is a remote MCP server, are in the `internet` zone.

### Edge Inference

The graph engine automatically infers edges from resource properties:

- **Containment**: VPC → Subnet → EC2 (from `vpc_id`, `subnet_id` properties)
- **IAM Binding**: Lambda → IAM Role (from `role`, `execution_role_arn` properties)
- **Network Flow**: EC2 → RDS when both are in the same security group
- **Dependency**: In a Terraform plan, the resources an expression reads, per `count` or `for_each` instance and inside the module that makes the reference, and `depends_on`; each dependency carries its certainty.
  A CloudFormation reference adds no dependency edge
- **Declared**: Edges a parser states in `ParsedOutput.edges`, such as data flows in a design; a declared edge that repeats an inferred one adds its metadata to it

### Trust Boundary Crossing Detection

An edge crosses a trust boundary when its two nodes are in different trust zones, or when both nodes declare a `boundary` and the boundaries differ (two private subnets in a design are separate boundaries in the same zone).
Each crossing produces one Tampering threat.
Crossings between internet and private, internet and data, internet and management, or dmz and data are rated high in either direction; every other crossing is rated medium.

---

## Hybrid Engine

The `HybridEngine` runs four analysis phases in sequence:

**Phase 1 — Rule-based analysis**

Each node's `properties` dict is evaluated against every loaded rule. Rules use a safe condition evaluator (`all_of`, `any_of`, `not_exists`, `equals`, `matches_any`, etc.) — no `eval()`.

**Phase 2 — Boundary analysis**

Every edge that crosses a trust boundary (see above) generates a Tampering threat, rated high or medium by the pair of zones it connects.

**Phase 3 - Agent access analysis**

Starts from the agents of the graph: every runtime, every harness, and every gateway without inbound authentication.
It treats each agent as prompt-injected, evaluates the role of the agent against the capability catalog, follows `assume` hops into the roles they gain, and adds one threat per path (`source: "path"`) and one per unscoped role grant.
It also fills `ThreatReport.agent_blast_radius` and `ThreatReport.not_evaluable`.
A graph without an agent has no entry point, so the analysis adds no threat to it; the phase still lists the resources whose properties could not be read, as not evaluated.
The access graph is kept apart from `InfraGraph`: its edges are role grants, and adding them to the graph would produce a boundary crossing for each.
See [Amazon Bedrock AgentCore](agentcore.md).

**Phase 4 - LLM analysis (optional)**

A redacted representation of the graph is sent to the configured LLM for architectural threat identification. The LLM is prompted to return structured JSON (STRIDE category, severity, MITRE technique, affected resource, mitigation). All output is validated against the known schema before being included.

---

## Container Image Pipeline

```
Image Reference
     │
     ▼
ImageReference.parse()           — full Docker reference grammar
     │
     ▼
RegistryClient.pull_manifest()   — bearer token auth, platform selection
RegistryClient.pull_blob()       — SHA-256 verified download
     │
     ▼
LayerExtractor.extract_from_blobs()
     — decompress (gzip/zstd)
     — apply layers in order
     — whiteout handling (.wh. and .wh..wh..opq)
     — path traversal protection
     │
     ▼
ExtractedImage (temp filesystem)
     │
     ├─ OSDetector.detect()       — /etc/os-release + fallbacks
     │
     ├─ parse_os_packages()       — APK / DPKG / RPM header binary
     │
     ├─ find_app_dependencies()   — lockfiles + site-packages METADATA
     │
     ├─ ImageScanner._scan_os_packages()  — OS advisory DB lookup
     │
     ├─ VulnerabilityScanner      — ecosystem vuln DB lookup
     │
     ├─ SecretScanner (optional)  — pattern matching on image filesystem
     │
     └─ check_image_config()      — OCI config best-practice checks
```

---

## Security Architecture

- **No `eval()` anywhere** — rule conditions use explicit Python comparison functions
- **Safe YAML loaders only** - the standard tags of `yaml.safe_load` for rules and config, with merge keys resolved by ThreatCode under a budget, and a `SafeLoader` subclass with an allowlist of CloudFormation short-form tags for scanned input; no arbitrary Python object deserialization
- **Sandboxed rule loading** — symlinks blocked, 1 MB size limit, 1000 rule cap
- **SSRF protection** - all HTTP calls (LLM, registry) validate resolved IPs against private/loopback ranges (the `ollama` and `local` LLM providers can opt in to local addresses with `llm.allow_local_network`)
- **Redaction pipeline** — sensitive values stripped before LLM calls; reversible mapping maintained
- **Path traversal protection** — OCI layer extraction rejects `..` path components before normalization
- **Digest verification** — all downloaded blobs are SHA-256 verified before extraction
