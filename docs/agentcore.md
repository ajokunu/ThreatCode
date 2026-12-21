# Amazon Bedrock AgentCore

ThreatCode reads the infrastructure of Amazon Bedrock AgentCore and answers one question about every agent in it.
If this agent were taken over through a prompt injection, what could it reach with the IAM role and the configuration it has?

The scanner only reads.
`threatcode scan` takes CloudFormation templates, Terraform plans and Terraform source, as files or as directories, and works out what each role is allowed to do from the policy documents in each input.
It makes no AWS API call and needs no credentials.
The optional collector is the one part that talks to AWS, and only when you run it (see [Scanning a deployed account](#scanning-a-deployed-account)).

The results of this analysis are called agent paths.
ThreatCode reports them apart from the attack paths it finds from the internet to your data: an agent path is a finding with `"source": "agent_path"` and an `agent_path` object, and it is not in the report's `attack_paths` list.
The findings on a role as a whole, `AGENTCORE_UNSCOPED_*` and `AGENTCORE_ROLE_NOT_EVALUABLE`, have the same `source`, with no `agent_path` object and no `target_address`.

---

## The idea

A scan cannot rule out prompt injection.
Any agent that reads text from outside, such as a web page, a ticket or the output of a tool, can be talked into doing something its author did not intend.
ThreatCode takes every agent as injected already and reports what follows from that, hop by hop.

An agent can only do what its execution role and its configuration allow.
That is the part a template shows.
The report lists, for each agent, every resource the role lets it use, and for each of them the grant that allows it.
If a grant is broader than the agent needs, a person can narrow it before the agent is deployed.

The analysis is a second layer next to the single-resource rules.
The rules look at one resource at a time, such as a gateway without authentication.
The agent path analysis follows the roles from one resource to the next, such as an agent that can start a code interpreter, pass it a stronger role, and read a secret with that role.

---

## What it reads

| Input | What you get |
|-------|--------------|
| CloudFormation, JSON or YAML, including the output of `cdk synth` | Single-resource findings and agent paths. Short-form tags such as `!Ref` and `!GetAtt` are read. |
| Terraform plan JSON (`terraform show -json plan.tfplan`) | Single-resource findings and agent paths. A plan that creates the resources gives conditional paths at most, and a plan over infrastructure that exists already can give definite ones (see [Certainty](#certainty)). |
| Terraform source (`.tf` files and directories) | Single-resource findings. No agent paths, because the analysis follows no reference in raw Terraform: the role of every agent is listed as not evaluated with the reason `role_reference_unknown`. Scan the plan JSON instead. |
| Terraform state | Refused with a message that says to scan the plan JSON. State is not an input yet. |
| A snapshot of a deployed account (`threatcode agentcore snapshot`) | Single-resource findings and agent paths over what one account holds in one Region, read with the optional collector (see [Scanning a deployed account](#scanning-a-deployed-account)). |

In Terraform source, the facts the AgentCore rules read are taken only from what the file states.
A policy written wholly in literals, such as a `jsonencode()` of literal values, is evaluated, so a resource policy open to everyone is reported there as it is in a template.
A policy, or any other value, that reads a variable, a local, a module output or a data source is not evaluated, even where the variable has a default, because the default is not what every deployment uses.

The same holds for whether a block exists.
ThreatCode's own reading of Terraform source evaluates `count` and `for_each` with variable defaults and with the values of `terraform.tfvars` and `*.auto.tfvars`, and leaves out a block that comes to nothing by them; its own rules, the graph, the boundaries and the attack paths do not see such a block, and the diagram draws no box for it.
It says so with the `hcl.default_disabled` gap only for a block that a variable default switches off in the module scanned.
A block inside a module call that a default switches off, such as `module "agent" { count = var.on ? 1 : 0 }`, and a block that a value in `terraform.tfvars` or a `*.auto.tfvars` file switches off, such as `on = false`, are left out without a gap.
In all three cases the AgentCore analysis reads the block as a resource that exists under a condition, because the value of a variable, from a default or from a file of values, is never proof of what is deployed.
An agent in it is analyzed, and a hop into it or out of it is conditional, as for a resource under a `Condition` in a template.
A resource under a `Condition` in a CloudFormation template is one of the graph's resources: it is judged like any resource, and its finding does not name the condition.
The rules of `bedrock_agentcore.yml`, the resource rules and the role rules, judge a block left out as it is written, from the facts the file states, with each rule's own id and severity, so such a finding counts for the gate like any other.
Only these built-in AgentCore rules run on such a block; the rules of a custom `--rules` file do not.
Its description ends with the condition, in the words the agent paths use, and names what may switch the block off as the file writes it, for example "aws_bedrockagentcore_gateway.tools is created only when a count or for_each that the input does not settle creates it (count = var.on ? 1 : 0)."
The JSON report also marks it with `"existence": "conditional"` and the same sentence under `"condition"` in its `metadata`, and the SARIF message carries the sentence.
The text output, the Bitbucket annotations and the findings table of the diagram show such a finding as they show every rule finding, without the condition, which is read in the JSON, Markdown or SARIF report.
A block whose `count` or `for_each` the file itself shows to be 0 or empty, such as `count = 0`, is absent and gets no finding.
A Terraform plan needs none of this: it is made with the values of one deployment, and a block it does not hold is not created with those values.

Each input of a scan is analyzed by itself.
A directory that holds a template and a plan gives the agent paths of each, and a role that one file defines is outside the input of another file.

The AgentCore types are the `AWS::BedrockAgentCore::*` resources of CloudFormation and the `aws_bedrockagentcore_*` resources of the Terraform AWS provider.
Both spellings are mapped to one internal shape, so the same rules and the same analysis run on either.
The mapping is a table in `src/threatcode/agentcore/model.py`, and the facts derived from it are listed in `src/threatcode/agentcore/tc_facts.py`.

The roles come from the IAM resources in the same file: inline policies, `AWS::IAM::Policy` and `aws_iam_role_policy` resources, attachments, managed policy ARNs, trust policies and permissions boundaries.
ThreatCode ships a snapshot of AWS documentation under `src/threatcode/agentcore/data` for the actions and the managed policies it needs, so a scan works offline.
The snapshot was retrieved on 2026-11-22.
It also holds the AWS partitions with the codes of their Regions, as botocore's `partitions.json` lists them, which tell a Region code from a name.
The policy documents of 37 AWS managed policies are included.
A managed policy is found by its ARN, written with a literal partition or with the `AWS::Partition` pseudo parameter in an `Fn::Join` or an `Fn::Sub`, which is how CDK writes it.
Any other managed policy, and any customer managed policy that lives outside the file, is listed as not evaluated for that role.

---

## Run it

```bash
threatcode scan template.json --no-llm
threatcode scan plan.json --no-llm --format markdown -o report.md
threatcode scan template.json --no-llm --format sarif -o threatcode.sarif
threatcode scan template.json --no-llm --format diagram -o threatcode.svg
```

The LLM review of ThreatCode is off unless you ask for it, and `--no-llm` keeps it off even when a config file or `THREATCODE_LLM` turns it on.
The agent path analysis never calls a model.

`threatcode scan infra/` scans every template, plan and Terraform directory it finds under `infra/`, and several paths can be named in one command.

### Exit codes and the default gate

`threatcode scan` ends with ThreatCode's usual codes: 0 when nothing at or above `--fail-on` remains, 1 when something does, and 2 when the scan cannot be trusted.
The default gate is `--fail-on high`.
An agent path counts against the gate like any other finding, at its own severity.
A conditional agent path is rated one level below its capability (see [Certainty](#certainty)), so a conditional path of a high capability is medium and does not fail a scan under the default gate.
`--fail-on medium` makes a scan fail on such a path, and on every other medium finding as well.

Two inputs of this repository show the difference.
The lab's vulnerable template, `lab/agentcore/cloudformation/vulnerable.yml`, takes the names of its resources from parameters, so all 14 of its agent paths are conditional (10 medium and 4 low), and its scan exits 0 under the default gate and 1 under `--fail-on medium`.
The fixture `tests/fixtures/agentcore/shared_wildcard_role/template.json` has 10 definite agent paths, 6 high and 4 medium, and its scan exits 1 under the default gate.
The default gate is ThreatCode's own and stays as it is; pass `--fail-on medium` in CI where a conditional agent path should fail the build.

What could not be evaluated also decides the exit code; [Exit codes](#exit-codes) under "What was not evaluated" has the details.

### The summary line

When a file holds at least one agent, `scan` writes one more line to stderr.
This is the line for the example below.

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format markdown -o report.md" show="stderr" mode="trimmed" -->
```text
1 agent, 1 agent path (0 definite), 0 roles not evaluable
```

When `--min-severity` hides agent paths from the report, the line says how many, because the counts are taken before the filter.
The filter hides findings only and never changes the exit code.
With `--min-severity critical` the same scan writes this line.

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --min-severity critical --format markdown -o report.md" show="stderr" mode="trimmed" -->
```text
1 agent, 1 agent path (0 definite), 0 roles not evaluable; 1 of the agent paths is left out of the output by a filter
```

### An example

The fixture `tests/fixtures/agentcore/passrole_privesc/template.json` is a CloudFormation template in the shape `cdk synth` writes.
It has one runtime, two roles and a secret.
The runtime's role may pass any role to a code interpreter it creates, and a second role, which the interpreter can run as, may read the secret.

```bash
threatcode scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format markdown -o report.md
```

The command prints the counts and exits with code 1, because it found a high finding: the role-level finding `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE`, which says that the runtime's role may start a session on any custom code interpreter of the account and invoke it.
The agent path itself is medium, one level below its capability, because it is conditional: the runtime's role does not hold `bedrock-agentcore:TagResource`, which the AWS service reference lists for `CreateCodeInterpreter` as well, and no page of AWS's documentation says that a create without tags needs no more than the create action (see [Known limits](#known-limits)).

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format markdown -o report.md" show="console" mode="exact" -->
```text
Scanned 4 resources in 1 unit, found 7 findings.
1 agent, 1 agent path (0 definite), 0 roles not evaluable
Gate failed: 1 finding at or above high (--fail-on high), exiting 1
```

The agent path in `report.md`, with the last column of the table shortened to `...`:

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format markdown -o report.md" show="file" mode="trimmed" -->
```markdown
**Agent path** `3d83f19db110` (conditional, 2 hops): `IntakeAgentRuntime1DE91EDD` -> `LedgerPipelineRole356E1380` -> `LedgerCredentials25B26841`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `IntakeAgentRuntime1DE91EDD` | `LedgerPipelineRole356E1380` | assume | `iam.pass_role_create` | conditional | ... |
| 2 | `LedgerPipelineRole356E1380` | `LedgerCredentials25B26841` | access | `secrets.read` | definite | ... |
```

After the findings, the same report has the blast radius block, shown here in full; the Coverage section of the report follows it:

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format markdown -o report.md" show="file" from="## Agent blast radius" mode="trimmed" -->
```markdown
## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `IntakeAgentRuntime1DE91EDD` (runtime)

**Roles:** `IntakeAgentRoleBEC156DD`, `LedgerPipelineRole356E1380`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `iam.pass_role_create` | `IntakeAgentRoleBEC156DD` | conditional | `IntakeAgentRoleBEC156DD` | 1 | own resource |
| `iam.pass_role_create` | `LedgerPipelineRole356E1380` | conditional | `IntakeAgentRoleBEC156DD` | 1 | - |
| `secrets.read` | `LedgerCredentials25B26841` | conditional | `LedgerPipelineRole356E1380` | 2 | `3d83f19db110` |
```

In JSON the same path is an `agent_path` object on the threat, whose `source` is `agent_path`, and the blast radius is the top-level key `agent_blast_radius`.
A trimmed view of the path, from `--format json`:

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/template.json --no-llm --format json -o report.json" show="file" select="threats[rule_id=AGENTCORE_PATH_SECRETS_READ]" mode="trimmed" -->
```json
{
  "rule_id": "AGENTCORE_PATH_SECRETS_READ",
  "severity": "medium",
  "confidence": 0.6,
  "source": "agent_path",
  "agent_path": {
    "entry": "IntakeAgentRuntime1DE91EDD",
    "target": "LedgerCredentials25B26841",
    "capability": "secrets.read",
    "certainty": "conditional",
    "hops": [
      {
        "source": "IntakeAgentRuntime1DE91EDD",
        "destination": "LedgerPipelineRole356E1380",
        "kind": "assume",
        "capability": "iam.pass_role_create",
        "certainty": "conditional",
        "evidence": [
          {
            "role": "IntakeAgentRoleBEC156DD",
            "policy": "IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument",
            "statement_index": 0,
            "sid": "PassRoles",
            "action": "iam:PassRole",
            "resource": "arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/*"
          }
        ]
      }
    ]
  }
}
```

The `evidence` list has five entries on the first hop, and the example keeps one; the second hop has one entry of its own and is left out.
Other fields of the threat, such as `title`, `description`, `mitigation`, `metadata`, `fingerprint` and the ATT&CK ids, and two fields of each evidence entry (`provenance` and `assumptions`) are left out as well.

---

## How to read an agent path

An agent path says that an entry can reach a target, and shows each hop on the way.

**Entry.**
The agent taken as injected.
Entries are every runtime, every harness, and every gateway that has no inbound authentication, because anyone can call such a gateway.
Code interpreters and browsers are not entries.
If a gateway's inbound authentication cannot be determined from the input, it is taken as open, and the path is conditional.

**Hops.**
Each hop moves from one resource to the next and has one of three kinds.

| Kind | What it means | Followed by another hop? |
|------|---------------|--------------------------|
| `assume` | The agent gains the role of the next resource, for example by creating a code interpreter that runs as that role, by running a shell command inside another runtime, by calling `sts:AssumeRole`, or by changing the code of a Lambda function behind a gateway target. | Yes. The gained role is evaluated as well. |
| `influence` | The agent acts on another agent or on what it reads, such as invoking another runtime or writing to a memory that another agent reads. The role of the other agent is not gained. | No. The report points to the other agent's own blast radius. |
| `access` | The last step of a path: reading or writing a resource with the role in hand, such as a secret, a memory, an image or a table. | No. |

**Capability.**
What the hop lets the agent do, as an id from the capability catalog (`src/threatcode/agentcore/capabilities.py`), for example `memory.read`, `runtime.exec`, `interpreter.invoke` or `secrets.read`.
A capability is tagged `docs-derived` when it rests on AWS documentation and published research, and `live-proven` when the proof lab has performed it.
The lab performed five against one live account in run `r2e`: `runtime.invoke`, `image.pull`, `interpreter.invoke`, `runtime.exec` and `iam.pass_role_create.code_interpreter`, the one of the four members of `iam.pass_role_create` that creates a code interpreter.
`live-proven` means that the attack call was allowed for an agent's execution role on the lab's vulnerable stack and denied on its fixed stack, in one account, one Region and one day, and nothing more: not every alternative action, not every gate, and not the caveats, which stay listed.
The other capabilities, and the other three members of the pass-role family, are still `docs-derived`.
A finding about the family `iam.pass_role_create` says `docs-derived` in `metadata.provenance` unless every member is `live-proven`, and `metadata.live_proven_ways` lists the members of the family that are, whichever of the ways the role of the finding holds.

**Allowed by.**
Every hop lists the statements of the policy documents that allow it: the role, the policy, the index of the statement, the action and the resource pattern.
A hop that rests on no grant, which is the call of an anonymous gateway to its targets, says that the gateway is open instead.

**What becomes a finding.**
A reach is one of two things.
It is an agent path, or it is inventory in the blast radius block.
It becomes a finding when the target is not the agent's own and either the grant is not confined to that target or the role is shared by two or more agents.
A grant confined to exactly one resource, on a role that only that agent uses, is inventory.
Gaining a role is not a finding by itself: it becomes one when the gained role reaches something the entry could not reach before.
Running a shell command inside another agent's runtime is a finding in its own right, because it runs code inside that agent.

**Own.**
An agent's own targets are the agent itself and every resource its properties refer to directly, unless that resource is itself a runtime, a harness or a gateway.
Its role, its memory, its image repository, and a code interpreter or a browser that it names are its own.
Another runtime, harness or gateway is never its own, even when the agent's properties name it.
A resource that the agent reaches only through another resource, or only through a role, is not its own.
A reference in the container URI with text beside it does not make the resource it reads the agent's own: `<host>/team/${Repo}:latest` pulls from the repository `team/<Repo's name>`, not from `Repo`.
A reference that is, as a whole, the repository part of the URI, as in `${Repo.RepositoryUri}:latest` or `<host>/${Repo}:latest`, makes the resource it reads the agent's own, and so does a reference inside a part whose text the input does not show, such as a value a plan knows only after apply.
In a plan that knows the URI as text, the text decides which repository it pulls from, whatever the plan's configuration says the URI reads.
A resource that is not an agent is also its own when the agent's own configuration names it by a literal value, in one of two properties only, each read at its exact path.
The first is the map of environment variables the agent passes to its code (`EnvironmentVariables`, `environment_variables`).
A value of that map that the input states in full, as a whole value, names a resource when it is exactly the name the resource's ARN is built from and no other resource of that kind could have the same name.
Another resource could have it when it states that name, when its name has a part the input does not state (a parameter, `${AWS::StackName}`, a value known only after apply, an option of `Fn::If`) whose known parts match the value with any text in the unknown parts, or when it states no name at all, because AWS then makes one.
A name whose known parts cannot match the value, such as one with another literal prefix or suffix, does not stand in the way.
A value that is, as a whole, one reference to the name of a resource, such as `!Ref Table` where a table's `Ref` is its name, is that name: where the input states it, the value is compared as that text, so `X: !Ref Table` beside a table and a bucket both named `beta-two` names the bucket as `X: beta-two` does.
A value that is empty, a number, one of the words `true`, `false`, `yes`, `no`, `on`, `off`, `null` and `none` in any letter case, or longer than 2048 characters, which no AWS resource name is, never names a resource.
For a secret, the name is the one its ARN is built from before the six characters AWS adds, so a value equal to it names the secret.
For a credential provider, the name is the last part of its ARN as it stands, so a value equal to it names the provider, as an agent names the provider it asks the token vault for a credential.
A value that is exactly a resource's id or ARN, stated as text, names it as well, and a resource is never a rival to itself.
Only a plan over infrastructure that exists already, such as a snapshot, states an id or an ARN as text: a template, and a plan that creates its resources, state none, so they name nothing by one.
An id or ARN the input does not state rivals nothing.
An unknown name rivals a match by id only where the kind's vendored name pattern admits the value, and it never rivals a match by ARN.
The second is the container URI in the property that states the agent's artifact (`AgentRuntimeArtifact` of a runtime, `EnvironmentArtifact` of a harness, and their Terraform blocks).
It names the repository it pulls from: the repository part of `<account>.dkr.ecr.<region>.<suffix>/<repository>`, with a tag or a digest after it, is exactly the repository's name, with the same account and Region wherever both sides state them, and no other repository could have that name in the sense above.
The host and the repository part decide, so a tag or a digest that the input does not state, such as a parameter, changes nothing.
A repository part longer than 2048 characters names no repository.
That repository may be a resource of the input or one that a grant names by a literal ARN, such as the CDK assets repository.
A pseudo parameter equals only the same pseudo parameter.
No other property counts, whatever its name: not a tag or an environment variable called `ContainerUri`, not a description, a setting, an enum value, the Region of a plan, a policy document or the agent's own name.
Never by a substring or a prefix, and never from a value with a part the input does not state, except a container URI of which only the tag or the digest is not stated, a value that is one reference to a name the input states, which is that text, and a value that is the same template parameter, pseudo parameter or attribute reference as the resource's name, with the same text around it: that is the same text for certain and names the resource under the same rule.
A Terraform plan records what an expression refers to, not its text, so in a plan no such value names anything.
Never either when another resource of the kind states the same text or could have it.
This holds for every kind: no recorded fact says that two resources of a kind cannot share a name, so a second bucket whose name is a parameter keeps a value from naming the first.
A value that is one of several, chosen when the input is deployed (`Fn::If`, nested ones included), is compared option by option, each option as a whole value is.
So is a choice at any level of the map of environment variables: one value, the whole map (`EnvironmentVariables: !If [...]`), or a value inside an option of the map, each option of the map compared as a map is.
A resource that every option names, by whichever variable, is the agent's own, as one that a stated value names is.
A resource that some option names and not every one is not known to be the agent's own: what the agent can do to it is conditional at most, under a `not_own` assumption that says the value names it only under a condition.
An option that sets nothing (`AWS::NoValue`) names nothing, and the options of two values are not put together, even where one condition decides both.
A value inside an option that the input does not state, and an option of the map that it does not state as a whole, bring the rule below for such a value.
Where a value of the agent equals the name, id or ARN of a resource and another resource could carry the same text, whose resource it is cannot be told.
The resource is then not taken as the agent's own, and what the agent can do to it is reported at conditional certainty at most, under a `not_own` assumption (see [Certainty](#certainty)).
Every other resource of the kind that could carry that text is not known to be the agent's own either: what the agent can do to it is conditional at most, under a `not_own` assumption that names the value and the resource it matched.
The assumption says which environment variable or container URI holds which identifier of the resource and which other resource could carry the same text, and the finding says that the agent reaches a resource that "may not be its own".
Where no resource of a kind states the text of a literal value at all, a resource of that kind whose name the input does not state (a parameter, `${AWS::StackName}`, a value known only after apply, or no name, which AWS then makes) and could be that text is not known to be the agent's own either.
What the agent can do to it is conditional at most, under a `not_own` assumption that names the environment variable or the container URI and why the resource could have that name, never the value itself, which can be a secret.
Could be is the rule for a rival: the kind's vendored name pattern admits the value and the known parts of the name allow it; the resource's id and ARN, which the input does not state either, are not compared.
A value the pattern refuses, such as `alpha-one` for a memory, and a name whose known parts cannot be the value leave the resource not its own for certain.
No form of a name CloudFormation or Terraform makes is used, so such a name could be any name the pattern admits.
The same holds the other way round, for a value of the agent that the input does not state: a template parameter, a value imported with `Fn::ImportValue`, one looked up with `Fn::FindInMap`, a dynamic reference (`{{resolve:...}}`), any other part the scan does not evaluate, a value a plan knows only after apply whatever it reads, a reference to the name of a resource that the input does not state as text (a parameter, or a name AWS makes), a reference to an attribute of a resource that is not its ARN, id or name, a `Ref` whose return the vendored identity table does not say (that of a custom resource, whose provider chooses it, and that of a type the table has no row for, such as a queue, a topic or a parameter store entry, which may be its name or another text), a reference with text beside it, or one built by `Fn::Sub`, `Fn::Join` or `Fn::If` with such a part or from pseudo parameters.
Every reason the scan gives for a part it does not know counts here, by construction, except a part a snapshot did not collect, which is described below: none proves that the value names no resource.
The scan does not compute the text a reference with text beside it stands for, so `${Logs}-logs` is a value of which only the end is known, whether or not the input states the name of `Logs`: a bucket named `alpha-logs` could be it, and one named `beta-two` cannot.
A value of which no part is known, such as one imported with `Fn::ImportValue`, could be any text, so it leaves every resource of every ownable kind not known to be foreign, whatever the variable is called: the scan does not guess a kind from the name of a variable or of an export.
So it does for the whole map of environment variables where the input does not state it as a whole, such as a map a plan knows only after apply and the configuration sets, one a plan without unknown marks leaves out, or one a transform writes: any variable of it could hold any value.
A map that a plan knows only after apply and the configuration does not set is the provider's default and names nothing.
A resource whose name, stated or not, could be such a value, where the kind's name pattern admits what is known of it, or whose stated id or ARN could be it, is not known to be the agent's own: what the agent can do to it is conditional at most, under a `not_own` assumption that names the variable, the map or the container URI and what of it is not stated, never what it holds.
Here `AWS::Region`, `AWS::AccountId`, `AWS::Partition` and `AWS::URLSuffix` count as what they can be (a Region code, twelve digits, a partition, a URL suffix); `AWS::StackName` and `AWS::StackId` could be any text.
An environment value bears on the resources of the input only, and a container URI on repositories only, those of the input and those a grant names by a literal ARN, through its repository part, which is compared with their names.
Where several values of the agent that the input does not state could be an identifier of one resource, its `not_own` assumption names every one of them: the first, in the order of the variables' names, before the map as a whole and the container URI, with what of it the input does not state, and then what holds each of the others, at most four more variables by name and then how many more.
A value that is, as a whole, one reference to the ARN or the id of a resource, as the vendored identity table says (what `Ref` returns for a runtime, a code interpreter or a browser is one of the two), and a container URI whose repository part is one reference to a repository's URI, settle what the value is: it is that identifier, which no other resource has, it leaves no other resource undetermined, and the resource is the agent's own by the reference unless it is an agent.
A value that is one reference to the name of a resource, and a repository part that is one reference to a repository's name, make that resource the agent's own by the reference as well, and for every other resource they are that name, as above: a name the input states is compared as that text, and one it does not state is a value it does not state.
In a template that is one `Ref` or `Fn::GetAtt` with nothing beside it; a plan holds no such value, because it records what an expression refers to, not its text.
Where the host before such a repository part could be any text, as in the URI CDK writes from the repository's ARN with `Fn::Select`, it could hold a `/`, so a repository whose name is that name, or ends in `/` and that name, could be the one the URI pulls from, and no other: beside a repository `agents` that the URI's reference names, `team/agents` could be it, and `team/other` and `agents/x` cannot.
A value that names a resource otherwise decides as above.
The scan assumes that a value that is, as a whole, a Region code of the partition the input is deployed to (of any partition where the input does not settle it), `${AWS::Region}` or `${AWS::AccountId}` is a Region or an account, which names no resource and leaves nothing undetermined, where no resource of the input states that value, as text or as the same pseudo parameter.
Where a resource does, the value is compared as any other: it names that resource under the rules above, and leaves undetermined what any other value would.
The Region codes are those that botocore's `partitions.json` lists for each partition, vendored with the data; a monthly job reports a Region that botocore adds.
In a snapshot of a deployed account, a resource is not known to be the agent's own either where a part of the agent's configuration that could have named it was not collected: its environment variables as a whole, the value of one of them, or its container URI.
Environment variables that were not collected as a whole could have named any resource of a kind a value can name in a snapshot: a memory, a code interpreter, a browser, a policy engine or policy, a workload identity, a credential provider, a secret, a repository, a bucket, a table or a Lambda function.
A container URI that was not collected could have named any repository.
A value that the collector withheld equals none of the names, ids and ARNs it collected, so it cannot name a resource all of whose identifiers it collected.
It could name a resource of those kinds whose name, id or ARN the snapshot does not hold, and one the snapshot does not hold at all, which a grant names by its ARN.
What the agent can do to such a resource is conditional at most, under a `not_own` assumption that says what was not collected, so that whether the resource is the agent's own cannot be told.
A value that is unknown for another reason, such as a parameter of a template or a value a plan computes at apply, is one the input does not state, as above.
A resource that another value names, or that the agent's properties refer to, is its own whatever a different value leaves open.
The row of the blast radius says which literal made a target the agent's own: `own_named_by` in the JSON lists the environment variable by its name or the container URI, and the Markdown report says it beside "own resource".
Where the value of the variable is the target's id or its ARN and not its name, the item also has `holds` set to `id` or `arn`, and the Markdown report says, for example, "named by environment variable `MEMORY_ID`, which holds its id".
A target the agent's properties refer to has no such key, whatever else names it.

**Confined.**
A grant is confined to a resource when its pattern can name that resource and nothing else.
That is a reference to the resource, its ARN written out, or its ARN followed by a character that starts a sub-resource of its kind and more, such as `/*` after a bucket or a runtime and `:*` after a Lambda function.
It makes no difference whether the resource is in the input or is a literal ARN of one that is not.
What follows the ARN of the resource has to be empty or start a sub-resource.
Nothing lies under a role or a secret, so `${Role.Arn}/*` names every role on a longer path and counts as a wildcard, as the same ARN written out does.
Where the vendored CloudFormation schema gives the identifier of a kind a pattern that cannot hold a `/`, as it does for a memory, a gateway, a policy engine, a policy, a code interpreter, a browser, a harness, a payment manager and a credential provider, the ARN followed by `/` and anything can name nothing but what lies under that one resource.
In IAM such a pattern does not match the resource itself, so `${Memory.Arn}/*` gives no reach on the memory and none on any other resource either, and the scanner reports no reach for it.
A kind whose identifier has no such pattern in the schemas, such as a table or a secret, keeps the rule above.
A prefix such as `arn:aws:s3:::data-bucket-x*` can name `data-bucket-xyz` as well, so it counts as a wildcard and is reported.
For a secret, the pattern has to be the exact name followed by `-??????`: `secret:name-*` can name other secrets, and `secret:name-??????` cannot, whether the secret is in the input or not.
A pattern that cannot be resolved to one resource, because it holds a parameter, an import or a value the input does not give, is shown in the blast radius as unknown reach and is not a finding.

An unscoped grant also raises one finding on the role, per capability, so that a wildcard is reported once and not once per target.
Its description names the agents that run as the role, and apart from them those that act as it through hops, with every hop in order, each with its capability and what it uses: the runtime a command runs in or the code interpreter it starts (`on`), or for `sts.assume` the role that assumes (`by`).
`metadata.agents` lists every agent that acts with the role, both kinds, and `metadata.agents_through_a_hop` holds the second kind, one entry per agent with its ordered `hops`, where there is one.
A grant confined to one resource raises no such finding.
A pattern that can name no resource of the kind the capability is about raises nothing: a wildcard on gateways is no grant on a memory.
Those findings have the rule ids `AGENTCORE_UNSCOPED_<CAPABILITY>`, and agent paths `AGENTCORE_PATH_<CAPABILITY>`.
An update that always names a role, `UpdateAgentRuntime` or `UpdateGateway`, counts for certain only with `iam:PassRole` on the role it names.
On a path, that is the role the target runs as.
A finding on the role has no one target, so there the update counts for certain only when the role holds `iam:PassRole` for certain on every role: on each role of the input and on any role it does not name.
A Deny statement or a permissions boundary that takes `iam:PassRole` from one role of the input, or may take it, is enough to make it uncertain.
Otherwise the update is conditional, the finding names the open point, and it cites the `iam:PassRole` statement beside the grant where one allows it on some roles, with each Deny that takes it from a role of the input named as a reason.
A further action that the AWS service reference lists beside a counted action is a second permission in the same way, unless AWS's documentation shows that only some requests need it.
That holds for an action asked beside the target as well: a create action counts for certain only where the role also holds each of its second permissions for certain.
A further action that AWS's documentation shows only some requests need is not asked for and appears only in the capability's caveats, with the fact that records the sentence (see [Known limits](#known-limits)).
A further action that AWS's documentation shows no request of the kind counted needs, but whose explicit Deny still makes the request fail, is not asked for either; only whether a Deny of it applies is asked, of the role's policies, its permissions boundary and the target's resource policy.
Where such a Deny applies for certain the action gives nothing, where one may apply the hop is conditional and names that Deny and the open point (`no-deny-of-...`), and where none does the action counts as it is.
A finding on the role cites the surest action that holds the capability; of equally sure ones, first one that needs no second permission, then the first in the catalog.
There is one agent path for each entry, target and capability.

Two resources in the input are taken to be two resources, unless the input states one ARN for both.

---

## Certainty

Every hop and every agent path is `definite` or `conditional`.
Reach that the input cannot settle is `unknown`, and is listed in the blast radius and never reported as a finding.

| Certainty | Meaning | Confidence | Severity |
|-----------|---------|------------|----------|
| `definite` | The input proves it: the policies allow the action on the target for certain. | 1.0 | The severity of the capability |
| `conditional` | It holds if the assumptions listed on the hop are true. Each one is named. | 0.6 | One level lower |
| `unknown` | The input does not settle it. It is listed in the blast radius only. | none | none |

A conditional hop lists its assumptions as typed entries, each with a kind and a sentence.
The kinds are:

- `condition`: a statement has a `Condition` block.
  Conditions are not evaluated, so a grant that rests on one is conditional.
- `limited_by`: something else may take the grant away or has to agree with it, such as a Deny that may apply, a permissions boundary that may allow the request but does not allow it for certain, or a policy that could not be read.
- `computed_read`: a Terraform plan does not know a value until apply, such as the ARN of a role created in the same plan.
  ThreatCode takes it to be exactly the ARN of the resource it reads, and says so.
- `recovered_document`: the policy document was rebuilt from an `aws_iam_policy_document` data source in the plan's configuration, and is taken to be assigned unchanged.
- `reference_value`: a policy writes out an account, a region or a partition that the input does not settle, and ThreatCode takes it to be the one the template is deployed to.
- `conditional_reference`: a reference that holds under a condition or is inferred, such as one branch of `Fn::If`, or the instance of a `for_each` resource with the same key.
- `gate`: a configuration setting that the input does not show, such as the inbound authentication of a gateway.
- `open_question`: a point that no source settles, such as whether the service authorizes a scoped grant of an action that lists no resource type.
- `gateway_tool`: the role of an open gateway is reached through the tools the gateway offers, so what it reaches is an upper bound.
- `not_own`: whose resource the target is cannot be told, so it is taken not to be the agent's own: a value of the agent equals an identifier of the target and another resource could carry the same text, some option of a value of the agent that is one of several (`Fn::If`) names the target and not every one does, the target's name, which the input does not state, could be a literal value of the agent that no resource of its kind states, an identifier of the target could be a value of the agent that the input does not state, or a part of the agent's configuration that could have named the target (its environment variables, one of their values, its container URI) was not collected in a snapshot.

A Deny that cannot be decided makes a definite answer conditional.
A resource that the template creates only under a `Condition` makes the hops into it conditional.

One condition is not read as an assumption: an Allow whose condition requires `aws:CalledVia`, `aws:CalledViaFirst` or `aws:CalledViaLast` to name a service principal, with a positive string operator.
AWS sets these keys only when a service makes the call, so a call the agent makes directly never meets the condition and gets nothing from the statement.
A call that the named service makes on the agent's behalf uses the agent's credentials too and does meet it, so an agent that can drive that service may reach what the statement allows through what the service does for it.
The scanner does not follow that route: no reach, no finding and no assumption rests on such a statement, and another statement that gives the same reach is cited instead.
The agent's blast-radius block lists it under `set_aside`, with the capabilities its actions count for, so that a reader sees it was read and why it was not counted.
That list is read from the statement's actions alone: it says the statement names actions that count for these capabilities, not that it would have given them, since its resources and the other actions a capability needs are not asked.
A statement with only `ecr:GetAuthorizationToken` is listed for `image.pull`, and `s3:GetObject` on a table's ARN for `data.read`.

### Statements with `NotResource`

An Allow with `NotResource` grants its action on every resource except the ones its patterns name.
When the patterns cover every ARN the action can take, such as `NotResource: "*"`, the statement grants nothing and no path rests on it.
When they leave an ARN of the action uncovered, the statement is a grant.
When ThreatCode cannot tell which of the two holds, because a pattern is built from a parameter, the statement may still grant something, and the reach that rests on it is unknown and not definite.

### Permissions boundaries

A permissions boundary is one more set of statements that every request of its role must pass, and it grants nothing of its own.
ThreatCode evaluates it like an identity policy:

- A boundary with an Allow statement that applies to the request for certain (its action and resource match, it has no `Condition`, and it rests on no assumption) takes nothing away.
  The answer is what it is without the boundary, and the evidence of the grant names that statement under `boundary`, with the policy, the statement index and the `Sid`.
- A boundary whose Allow statements only may apply (under a `Condition`, through a policy variable, or on a resource the input does not settle) makes a definite answer conditional, with a `limited_by` assumption that names the boundary.
- A boundary that cannot allow the request removes the grants of the identity policies.
- A Deny in the boundary denies like a Deny in any other policy.
- A boundary that cannot be read makes every answer of its role conditional and removes nothing, and the role is listed as not evaluated with the reason `boundary_opaque`.

A grant of a resource policy to the role or its account is taken to be limited by the boundary as well, as the IAM User Guide says, and is certain only under a boundary that allows the request for certain.
The rules, with the sentences of the IAM documentation they rest on, are in the module docstring of `threatcode.iam.evaluate`, and recorded answers of the IAM policy simulator check them (`tests/fixtures/iam_oracle`).

### A policy the input only names

A role can name a customer managed policy that the input does not define, such as a permissions boundary that an administrator created beforehand.
The input then holds the ARN and not the document, and the role is not evaluated in full (`boundary_opaque` or `managed_policy_unknown`).
`threatcode scan --managed-policy KEY=FILE` gives the scanner the document, and `managed_policies` of `threatcode.scan` and `threatcode.analyze` takes the same keys:

```bash
threatcode scan stack.yml --no-llm --managed-policy tc_aclab_permissions_boundary=iam/boundary.json
```

- `KEY` is a full ARN, `arn:PARTITION:iam::ACCOUNT:policy/PATH/NAME`, which matches an ARN of the input that writes out the same partition and account; or a name, `NAME` or `/PATH/NAME`, which matches that path and name in any partition and account, including the `${AWS::Partition}` and `${AWS::AccountId}` of the deployment.
- The path and the name are compared as text.
  An ARN that leaves anything else open, such as a template parameter, matches no key.
- An AWS managed policy (`iam::aws:policy/`) is never overridden, and a key for a policy the input defines itself is refused: its document is read from the input.
- `FILE` is read and parsed as a policy document in a template is, as JSON text with duplicate keys refused and the evaluator's size caps; a file that is not a managed policy AWS takes, or that names a principal, is refused.
- `FILE` must be a regular file.
  A directory, a pipe or a device is refused with exit code 2, before anything is scanned.
- Two keys for one policy, a name that matches the policy in two accounts the input writes out, and a key for a policy the input defines are refused the same way: exit code 2, a message, and no report.
- A key that matches nothing is an input error of the scan: the report is written, the coverage error `agentcore.managed_policy_unmatched` names the key, and the scan ends with exit code 2.
- It applies wherever a role names the policy: as its permissions boundary and as an attached managed policy (`ManagedPolicyArns`, `managed_policy_arns`, the `policy_arn` of an attachment).

A supplied document is your statement of what is deployed, as the input is, so findings that rest on it are as certain as the evaluator makes them.
Its policy has the provenance `supplied`, and the evidence of every finding that rests on it names the file under `supplied_from`, in the JSON and in the description of the finding.

### Certainty on a Terraform plan

A plan lists the attributes the provider computes at apply, such as the ARN of a role, as unknown.
When the plan creates the resources, a policy that reads those values cannot be matched against anything by text.
ThreatCode follows the reference in the plan's configuration instead, and takes the value to be what the reference names.
That is an assumption, and it is recorded on each hop that depends on it.
The analysis does not turn it into a fact, so no path read from a plan that creates the resources is definite.

In the plan form of `passrole_privesc`, the same path has `"certainty": "conditional"`, confidence 0.6 and severity `medium`, as in the template form, and its first hop rests on the values the plan computes as well.
The first assumption of that hop is this one:

<!-- doc-example: command="scan tests/fixtures/agentcore/passrole_privesc/plan.json --no-llm --format json -o report.json" show="file" select="threats[rule_id=AGENTCORE_PATH_SECRETS_READ].agent_path.hops[0].assumptions[0]" mode="exact" -->
```json
{
  "kind": "computed_read",
  "subject": "node:aws_iam_role.intake#arn",
  "text": "The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the ARN of that resource, which a plan cannot show."
}
```

A plan over infrastructure that exists already is different.
There the provider knows the attributes, and the plan states each ARN as text.
A property that writes the ARN of another resource as text is known when that text is the ARN the plan states for exactly one resource.
A path that rests only on values known in that way can be definite.
It is conditional as soon as one value it rests on is not known text.
The fixture `deployed_stack` is a plan of this kind, and its path is definite in the template forms and in the plan.

---

## The blast radius

`agent_blast_radius` in the JSON, and "Agent blast radius" in the Markdown, hold one block per entry.
A block has the entry and its kind, the roles it can act with, and a row of reach per capability and target: the certainty, the role that holds the grant, the number of hops, whether the target is the agent's own, and the id of the agent path if there is one.
A row whose target is the agent's own only because a literal value names it has the key `own_named_by`, which lists the environment variable by its name or says that the container URI named it, and the Markdown report says the same beside "own resource"; the key is written only then.
An item for a variable whose value is the target's id or its ARN has `holds` set to `id` or `arn`; an item for a value that is the target's name has no `holds`, so a row of an input that names its targets by name reads as before.
A row of a target whose owner cannot be told, which is therefore taken not to be the agent's own, has the key `own_undetermined`, which holds the sentence of the `not_own` assumption of its path.
That is so where a value of the agent equals an identifier of the target and another resource could carry the same text, where some option of a value of the agent that is one of several (`Fn::If`) names the target and not every one does, where the target's name, which the input does not state, could be a literal value of the agent, where an identifier of the target could be a value of the agent that the input does not state, and where a part of the agent's configuration that could have named the target was not collected (see [How to read an agent path](#how-to-read-an-agent-path)).
Such a row is conditional at most, and the Markdown report says the sentence beside the finding of the row.
The key is written only then, and never on a row of unknown certainty.
Rows that are not findings are the inventory: they show what the agent can touch, so that a person can see the scope of each agent in one place.

A block also has `set_aside` when a role it acts with holds an Allow that only a service can use (see [Certainty](#certainty)).
Each item names the role, the policy by the label the evidence of a finding uses, the position of the statement, its `Sid`, the service, and the capabilities for which the statement allows at least one action the capability counts, on its target or beside it, such as the ECR token for `image.pull`.
An action that may match, because part of it is unknown, counts; a statement that allows no counted action is not listed.
The items are in the order of the roles, then by policy label and position, and the Markdown report shows them as a short list below the reach.
A policy that the plan attaches by a reference it computes at apply is listed as well, and its item says that the policy is taken to be attached to the role.
The key is written only when the list is not empty, so every other block has the keys it always had, and the list is no finding: it changes no count, no summary line and no exit code.

A block is bounded.
A path holds at most four `assume` hops, an entry gets at most 50 agent paths, and at most 200 rows are listed for one entry.
When an entry has more paths than the limit allows, the paths of the most severe capabilities are kept first, then the surest, then the shortest, and among equal ones the capabilities take turns, so that one path that reads a secret is kept beside many that run a command.
The paths past the limit stay in the block as reach without a finding.
Past 200 rows the remaining reach is counted per role and capability under `aggregated`, with the number of targets and the surest certainty among them.
The block is marked `truncated` when either limit cut something.
The unscoped grant behind them is still reported once per role and capability, whatever the count.
The whole walk looks at no more than one million hops over all entries; past that, the entries it did not reach are listed, marked `truncated` and reported as not evaluated.

---

## The single-resource rules

`src/threatcode/engine/rules/builtin/aws/bedrock_agentcore.yml` holds 26 rules.
The table below was generated from that file.
Each rule fires only on a definite value of a derived fact, so a property that cannot be determined fires nothing.
Such a rule is silent: nothing in the report names the rule, and the unknown fact adds no entry, not even under `not_evaluable`, and does not change the exit code.
Where the fact is unknown because input was not analyzed, such as properties that cannot be read or a read of the account that the collector did not complete, the resource is listed under `not_evaluable` for that cause, which is an input error of the scan and ends it with exit code 2 (see [Exit codes](#exit-codes)).

The template below shows a rule that stays silent because a fact is unknown.
This resource policy allows every principal, and it is attached to the runtime `Runtime` of the same template whenever the condition `On` holds.

```yaml
  Open:
    Type: AWS::BedrockAgentCore::ResourcePolicy
    Properties:
      ResourceArn:
        Fn::If:
          - On
          - Fn::GetAtt: [Runtime, AgentRuntimeArn]
          - arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/other-AbCdEf1234
      Policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"bedrock-agentcore:InvokeAgentRuntime","Resource":"*"}]}'
```

The fact `allows_any_principal` of `Open` is true, but `attached_to` is unknown, because the other branch names a runtime outside the input, and so is `attached_to_inbound_auth`, which `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` reads.
A scan of a template that holds `Open` beside a runtime `Runtime` without an authorizer reports nothing about `Open`, and it ends with the exit code that the same template without `Open` ends with.
With `ResourceArn: {"Fn::GetAtt": [Runtime, AgentRuntimeArn]}` the same scan reports `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` on `Open`.

| Rule id | What it means | Severity |
|---------|---------------|----------|
| `AGENTCORE_GATEWAY_NO_AUTH` | AgentCore gateway with no inbound authentication | high |
| `AGENTCORE_GATEWAY_AUTHENTICATE_ONLY` | AgentCore gateway authenticates callers and authorizes none | medium |
| `AGENTCORE_GATEWAY_NO_POLICY_ENGINE` | AgentCore gateway without a policy engine | low |
| `AGENTCORE_GATEWAY_POLICY_ENGINE_LOG_ONLY` | AgentCore gateway policy engine in LOG_ONLY mode | medium |
| `AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS` | AgentCore gateway returns debug-level exception messages | low |
| `AGENTCORE_JWT_ISSUER_ONLY` | AgentCore JWT authorizer accepts any token of the issuer | medium |
| `AGENTCORE_GATEWAY_NO_CMK` | AgentCore gateway not encrypted with a customer managed key | low |
| `AGENTCORE_TARGET_REMOTE_MCP_SERVER` | AgentCore gateway target is a remote MCP server | low |
| `AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS` | AgentCore gateway target uses the gateway's execution role | low |
| `AGENTCORE_TARGET_STATIC_API_KEY` | AgentCore gateway target authenticates with a stored API key | low |
| `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | AgentCore runtime in PUBLIC network mode | info |
| `AGENTCORE_RUNTIME_SECRET_IN_ENV` | Literal credential in AgentCore runtime environment variables | high |
| `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` | AgentCore resource policy allows every principal | high |
| `AGENTCORE_CODE_INTERPRETER_PUBLIC_NETWORK` | AgentCore code interpreter in PUBLIC network mode | medium |
| `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | Execution role attached to an AgentCore code interpreter | medium |
| `AGENTCORE_BROWSER_PUBLIC_NETWORK` | AgentCore browser in PUBLIC network mode | low |
| `AGENTCORE_BROWSER_EXECUTION_ROLE` | Execution role attached to an AgentCore browser | medium |
| `AGENTCORE_MEMORY_NO_CMK` | AgentCore memory not encrypted with a customer managed key | low |
| `AGENTCORE_POLICY_LOG_ONLY` | AgentCore policy in LOG_ONLY enforcement mode | low |
| `AGENTCORE_POLICY_VALIDATION_IGNORED` | AgentCore policy created with validation findings ignored | low |
| `AGENTCORE_POLICY_PERMITS_EVERYTHING` | AgentCore policy permits every principal and every action | medium |
| `AGENTCORE_ROLE_SERVICE_WILDCARD` | AgentCore execution role allows bedrock-agentcore:* on every resource | high |
| `AGENTCORE_ROLE_USER_ID_TOKEN` | AgentCore execution role may mint workload tokens for any user id | medium |
| `AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION` | AgentCore execution role trust policy without source conditions | medium |
| `AGENTCORE_ROLE_FULL_ACCESS_POLICY` | AgentCore execution role attaches a full-access managed policy | high |
| `AGENTCORE_ROLE_SHARED` | One execution role shared by several AgentCore resources | medium |

Each rule carries a STRIDE category, ATT&CK techniques, an OWASP Agentic Top 10 id and the references it rests on.
The role rules fire only on an AgentCore execution role: a role that an AgentCore resource of the input runs as, or a role whose trust policy definitely allows the AgentCore service principal, `bedrock-agentcore.amazonaws.com`.
The second kind covers the common setup in which the role is defined in another stack than the agent: an input that holds such a role and no AgentCore resource is analyzed for the role rules as well.
A trust policy that only may name the service, such as one with a principal given by a parameter, does not make a role an execution role, so no other IAM role gains a finding from these rules.
Each rule names the exact Terraform types it judges, and a CloudFormation `AWS::BedrockAgentCore::*` resource carries the Terraform type of its kind.
A few of the facts the rules read follow rules that are easy to get wrong, so they are written down here.

- **Role facts under `Fn::If`.**
  A CloudFormation policy that holds an `Fn::If` is read once for every way the choices can fall, up to 64 ways.
  A fact about the role is true or false only when every way gives the same answer, and unknown otherwise.
  A grant of `*` that every branch holds is therefore definite, and one that a single branch holds is not.
  One condition used twice in a document falls the same way in both places.
  Two statements that swap the branches of one `Fn::If` have a wildcard in each of the two ways the condition can fall.
- **Cedar.**
  The fact `permits_everything` reads the scope of a Cedar policy by the Cedar grammar.
  The `when` and `unless` clauses are not evaluated.
  A permit under a clause gives unknown, and so does a forbid of every call under a clause, because ThreatCode cannot say what the clause admits.

To write a rule against the derived facts, see [Writing Rules](writing-rules.md#rules-on-derived-facts).

---

## What was not evaluated

ThreatCode never reports a gap as an absence.
A resource or a role that could not be evaluated, in whole or in part, is listed under `not_evaluable` in the JSON report, with a reason.
An entry that the access analysis could not evaluate in full, a role or an agent's role, raises one info-severity finding (`AGENTCORE_ROLE_NOT_EVALUABLE`).
Every other entry is only listed, such as a resource whose properties could not be read, `settings_not_collected`, the entry for every role of the input, and a read that did not return its answer for a resource the analysis does not take as an entry.
The summary line counts the roles among them.
Each entry is also in the coverage block of the report, as an error or a warning by its class (see [Exit codes](#exit-codes)).

Every output format shows what was not evaluated, and none renders an incomplete scan as passed.
JSON, SARIF, Markdown and text carry it through the coverage block, as they carry every other coverage error and gap, and in SARIF each entry is a tool execution notification.
The Bitbucket report names it in its details and annotations, and its result is `FAILED` for an incomplete scan whatever the gate.
The diagram lists it in a section above the legend, the ATT&CK layer (`-f navigator`) says in its description whether the scan is incomplete, and the Mermaid chart has a comment line for each entry.
No severity filter hides it.

A reason belongs to one of two classes.

- **The input is there and could not be analyzed.**
  Examples are `properties_unreadable` (a resource whose `Properties` are not a mapping, or whose property that names one resource, such as `RoleArn` or `GatewayIdentifier`, holds a list or another type), `policy_unreadable` (a policy document that the input holds and that cannot be read), `resolution_truncated` (modules nested too deep to follow, or an agent whose role the resolution budget ran out before it was read), `normalization_failed`, `evaluation_limit` (the policies of a role are larger than the evaluator can take), `analysis_error` (the analysis failed on a role) and `not_collected` (a read of the account that did not return its answer, a value that redaction withheld, or resources left out past the budget of one scan; see [What a gap means](#what-a-gap-means)).
  This makes the scan incomplete: the entry is an input error of the scan, and the scan ends with exit code 2.
- **The answer is outside the input.**
  Examples are `role_not_in_input` (a resource runs as a role that the input does not create: a literal ARN, a parameter or an import), `role_reference_unknown` (the attribute that names the role cannot be resolved to one role, which is the case for every agent in a raw `.tf` file), `managed_policy_not_vendored`, `managed_policy_unknown`, `policy_opaque` (an identity policy that is computed when the plan is applied, or built around references), `boundary_opaque`, `attachment_unresolved`, `rewritten_by_transform` and `settings_not_collected`.
  These are reported as coverage gaps at the level of a warning and never make the scan incomplete; `--strict` turns them into exit code 2, as it does every coverage gap.
  A customer managed policy behind `boundary_opaque` or `managed_policy_unknown` can be supplied with `--managed-policy` (see [A policy the input only names](#a-policy-the-input-only-names)).
  `settings_not_collected` is said only of a snapshot of a deployed account, once for each kind of resource the snapshot holds of which it does not hold in full settings that a built-in rule reads.
  That is a setting the collector does not read, and the values of the environment variables of an agent, which it withholds by design but where one equals the name, the id or the ARN of a resource of a kind an agent can own, collected in the same run (see [The three answers that can hold secret values](#the-three-answers-that-can-hold-secret-values)).
  The entry is listed under the kind in words, such as `S3 buckets`, with the `kind` `resource_kind`, which every other format writes as "resource kind", and its detail names the settings and the rules on them that were not evaluated, for example `rotation_rules` and `SM_NO_ROTATION` for `Secrets Manager secrets`.
  A rule is named as not evaluated when every way it can fire needs something the collector does not read, also when it reads a collected setting besides: `S3_PUBLIC_ACCESS` reads the bucket policy, and it needs the public access block as well, so the entry for S3 buckets names it as not evaluated.
  A rule that a collected value can make fire is named apart, as evaluated on the collected values only.
  The only such rule on this version is `AGENTCORE_RUNTIME_SECRET_IN_ENV`, which reads the values of environment variables.
  On this version the kinds are S3 buckets, DynamoDB tables, ECR repositories, Lambda functions, Secrets Manager secrets, AgentCore runtimes and AgentCore harnesses; they are worked out from the rules, from what the collector reads and from what its keep-lists withhold, not typed.
  A snapshot that holds none of a kind has no entry for it, and a plan or a template never has one.
  The entry raises no finding of its own, and it does not change the outcome of a collection that was complete (see [Scanning a deployed account](#scanning-a-deployed-account)).

A policy that is present and cannot be read, such as a trust policy that is not valid JSON, lists its role as not evaluated with the reason `policy_unreadable` and makes the scan incomplete.
So does a document that holds a value of the wrong type where AWS refuses it, such as a number as a `Sid` or as an `Action`, or null as an `Effect`.
So does a document that holds a parameter, when AWS would refuse it whatever the parameter is.
A document whose `Version`, an `Effect` or a whole statement is a parameter keeps the reason of its part, such as `policy_opaque`, because the parameter may be what makes it unreadable.
A path that depends on such a policy is never dropped without a notice.

An input with an IAM role whose trust policy a limit of the scanner left unread has one more coverage gap, `agentcore.roles_not_read`, at the level of a warning.
A role is judged by the AgentCore role rules only when it is an execution role, which needs its trust policy (see [The single-resource rules](#the-single-resource-rules)), and a trust policy that was not read names nothing.
The limits are five: the resolution budget cut the role short, a question about its trust policy met a limit of the IAM evaluator, its trust policy is larger than the policy reader reads (a value longer than 2,048 characters, more than 1,000 statements, more than 10,000 values or more than 262,144 characters of text), a value of it combines more `Fn::If` choices than the scan follows, or, in a template, it is an `Fn::If` between whole documents that are not the same, which the AgentCore role rules do not judge.
A limit that leaves the principals of the trust policy readable, such as a long value in a condition, names the role only when the AgentCore service may be among them: an Allow statement is read without its condition, and a Deny statement with a condition is left out, because it may not apply.
So on an input without an agent a Lambda role with a condition value of 3,000 characters is not named.
On an input that holds an agent, the analysis reads such a role itself: it lists it as not evaluated with `evaluation_limit`, a coverage error, and the scan exits 2.
A choice between documents is named when one of them may let the service in; where an agent runs as the role or gains it through a hop, the analysis lists the role as not evaluated with `trust_policy_opaque` instead, which says that its trust policy was not judged, while what the role allows and the paths through it are worked out as for any role; judging the rules across the documents is left for later.
A limit that leaves the whole document unread names the role, because the scan cannot rule the service out.
In Terraform source the reader of expressions stops first, at 20,000 characters: a `jsonencode()` trust policy with more than 1,000 statements, more than 10,000 values or more than 262,144 characters is not evaluated at all, and its role is not named; AWS's own limits on the size of a trust policy are far below these, so only a value longer than 2,048 characters is named there.
A trust policy that the input leaves open, such as a parameter, a variable or a value known only when the plan is applied, is not a limit of the scanner and is not named.
The scan gives each limit a gap of its own, which says that the AgentCore role rules were not evaluated for the roles it applies to and names them, at most 20 by address and the count of the rest, each with the message of its limit where it has one:

```text
the AgentCore role rules were not evaluated for 1 IAM role whose trust policy was not read because the resolution budget ran out: aws_iam_role.z
the AgentCore role rules were not evaluated for 1 IAM role whose trust policy is larger than the scanner reads: Capped (statement 0 Principal.Service holds a value of size 3000, the cap is 2048)
```

Nothing shows that such a role is an AgentCore execution role, so the gap is not an input error: it leaves the exit code as it is, and `--strict` turns it into code 2.
There is no gap when every role was read.
On an input that holds an AgentCore resource or an execution role, the analysis lists what it did not evaluate itself, and the gap names only the roles that no entry of that list names, so no role is named twice.
With an agent in the input that the budget did not cut short, the agent may gain such a role, so the analysis lists it as not evaluated itself, with `trust_policy_opaque` for a role the budget cut short and `evaluation_limit` for one whose trust policy is larger than the policy reader reads, and the gap does not name it again.
An agent whose role the resolution budget ran out before it was read is listed with `resolution_truncated`, and its detail says that the resolution budget ran out.
That is an input that was not analyzed, so it is a coverage error and the scan ends with exit code 2.
That entry names the agent and not a role, so a role the budget cut short beside it is named in the gap.

### Exit codes

`threatcode scan` keeps ThreatCode's exit codes, and what was not evaluated is part of the coverage block every report has.

| Code | Meaning |
|------|---------|
| 0 | Nothing at or above `--fail-on` remains, and the scan is complete |
| 1 | A finding or an agent path at or above `--fail-on` (default `high`) remains |
| 2 | The scan cannot be trusted: an input error, such as a resource or a role of the first class that could not be evaluated, or a coverage gap under `--strict` |

Each entry of `not_evaluable` is also an entry of the coverage block, with the code `agentcore.<reason>`, such as `agentcore.policy_unreadable`.
A reason of the first class is a coverage error, an input error like a file that fails to parse, and the scan ends with code 2 whatever `--fail-on` and `--min-severity` say, because the code rests on what was not evaluated and not on the findings that remain after a filter.
The report is still written, and `--write-baseline` writes no baseline from such a scan.
A reason of the second class, `settings_not_collected` among them, is a coverage gap at the level of a warning: it is named on stderr and in the report and leaves the code as it is, and `--strict` turns it into code 2, as it does every coverage gap.

This template has an agent whose role has a trust policy that is not valid JSON.

<!-- doc-input: name="agent.json" -->
```json
{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "AgentRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "AssumeRolePolicyDocument": "{\"Version\": \"2012-10-17\", \"Statement\": [",
        "Policies": []
      }
    },
    "Agent": {
      "Type": "AWS::BedrockAgentCore::Runtime",
      "Properties": {
        "AgentRuntimeName": "agent",
        "RoleArn": {
          "Fn::GetAtt": [
            "AgentRole",
            "Arn"
          ]
        },
        "NetworkConfiguration": {
          "NetworkMode": "VPC"
        },
        "AgentRuntimeArtifact": {
          "ContainerConfiguration": {
            "ContainerUri": "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest"
          }
        }
      }
    }
  }
}
```

The scan ends with code 2, also with `--fail-on none`, and the last three lines on stderr are these.

<!-- doc-example: command="scan agent.json --no-llm --fail-on none -o report.json" show="stderr" mode="trimmed" -->
```text
Scanned 2 resources in 1 unit, found 1 finding (incomplete: 1 input error).
1 agent, 0 agent paths, 1 role not evaluable
Error: scan incomplete (1 input error), exiting 2: agent.json: role AgentRole was not evaluated (policy_unreadable): the trust policy AgentRole#AssumeRolePolicyDocument is in the input and cannot be read (known, but not a JSON object that can be read as a policy), which leaves open whether Agent runs this role at all, which is reported as conditional
```

The one finding is `AGENTCORE_ROLE_NOT_EVALUABLE`, an info-severity note on the role.

`threatcode agentcore snapshot` uses 0 and 2 alone.
It ends with 0 when the snapshot was written and every call was answered, and prints the path of the file on stdout.
It ends with 2 and prints that path when the snapshot was written and is incomplete, which is exactly when a scan of it lists something as not collected.
It ends with 2 and prints nothing on stdout when nothing was written: the run was refused before any AWS call or for the root user, or an error stopped it.
Only stdout tells the two kinds of 2 apart.

---

## What the output formats show

The JSON of `threatcode scan` has `agent_blast_radius` and `not_evaluable` at the top level, each written only when it has content.
The other formats carry the same content in their own shape.

When `--min-severity` hides findings, the coverage block of every report says so under `hidden`, with the severity and the number of findings, as it does for every scan.
A row of `agent_blast_radius` whose agent path is not in the report keeps its `threat_id` and has `left_out` set to the step that removed it: `suppressed` for a suppression, `baselined` for the baseline, or `min_severity` for the filter.
The steps run in that order, so each row names one of them and matches one count of the coverage block; the key is on no other row.
Markdown says why beside the row, "(left out of this report: suppressed)", "(left out of this report: in the baseline)" or, after `--min-severity high`, "(left out of this report: below high)", and the text report says it after the row.

- **Markdown.**
  Each agent path has its hop table, the Deny statements that were set aside and the assumptions it rests on.
  A hop that passes a Deny that was set aside (see [Known limits](#known-limits)) gets one line below its table that names the policy and the statement and says why.
  The "Agent blast radius" section takes at most a third of the report's size budget, and each part of an agent's block (the reach, the aggregated reach, the grants set aside and what was not evaluated) lists at most 40 rows and says how many more the JSON report has, so the findings and the Coverage section are never pushed out.
  A row whose agent path the report's size budget left out ends "(not shown in this Markdown; see the JSON report)".
  Text that looks like a mention, such as `@octocat` or Bitbucket's `@{...}` form, is broken with an invisible joiner, so that it does not notify anyone on GitHub or Bitbucket.
  That has not been checked against a live page of either.
- **Text.**
  An input with an agent gets an Agents section after the findings, with each agent's roles, its agent paths and a count of what else it reaches.
- **Bitbucket.**
  The result is `FAILED` when a finding or an agent path at or above `--fail-on` remains, and for an incomplete scan whatever the gate.
  An agent path's annotation names its hops, and what was not evaluated is named in the details and the annotations.
- **SARIF.**
  An agent path is a result with ThreatCode's fingerprint under `partialFingerprints`, which reads the rule, the file, the entry and the target, so two paths of one entry and one capability to two targets stay apart from one scan to the next.
  Its message states the entry, the capability, the target, whether the target is the agent's own and the certainty in one sentence.
  The hops of a path are a code flow, a conditional step states its assumption, and the properties of each hop hold what the JSON shows for it, including `set_aside`.
- **Diagram.**
  Under the attack path panel an agent path panel draws the most severe agent paths hop by hop, with a dashed box for a target the input does not hold, and the legend names the boxes and their numbers (A1, A2).
  A section above the legend lists what the analysis did not evaluate, and a pill in the summary bar says whether that leaves the scan incomplete.
- **Mermaid.**
  The chart has one comment line for each agent path and for each entry of what was not evaluated.
- **Input and output errors.**
  `-o` pointing at a directory is refused.
  A lone surrogate, such as a `\ud800` escape, in an input that a parser claims is an input error: the report is written and the scan ends with exit code 2.
  A JSON document nested in the input, such as a policy given as a string, that holds one is unreadable, and its role is listed as not evaluated with the reason `policy_unreadable`, which makes the scan incomplete.

---

## What a run on public samples showed

The scanner was run on public code that its authors had not written, to see how often its findings are right.
This section says what was measured, on which version, by whom, and what the figures do not show.
Every scan below was made before this work was ported onto ThreatCode 1.0.0, at the commits it names, which the port keeps in its history; the scan is to be repeated on the port, and this section will be updated where a figure moves.
At the time of these scans the agent paths were called attack paths, and the section keeps that name for them.
Where the results are kept: `corpus/agentcore/results.json` holds every count below and nothing else, and a test keeps this section equal to it.

### What was done

1. The corpus is 59 public repositories of AWS-owned GitHub organizations that hold Amazon Bedrock AgentCore infrastructure as code, pinned by commit, with 134 units of infrastructure as code.
   `corpus/agentcore/README.md` says how they were found and synthesized.
   141 scanner inputs were scanned and 7 could not be.
   They hold 3966 resources and 97 agents (runtimes, harnesses and gateways open to anyone, the entry points of the analysis).
2. The first scan used the scanner at commit `02b0075c`, on 2026-11-23.
   The findings of the four rule families of this work were all labelled, not sampled: 809 findings.
   Each was labelled true, false or cannot tell against the input, by the rubric `corpus/agentcore/LABELLING.md`.
   The labels are those of AI models, not of people.
   Claude Sonnet 5.5 gave the first label of the role-level findings and of the single-resource findings.
   Two Claude Opus 5.5 labellers read every attack path independently of each other.
   They agreed on 49 of the 50 attack paths.
   The fiftieth, the gateway behind an enforcing policy engine, was read a third time by another Claude Opus 5.5 labeller, the three readings gave three different labels (true, cannot tell and false), and the orchestrating model ruled it false, because the finding stated a certainty the input does not prove.
   A Claude Opus 5.5 labeller read a random 100 of the others a second time without seeing the first label and agreed on all 100.
   Cases the rubric did not decide were ruled once per group by the orchestrating model, and the ruling was applied to every finding of the group.
   A human review of the attack-path labels has not been done yet.
3. Every false label was traced to a cause in the scanner, the causes were fixed, and the fixes were reviewed by independent reviewers.
4. The second scan used the scanner at commit `1a2bd82`, on 2026-11-24, over the same inputs.
   Each finding was compared with its counterpart of the first scan.
   A finding whose claim had not changed kept its label.
   A finding whose claim had changed (its certainty, the statements it cites, or the agents it names) was labelled again, blind, without its earlier label: 142 findings.
   Six Claude Sonnet 5.5 labellers read the 139 role-level ones, and two Claude Opus 5.5 labellers read the 3 attack paths independently.
   A Claude Opus 5.5 labeller read 40 of the 139 a second time and agreed on all 40.
   Another read 32 findings whose wording had changed and whose label had been kept, and agreed with all 32 kept labels.

### The first scan

Scanner at commit `02b0075c`.

| Rule family | Findings | Repositories | True | False | Cannot tell | Precision | 95% interval |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Attack paths (`AGENTCORE_PATH_*`) | 50 | 8 | 40 | 10 | 0 | 0.800 | 0.353 to 0.906 |
| Wildcard grants on an agent's role (`AGENTCORE_UNSCOPED_*`) | 415 | 22 | 385 | 30 | 0 | 0.928 | 0.917 to 0.981 |
| Rules on an agent's role | 173 | 30 | 173 | 0 | 0 | 1.000 | 1.000 to 1.000 |
| Rules on a single AgentCore resource | 171 | 31 | 170 | 0 | 1 | 1.000 | 1.000 to 1.000 |

The precision is the true findings divided by the true and the false ones.
With the one undecided finding counted as false, the last row is 0.994, interval 0.971 to 1.000.
All four families weighted by their size: 0.951, interval 0.917 to 0.984.
The interval of a family is the cluster bootstrap over repositories alone, which is what `corpus/agentcore/LABELLING.md` gives a stratum whose every finding was labelled.
Because every finding was labelled, the uncertainty that is left is about other repositories, not about a sample.
Outside the four families and outside every figure are 15 notes that a role could not be evaluated, which claim no defect, and the findings of older features of the scanner, which this work does not assess.

Why the 40 findings were false:

| Cause | Family | Findings |
| --- | --- | --- |
| The agent's own image repository, named by its container URI, reported as not its own | Attack paths | 6 |
| The agent's own memory, named in an environment variable, reported as not its own | Attack paths | 3 |
| A gateway behind an enforcing policy engine reported as definite | Attack paths | 1 |
| An update that needs `iam:PassRole` reported as definite where the input does not show that permission | Wildcard grants | 22 |
| Deleting a memory counted as the agent changing its own controls | Wildcard grants | 6 |
| One memory's ARN followed by `/*` reported as a wildcard | Wildcard grants | 2 |

### The second scan

Scanner at commit `1a2bd82`.

| Rule family | Findings | Repositories | True | False | Cannot tell |
| --- | --- | --- | --- | --- | --- |
| Attack paths | 41 | 6 | 41 | 0 | 0 |
| Wildcard grants on an agent's role | 407 | 22 | 407 | 0 | 0 |
| Rules on an agent's role | 173 | 30 | 173 | 0 | 0 |
| Rules on a single AgentCore resource | 171 | 31 | 170 | 0 | 1 |

Between the two scans, 809 findings became 792.
17 are gone (9 attack paths and 8 wildcard grants), every one of them labelled false in the first scan.
No finding labelled true or undecided is gone, and none is new.
650 kept their label: 352 were unchanged, 161 differed in the fixed wording of the description, and 137 in sentences of the capability catalog that are the same for every finding of a capability.
142 were labelled again and all came out true: 23 that had been false (22 wildcard grants and 1 attack path) and 119 that had been true.
The totals of the second scan are 4025 findings of all rules of the scanner, of which 41 are attack paths and 15 are notes that a role could not be evaluated.

### Later scans

The scan was repeated twice after later changes to how the analysis decides whether a target is the agent's own: with the scanner at commit `d306d6f` on 2026-11-26, and at commit `5ecd0be` on 2026-11-29.
Both gave the same 792 findings as the second scan, none gone and none new.
The attack paths whose claim changed were labelled again, 3 and then 12, each by two readers working blind, and all came out true, so the counts of the table of the second scan hold for both.
What moved in the counts is the certainty of the attack paths: 23 of the 41 were definite in the second scan, 21 at `d306d6f` and 16 at `5ecd0be`.
Each of the 7 that became conditional rests on a value of the agent that the input does not state, a value imported from another stack or an attribute of a custom resource, which could be the name of the target, so whether the target is the agent's own is left open.

### What the figures do not show

- The second scan is not a second measurement of precision.
  The fixes were written against the very findings of the first scan, so a clean result on the same inputs shows only that each known error is gone and that nothing labelled true was lost.
  No precision figure and no interval is given for it, only counts.
- The figure to quote for how the scanner did on code its authors had not seen is the first one: 0.800 for attack paths and 0.928 for wildcard grants, with their intervals.
- The attack paths come from 8 repositories (6 in the second scan), so the path figure says little about other code.
- The labels are those of AI models following a written rubric.
  A human review of the attack-path labels has not been done.
- Recall was not measured: nobody listed the paths the scanner should have found.
- The labels, the per-finding trail and the names of the samples' resources stay outside the repository.
  `results.json` holds counts only.

---

## Scanning a deployed account

The optional collector reads the AgentCore configuration of one AWS account and one Region into a snapshot file, and `threatcode scan` reads that file like a template or a plan.
It is a separate install, because the base install has no AWS SDK:

```bash
pip install "threatcode[aws] @ git+https://github.com/ajokunu/ThreatCode.git"
threatcode agentcore policy > collector-policy.json
threatcode agentcore snapshot --profile audit --region us-west-2
threatcode scan ~/threatcode-snapshots/agentcore-us-west-2-20261124T120000Z.json --no-llm
```

The collector has been run against one real AWS account by its authors, twice, with the identity of the lab operator of the proof lab (runs `r2d` and `r2e`, on 2026-12-16, in `us-east-1`, in an account made for the lab).
Both snapshots ended incomplete, with exit code 2 and four gaps, each a denied `iam:GetPolicy` of the AWS managed policy of one of four service-linked roles of the account, because that identity may not read AWS managed policies; the policy `threatcode agentcore policy` prints allows that read, and no run has tried it.
Apart from those two snapshots and the replay of the two recordings of that account's answers, every call it makes, every answer it keeps and every file it writes has been tested only against answers written by hand and checked by botocore's own Stubber against the service models.
The pull-request job installs botocore and boto3 1.44.18, the release the lab recorder's maps are written against; the monthly drift workflow runs the same tests against the newest release.
Treat the first run in your account as a test of the collector, and read the snapshot before you share it.
The collector writes snapshots on Linux and macOS and refuses on Windows, with exit code 2 before it reads anything, because Windows lacks the calls that make the file private to the user and safe from a link put in its place (`os.getuid`, `O_NOFOLLOW`, `os.fchmod`); `threatcode scan` and `threatcode agentcore policy` work on every platform.

### What it reads

It makes read calls from a fixed list and no other call: a guard on each client refuses any other operation, and any parameter that is not on the list, before the request is signed.
`threatcode agentcore policy` prints an IAM policy that allows exactly those actions and denies the ones in the list of what it never reads, so the collector can run under a role that holds nothing else.

- AWS STS `GetCallerIdentity`, to refuse the root user and to learn the account; its answer is not written.
- IAM `GetAccountAuthorizationDetails` for roles and customer managed policies only, and `GetPolicy` and `GetPolicyVersion` for an AWS managed policy that a role attaches and that ThreatCode does not ship.
- The AgentCore control plane: the list and get calls of runtimes (the versions an endpoint serves), runtime endpoints, harnesses, gateways and their targets, custom code interpreters and browsers, memories, policy engines and their policies, workload identities and the two kinds of credential provider, and the resource policies of runtimes, endpoints and gateways.
- The targets an agent can reach: the secrets of Secrets Manager, the repositories of Amazon ECR, the buckets of Amazon S3 and the tables of DynamoDB, each with its resource policy, and the configuration of each Lambda function a gateway target calls.

Every call stays in one account and one Region: the account of the profile's credentials, as `GetCallerIdentity` answers it, and the Region of `--region`.
The one exception is the policy of a bucket of another Region of the same account, which S3 lists with the others and which is read from that Region's own endpoint, so that no redirect is followed.
To learn each bucket's Region, the collector asks S3 for the buckets in pages of up to 1,000 on every request, since S3 answers the Region of a bucket only to a listing that carries a parameter, and it does not ask for one Region only, since an agent's role can reach a bucket of any Region.
A bucket whose answer names no Region, or a Region botocore does not know, keeps its policy unknown, and the snapshot records the read as not made with the reason `region_unknown`.
Before a request is signed, the guard checks every parameter that holds an ARN, and an ARN the collector builds from a name: its partition, its account and, where the ARN has one, its Region must be the run's.
A call that would name another account, Region or partition is not made, and the snapshot records it with the reason; a gateway target that calls a Lambda function of another account is then scanned with that function as a target outside the input, and the gap says why.
The guard is the control here, not the IAM policy: the policy cannot say for every action which account a resource must be in.

The policy allows `lambda:GetFunctionConfiguration` on `*`.
That lets the identity read the configuration of every function of the account, environment variables included, and not only of the functions the collector asks for.
The collector asks only for the functions that a gateway target names, and drops their environment values in memory as described below.
If you do not want the identity to hold that action, remove it from the policy: each such function is then a gap, and the run ends as incomplete, not with an error.

### What it never reads

- Secret values and tokens: `GetSecretValue`, `GetResourceApiKey`, `GetResourceOauth2Token`, `GetResourcePaymentToken` and the `GetWorkloadAccessToken` calls.
- What users and agents said and did: memory events and records, and the sessions of runtimes, code interpreters and browsers.
- Registry credentials and image content, the code of a Lambda function (`GetFunction`) and the environment of every function (`ListFunctions`).
- Objects in buckets and items in tables, IAM users, groups and their credentials, tags of any resource, and KMS.

### The three answers that can hold secret values

`GetAgentRuntime`, `GetHarness` and `GetFunctionConfiguration` return the environment variables of an agent or a function, and those can hold credentials.
Each answer is cut down in memory, before anything is written, logged or put into an error message, to the fields on the keep-list of its operation; a field that is not on the list is never copied, so a field a newer AWS SDK adds is dropped too.
Descriptions, prompts, tool schemas, URLs and headers are dropped.

Of an environment map, the snapshot keeps the name of every variable and the value of a variable only when it equals exactly the name, the id or the ARN of a resource the same run collected, and only of a resource of a kind the analysis can take as an agent's own: a memory, a code interpreter, a browser, a policy engine or policy, a workload identity, a credential provider, a secret, a repository, a bucket, a table or a Lambda function.
The analysis needs such a value: it is how an agent's configuration names its own memory, so that the memory's reach is listed as the agent's own and not reported as a path.
The name of a role, of an IAM policy, of a runtime, an endpoint, a harness, a gateway or a gateway target never makes a value kept, since the analysis never takes one of them as an agent's own.
The comparison is made through keyed digests with a key that is new for each run, so no other value outlives the call that returned it.
Every other value is written as withheld, and the scan reads it as unknown: never as absent, and never as a literal secret.
So `AGENTCORE_RUNTIME_SECRET_IN_ENV` decides on the values the snapshot holds only: it fires where one of them has the shape of a credential, which the name of a resource can have, and stays silent otherwise, also where a value was withheld.
The scan says so once for AgentCore runtimes and once for AgentCore harnesses, under `settings_not_collected` (see [What was not evaluated](#what-was-not-evaluated)).

A value that is kept discloses that the variable holds that resource's name, id or ARN.
A secret that happens to equal one is written.
Someone who can create a resource in the account and later read a snapshot can so learn whether a value equals the name they chose.

### What else the snapshot holds

Account ids are replaced one to one by `000000000000` and the ids that follow, and organization and organizational unit ids the same way, so equal ids stay equal and the analysis is unchanged.
`--keep-account-ids` keeps them.
The snapshot holds no caller identity, request ids, error messages or tags.
It holds one record of each call, made or not made, and a scan refuses a file that holds two records of one call, since no collection writes one.

Policy documents and Cedar policies are kept as written, apart from the account ids and the values of `aws:Referer` and `aws:UserAgent` conditions, which some bucket policies use as shared secrets and which are replaced.
That is a residual risk: a policy can name people, addresses, external accounts or anything else its author wrote into it, and the snapshot then holds it too.
Read a snapshot before you share it.

The file goes to `~/threatcode-snapshots/` by default, in a directory of mode 0700, as a new file of mode 0600 that is never overwritten.
A path inside a git work tree is refused unless `--allow-inside-git` is given.

### Credentials

`--profile` is required, and the profile given on the command line may not be `default`.
A profile chain may name `default` as its `source_profile`, because that is what you wrote.
The collector takes the profile from `~/.aws/config` and `~/.aws/credentials`, whatever `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` or `AWS_PROFILE` say, and ignores configured endpoint URLs.
A config file that cannot be parsed is refused with exit code 2.
Resolving the profile's credentials reads more files when the profile asks for them, as every AWS tool does: the token cache of IAM Identity Center (`~/.aws/sso/cache`, which botocore also writes when it refreshes a token), the cache of `aws login` (`~/.aws/login/cache`, or the directory `AWS_LOGIN_CACHE_DIRECTORY` names), the token file a `web_identity_token_file` in the profile names, a CA bundle, and the output of a `credential_process` program.

| Source of credentials | Used |
|---|---|
| Keys in the profile (`~/.aws/credentials` or `~/.aws/config`) | Yes |
| A role with a `source_profile` | Yes |
| IAM Identity Center (SSO) | Yes |
| `aws login` | Yes |
| `credential_process` | Yes: it runs the program the profile names |
| Web identity named in the profile (`role_arn` with `web_identity_token_file`) | Yes |
| Credentials in the environment (`AWS_ACCESS_KEY_ID` and the rest) | No |
| The container credentials provider | No |
| The instance metadata service | No |
| Web identity from the environment (`AWS_WEB_IDENTITY_TOKEN_FILE`) | No |
| A `credential_source` anywhere in the profile's chain | No: it reads one of the sources above |

A `credential_process` runs the program the profile names, as every AWS tool does.
Before it runs, the command says so in one line that names the profile.
The collector sets no time limit on that program: one that never returns keeps the command waiting, as it would keep any AWS tool waiting.
No text that comes from resolving credentials is shown: not what that program prints, not botocore's messages, not the files.
While a snapshot is taken, no record of the loggers of botocore, boto3, urllib3 and s3transfer reaches any handler, at any level, the root logger's included, because botocore logs what a failing `credential_process` printed when a refresh fails; their state is restored afterwards.
A failure is named by fixed words and the class of the error only, because such text can hold a token.
botocore's own clients for resolving the profile (an assumed role, IAM Identity Center) are the only other traffic.

The settings of the machine that every AWS tool honours are honoured here too: a proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, in either case, or where the environment names none, the system's proxy settings, which on macOS come from the network configuration) and a CA bundle (`AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` or `ca_bundle` in the profile).
When one is set, the command says so in one line before the first request, by name only and never by value, since a proxy URL can hold a password.

### What a gap means

A read that was denied, throttled, failed or cut short at its cap, and a read the collector decided not to make, is recorded as such in the snapshot.
A read is not made when what it would carry cannot be sent safely, for example a bucket whose Region botocore does not know or whose legacy name the call may not carry, or a function of another account or Region; that leaves that one answer unknown, and the run goes on.
Wherever the collector derives a later read from an earlier answer (a policy from the ARN a listing gives, a target from its id, a function from the ARN a target names), the outcome is the read, or a record of a read not made with its reason: a value that was withheld (`value_withheld`), missing (`value_missing`), of a form the call may not carry, or of another account, Region or partition never ends as a read that silently did not happen.
The gap for a read not made names the item concerned, such as the endpoint or the gateway whose value was withheld.
The same holds for an answer that AWS gives as a redirect to another endpoint, such as an S3 bucket that moved: the guard refuses the request that would follow it before it is sent, and nothing of that answer is kept.
A runtime that no endpoint names a version of is read with the listing alone: an invoke without a qualifier goes to the runtime's default endpoint, so the collector cannot know which version is served, and records the read of its configuration as not made, with the reason `version_unknown`.
The snapshot command then ends as incomplete, and the scan lists the runtime's configuration as not collected because no endpoint of the runtime names a version.
Where an endpoint's version was withheld and no other endpoint names one, the read is recorded once, with the reason `value_withheld`, and the scan says that the version was withheld, not that no endpoint names a version.
A value that AWS answered in a form the collector does not keep is withheld, and that too makes the snapshot incomplete: a policy document or a trust policy that is no JSON document, a Cedar statement, the name or ARN of a role or of an attached policy, the network mode of an agent, the configuration of a gateway target, and every other kept value.
The only kept values whose withholding leaves the snapshot complete are a short reviewed list that no part of the analysis reads, such as the state of a resource (creating, ready) and the model a harness calls; a test withholds each kept value in turn and holds that withholding one of those changes no finding.
The scan lists each withheld value as not collected, says what it is and that its form was refused, and never explains it as a value a plan leaves to apply.
A structure or a list that was withheld is written as unknown, never as empty, so a gateway whose policy engine block was withheld is not reported as one without a policy engine.
A withheld ARN stays unknown, it is not rebuilt from the id, and no resource policy is written for it: the policy that would have been read by it is a read not made.
A value of an environment map that the collector withholds by design leaves the snapshot complete: it stays unknown at its place.
What an unknown value, or a whole environment or container URI that was not collected, leaves open about which resources are the agent's own is described under [How to read an agent path](#how-to-read-an-agent-path): the path is conditional at most, under a `not_own` assumption.
Every unknown value of a snapshot carries the reason `not_collected`, wherever a report explains an unknown value: with what it is and why when a read did not return it or redaction withheld it, and as a value the snapshot does not hold otherwise.
A resource policy that was not collected, because its read was denied or its document withheld, is a policy that may deny: a path to that resource is conditional and names the policy.
Only a policy that AWS answered is not there counts as no policy.
In the same way, a part of an answer that AWS left out, where its model lets it, is absent, and only a part that was not read or was withheld is unknown.
A part that the model requires and an answer leaves out, such as the role a runtime runs as, the image it pulls or the list of a listing, is not collected: it is unknown, never absent, the snapshot command names it as left out and ends as incomplete, with exit code 2 and the path of the file on stdout, and a scan lists it as not collected because AWS answered without it.
Which parts the model requires is botocore's model, to which a test holds the collector's table (`threatcode.agentcore.collector.allowlist.REQUIRED`); a required part that no part of the analysis reads, such as the state of a resource, changes nothing when it is left out.
A runtime whose answer names no artifact runs no image that the snapshot names, so no repository is its own, and an endpoint that names no live version serves none.
Where the read of such a policy did not return, the policy of a runtime, an endpoint or a gateway, of a table or of a repository, the snapshot does not know whether the resource has one: the node takes part in the access analysis and raises nothing of its own, no rule finding and no trust-boundary threat.
A policy that AWS answered and the collector withheld is known to exist, and is a node as any other.
A role whose policies were not collected is listed under its address with the reason `not_collected`, with each of its parts that was not collected (its trust policy, inline policies, managed policies and permissions boundary), not as policies that lie outside the input.
That holds for a role an agent may gain through a hop as well: the trust policy of such a role is listed under `not_collected` too, with what it leaves open.
A runtime whose configuration was not collected is one entry, which says that its role was not collected as well, and not a second entry for a role that cannot be resolved.
`threatcode agentcore snapshot` then ends as incomplete, with exit code 2 and the path of the file on stdout, and names each such call on stderr.
A scan of the snapshot lists what it does not hold as not evaluated, with the reason `not_collected`, which is an input error, so the scan ends with exit code 2 as well.
The two agree: the snapshot command ends as incomplete exactly when a scan of its file lists something as not collected, the case of an account larger than one scan included.
A test holds this with each kept value withheld in turn.
A scan can still end with exit code 2 for a reason of the analysis alone, such as a policy it cannot evaluate, as it can for any template.
No policy that was not read is taken as no policy: a role whose policies were not read allows what is unknown, not nothing.
A snapshot in which every listing was denied holds no resource, because nothing was read that would have named one.
Its scan is incomplete like any other: it lists every read that did not return its answer, reports no finding, and ends with exit code 2.
Only a snapshot in which every read was answered and none named a resource is refused as holding nothing to analyze, as an empty template is.

One scan takes at most 10,000 resources.
A snapshot of a larger account is scanned all the same, up to 9,000 resources.
It keeps first the agents (every runtime, harness and gateway), what belongs to them (their endpoints, gateway targets, policy engines, policies and resource policies), the Lambda functions their gateway targets name, the roles of these and the policies those roles attach.
It keeps next every resource that a policy document of these names by one of the identifiers the analysis compares it by, its ARN, its id or its name, or by a path below one, together with the role that resource runs as and the policies that role attaches.
It keeps then what the policy documents of those name in the same way, and so on, as far as the analysis follows the hops that gain a role (four), so that a code interpreter an agent's policy names, the interpreter's role and the secret that role reads are kept together.
It keeps the rest last, in a stable order, and it stops at the first resource that does not fit, so that what it keeps is the head of that order.
Each kind of resource that was left out is listed as not collected with the counts and with what was kept whole before it, also when the agents alone are more than one scan takes, and the scan ends with exit code 2.

A snapshot file is at most 256 MiB.
The collector writes no larger file, and a scan reads a snapshot up to that size only when you name the file as a path of `threatcode scan`.
A collection whose snapshot would be larger writes nothing and ends with exit code 2 and nothing on stdout, with the message that the snapshot would take its size in bytes, more than the limit of a snapshot, 268435456 bytes (256 MiB), and that no scan reads a larger file.
A named file over ThreatCode's limit of one input file, 50 MB, is read only when it begins as the collector writes a snapshot, with the key `format` first, and a scan refuses a snapshot over 256 MiB with the limit named in the same words.
A directory walk never reads a file past 50 MB, whatever the file is called: a snapshot over that size found in a directory is not read, and the coverage gap `discovery.snapshot_too_large` names it and says to name it as a path.
The same holds for a snapshot that grows after the walk measured it: the read stops at the limit and gives the same gap.
The limit is one of bytes and not of memory, because the whole document is parsed before anything is checked.
The memory and the time of a scan grow with the file.
Measured on snapshots of 16, 32 and 64 MiB that hold the roles, policies, secrets, buckets, tables and repositories of a large account, a scan used 238, 404 and 544 MiB of memory (Python allocations at their peak: 144, 246 and 355 MiB) and took 5.0, 9.6 and 10.8 seconds.
Extended to the limit at the rate measured between 32 and 64 MiB, a scan of a 256 MiB snapshot needs about 1.4 GiB of memory and 20 seconds; at the steeper rate measured between 16 and 32 MiB, about 2.5 GiB and a little over a minute.

### Limits of the collector

- One account, the profile's, and one Region per run; the guard refuses every other one.
- No tags, so a condition on tags stays conditional.
- No KMS key policies.
- None of the settings that the single-resource rules read on a bucket, a table, an ECR repository or a function: not the encryption, the versioning, the logging or the ACL of a bucket, the encryption or the point-in-time recovery of a table, the tag mutability or the scan on push of a repository, or the VPC of a function.
  The snapshot marks each of them unknown.
  On a snapshot a rule fires only when its condition holds, and a setting the collector did not collect leaves it undecided, so a scan of these resources reports no finding on such a setting, whether missing encryption, a mutable tag or a function outside a VPC, and the absence of such a finding says nothing about them.
  A condition is undecided only where the part of the value it reads was not collected: `exists` and `not_exists` on a block that is there are decided whatever one of its members is, and a comparison on one member reads that member.
  The scan says so: it lists each kind of the snapshot that has such settings once, under `not_evaluable` with the reason `settings_not_collected`, naming the settings and the rules that were not evaluated (see [What was not evaluated](#what-was-not-evaluated)).
  That entry is of the class of what lies outside the input, so it does not make the scan incomplete, and a snapshot that was collected in full scans with the exit code it had.
- No rotation setting of a secret, so `SM_NO_ROTATION` decides nothing on a snapshot and is named in the entry for Secrets Manager secrets; a scan of a snapshot never reports it, and its absence says nothing about whether a secret rotates.
  `SM_LONG_ROTATION` applies to an `aws_secretsmanager_secret_rotation` resource, which a snapshot never holds, so it never fires on a snapshot either, and no entry names it.
- Nothing behind a service's own actions: what an agent's code, tools or memory contents do is outside the snapshot, as it is outside a template.
- A snapshot holds of each resource the attributes the converter writes, listed in `threatcode.agentcore.collector.convert.ATTRIBUTES`, of each block in them the members the collector read, and nothing else.
  An attribute or a member it writes is known, or known not set where AWS answered none, as the `kms_key_id` of a secret without a customer managed key is, so `SM_NO_KMS_KEY` fires on it.
  Every other attribute, such as the `tracing_config` of a Lambda function or the `recovery_window_in_days` of a secret, and every other member of a block, such as the private endpoint of a JWT authorizer, the scopes of an OAuth credential provider or the network mode configuration of a harness, was not collected, so a condition on it is undecided for a custom rule (`--rules`) as for a built-in one, `exists` and `not_exists` included, and never makes the rule fire.
  A list is as long as AWS answered, with one exception: of the audiences, clients, scopes and custom claims of a JWT authorizer the collector keeps only whether each is set, so a snapshot holds that such a list has members and not how many, and a condition on a member past those it holds is undecided.
  The map of an agent's environment variables holds every name AWS answered, so a variable it does not hold is not set.
  A condition on a derived fact (`_tc`) is decided by the fact's own value, as on a plan.
  The entries of what was not evaluated name only the settings the built-in rules read, so a custom rule that is silent on a snapshot for this reason is named in none of them; the absence of its finding says nothing about the attribute.
- ThreatCode works out facts for its rules from a resource and the resources that belong to it, such as a bucket and its bucket policy, and on a snapshot it does so from the values the snapshot holds alone.
  It never takes an absent setting for the provider's default there, a setting that belongs to another resource is unknown unless the snapshot holds that resource in full (the bucket policy of a bucket, the policies of a role, the policy of an ECR repository), and a link to a resource or a role outside the snapshot is unknown.
  So ThreatCode's rules on Secrets Manager, ECR, IAM and Lambda run on a snapshot and fire only on what was collected.
  Every rule on an S3 bucket needs a setting or a public access block the collector does not read, so none of them is evaluated on a snapshot.
- No public access block of S3, neither the bucket's nor the account's.
  `S3_PUBLIC_ACCESS` needs it beside the bucket policy, so on a snapshot the rule is not evaluated, and the entry for S3 buckets names it.
  A collected bucket policy that is open to everyone is still part of the agent analysis: where an agent reaches the bucket, its agent path says so.
  Reading the public access block needs two more read calls and two more actions in the collector's policy, and is left for a later release.
- A scan of a snapshot gates like a scan of a template, at `--fail-on high` by default, so a snapshot whose findings are all medium or lower exits 0 unless you pass `--fail-on medium` (see [Exit codes and the default gate](#exit-codes-and-the-default-gate)).
  `SM_NO_KMS_KEY` is low, with confidence 0.5, and `SM_NO_RESOURCE_POLICY` is deprecated in ThreatCode 1.0.0, so it is not reported.

---

## Known limits

These are the limits of the analysis as it stands.
Some come from static analysis in general, and some from what has not been built.

**What static analysis cannot see**

- The agent's code and its tools.
  ThreatCode reads IAM and resource configuration.
  It cannot tell which tools an agent actually exposes to the model, or what a tool does with its input.
  A path says what the role allows, not what the agent will do.
- Anything outside the input.
  A role, a policy or a resource in another stack or another file is an external target, or unknown.
  A cross-stack import is unknown.
- A single-resource rule that reads a fact the scan cannot determine is silent: nothing in the report names the rule, and the unknown fact neither adds an entry nor changes the exit code ([The single-resource rules](#the-single-resource-rules) has an example).
  The cases met most are a value given by a parameter, one imported with `Fn::ImportValue`, and one chosen by `Fn::If` whose branches do not give one definite value, such as a reference whose other branch names a resource outside the input or cannot be read.
  A fact that is unknown because input was not analyzed is the exception: the resource is listed under `not_evaluable` for that cause.
- Service control policies, session policies and service-side session scoping are not modeled.
  They can only narrow what a role can do, so a path may be blocked by one that ThreatCode does not see.
- Cross-account evaluation is not modeled.
  Unless two accounts are provably the same, an answer that depends on it is at most conditional.
- The account and the region are never bound: a literal account or region in a pattern is taken to be the deployment's own, as an assumption, which makes the answer conditional.
  The partition is bound to the one that the literal ARNs of the input name outside its policy documents, or to `aws` when nothing names any.
  When only a policy names another partition, or the literal ARNs name more than one, it is not bound, and a pattern that writes one out matches on the assumption that the input is deployed there.
  A provider region is not read for it.
- Cedar policies are checked for their mode and for an unconditional permit-all.
  They are not evaluated, and the bodies of `when` and `unless` clauses are not read at all: a policy whose forbid of everything sits under a clause gives unknown, and not a definite answer either way.
  A call through a gateway, from an anonymous gateway to its targets or through `bedrock-agentcore:InvokeGateway`, is therefore definite only when the gateway has no policy engine, the engine is in `LOG_ONLY` mode, or the engine and all its policies are in the input and every one of them permits everything and is itself enforced.
  A policy is enforced when its own `EnforcementMode` is `ACTIVE` or not set; a permit of everything in `LOG_ONLY` permits nothing.
  In every other case, among them an engine outside the input, an engine with no policy in the input and a policy whose mode is given by a parameter, the hop is conditional and names the engine.
  The Terraform provider has no argument for a policy's mode, so in a plan a hop through an engine that enforces is always conditional.
- `Condition` blocks in policy statements are not evaluated.
  A grant that rests on one is conditional, and the hop says so.
  One shape is read: an Allow whose condition requires `aws:CalledVia`, `aws:CalledViaFirst` or `aws:CalledViaLast` with `StringEquals`, `StringLike` or `StringEqualsIgnoreCase`, plain or `ForAnyValue:`, gives a call the agent makes directly nothing, because AWS sets these keys only when a service makes the call.
  Such a statement is set aside for the agent's own reach, and another statement that gives the same reach is cited instead.
  A call the named service makes on the agent's behalf uses the agent's credentials and meets the condition, so an agent that can drive the service may reach what the statement allows that way.
  The scanner does not follow that route: a grant that works only through a service is listed in the blast-radius block and not counted.
- Conditions of the template (`Fn::If`) are correlated inside one policy document and nowhere else.
  Two policies that use one condition, and a document-level `Fn::If` beside an inner one on the same condition, are treated as independent.
  Choices inside `Fn::Join`, `Fn::Sub` or nested ifs are not correlated.
- Not every wrong type in a policy is checked yet.
  A number as the `Id`, and null as the `Version` or a `Sid`, are still read.
- A trust policy that cannot be read does not show that the service can run an agent as its role.
  Every path of the agent, every row of its blast radius and every role-level finding of the role is then conditional and names the trust policy.

**What the analysis takes as given**

- The caller sends its requests over TLS.
  A Deny in a resource policy whose only condition is `Bool` or `BoolIfExists` on `aws:SecureTransport` with the value false, which is what CDK's `enforceSSL` writes, applies only to requests that are not sent over TLS.
  Whoever controls the agent sends its requests over TLS, as the AWS SDK does, so the statement is set aside and the hop keeps its certainty.
  The hop names the statement: under `set_aside` of the hop in the JSON, in a line below the hop table in Markdown and in the properties of the hop in SARIF.
  A Deny with a second key or operator, or with the value true, is left as one that may apply.
  The same Deny in an identity policy is evaluated like any other Deny with a condition.

**What the catalog assumes**

- Every capability is derived from AWS documentation and published research.
  Five of them, `runtime.invoke`, `image.pull`, `interpreter.invoke`, `runtime.exec` and `iam.pass_role_create.code_interpreter`, were performed against one live account by the proof lab in run `r2e`, on 2026-12-16, and are tagged `live-proven`; the others have not been proven against a live account.
  The tag covers the part the lab performed: on the vulnerable stack both agents share one role, so for `runtime.invoke` and `runtime.exec` the run could not tell a gained role from the caller's own (`runtime.exec` printed an identity and read no credentials); inside a code interpreter session the identity printed was the interpreter's role, and in the pass-role proof the passed role, and neither is the agents' role; and it varied no gate.
  A role may succeed with fewer actions than the catalog asks for, and a secret encrypted with a customer managed key also needs `kms:Decrypt`, which the catalog does not ask for.
  Each capability lists its own caveats in `metadata.caveats` of the finding.
- An action that lists no resource type in the AWS service reference applies, by AWS's own rule, to `*` only.
  AWS's own policies scope such actions anyway, so a scoped grant of one is reported as conditional under an `open_question` assumption.
- For some operations the AWS service reference lists further actions beside the one the catalog counts.
  The catalog accounts for each of them, from what AWS's documentation says about it (read on 2026-11-24, the sentences recorded as facts).
  A further action is not asked for when AWS's documentation says which permission an ordinary request of the operation needs and ties the further action to a feature of the request or to another caller; the fact quotes both sentences and names the operation, and the capability's caveats name the further action with its fact.
  These are `InvokeAgentRuntimeForUser` beside `InvokeAgentRuntime` (only a call with the user id header), `UpdateMemoryRecordExpirySpecification` beside `BatchCreateMemoryRecords` and `BatchUpdateMemoryRecords` (only a request that sets or removes a record expiry), and `sts:TagSession`, `sts:SetContext` and `sts:SetSourceIdentity` beside `sts:AssumeRole` (only a request that passes session tags, a context assertion or a source identity).
  A session that already carries a source identity passes it on to the role it assumes, which then has to allow `sts:SetSourceIdentity` as well; a template or a plan does not show whether the agent's session carries one, and the caveats of `sts.assume` say so.
  AWS's sentence on role chaining asks for `sts:SetSourceIdentity` in both policies without naming that state; that only a session that carries a source identity needs it is this project's reading, recorded as such in the fact's note.
  Likewise a session that already carries transitive session tags passes them on to the role it assumes, and the pages read do not say whether that role's trust policy then has to allow `sts:TagSession`; the caveats of `sts.assume` name that state too.
  In S3 they are `s3:GetObjectVersion`, `s3:GetObjectTagging`, `s3:GetObjectLegalHold` and `s3:GetObjectRetention` beside `s3:GetObject`, `s3:PutObjectAcl`, `s3:PutObjectTagging`, `s3:PutObjectRetention` and `s3:PutObjectLegalHold` beside `s3:PutObject` (only a request that sets an ACL, tags or an Object Lock setting), `s3:BypassGovernanceRetention` beside `s3:DeleteObject`, and the `s3-object-lambda` action of the same name beside each of the three (only a request through an Object Lambda Access Point).
  In DynamoDB they are `dynamodb:ReadDataForReplication` and `dynamodb:WriteDataForReplication` beside the item reads and writes: AWS's example policies for reading and writing items allow neither, and AWS names them as the permissions of DynamoDB's replication service principal.
  For an image pull they are `ecr:BatchImportUpstreamImage` and `ecr:CreateRepository` (only a pull through a pull through cache rule, the second only while the cached repository does not exist) and `ecr:TagResource`, which AWS's pull-only managed policy does not allow and which a repository creation template applies with the role Amazon ECR assumes; of all the exceptions, this last one rests on the weakest reading.
  Every other further action is a second permission, handled as `iam:PassRole` is: the counted action is certain only where the role also holds the further action for certain, and otherwise the hop is conditional and names it as an `open_question` (`call-without-...`).
  The ones that stay second permissions for want of such sentences are `PassCapacityProvider` beside `CreateAgentRuntime` and `UpdateAgentRuntime`, `CreateGateway` beside `UpdateGateway`, `SynchronizeGatewayTargets` beside the two gateway target operations, and `TagResource` beside the six create operations: AWS's pages list the `tags` parameter of each create, and none says which creates need the permission.
  `CreateMemory` and `GetMemory` beside `CreateHarness` stay second permissions because AWS says that a harness created without a memory configuration gets a managed memory, so the request of the default kind involves a memory.
  `s3:DeleteObjectVersion` beside `s3:DeleteObject` is neither: AWS says a delete that names no version needs `s3:DeleteObject` alone, and also that an explicit Deny of `s3:DeleteObjectVersion` in a bucket policy makes deletes of unversioned objects fail.
  So the role is not asked to hold it, and a Deny of it is asked of the role's policies, its permissions boundary and the bucket policy: one that may apply makes the delete conditional under `no-deny-of-s3-deleteobjectversion`, naming the Deny.
  AWS's note shows that S3 checks `s3:DeleteObjectVersion` on such a delete, and that check is evaluated against every policy that applies, so a Deny in the role's own policies counts as one in the bucket policy does.
  The note speaks of unversioned objects only, and no input shows that a bucket has never been versioned: a template states what is to be deployed, not the bucket's history, and versioning can be switched on outside it.
  A Deny that applies for certain therefore never removes the delete either: it makes it conditional under `versioned-bucket-s3-deleteobjectversion` and `no-deny-of-s3-deleteobjectversion`, naming the Deny.
  So a plain S3 read, write or delete, a DynamoDB read or write and a plain `sts:AssumeRole` are definite where the role holds the action and no Deny takes it away.
  AWS's Service Authorization Reference was read as well (2026-11-24) for a statement of which actions a caller must hold beside the one it calls.
  Its actions table has no column of dependent actions, and its operations table maps each operation to the actions that authorize it, the same list as the service reference the catalog reads, so it settles none of the second permissions.
  The second permissions of the create operations (`TagResource`, `PassCapacityProvider` beside `CreateAgentRuntime`, `CreateMemory` and `GetMemory` beside `CreateHarness`) are asked of a create as of any other action.
  So a role that holds `CreateCodeInterpreter` and not `TagResource` has a conditional create finding that names `call-without-bedrock-agentcore-tagresource`.
  Whether a create without tags is accepted without `TagResource` is not settled by any page of AWS's documentation read, and is for a live test to settle; the example `passrole_privesc` reports its one path as conditional for this reason.
- `ListSessions` and `ListActors` are not counted for reading a memory: by their API reference pages, they return the identifiers of sessions and actors and the time a session was created, not what was said or stored.
- The role of an open gateway is evaluated as an upper bound, because the caller acts through the tools the gateway offers.
- A gateway whose inbound authentication cannot be determined is taken as open, and its paths are conditional.

**What is not connected yet**

- The Deny side of a resource policy is read, the Allow side is not.
  The resource policy that the input attaches to a runtime, a runtime endpoint, a gateway, a memory, an S3 bucket, a Secrets Manager secret, an ECR repository or a DynamoDB table is evaluated with the role's own policies.
  A Deny that applies for certain removes the path.
  A Deny that may apply (a `Condition`, a principal or a resource that cannot be matched for certain) makes the path conditional, and the hop names the statement.
  A policy that the input states and that cannot be read makes the path conditional, and the role that takes it is listed as not evaluated, which is an input error and ends the scan with exit code 2.
  A policy whose attachment the input does not settle, or that exists only under a condition, makes a path conditional only where it would deny the request.
  A policy that is a resource of its own names its target in a property, and it is taken to be about another resource only where that text cannot be any spelling of the target that AWS accepts there.
  A bucket policy and a repository policy name their target by its name, a DynamoDB resource policy by its complete ARN, and a secret policy by the secret's name, its complete ARN or a part of that ARN from its start, since Secrets Manager finds a secret from part of its ARN.
  An ARN in a property that takes a name may still name the target where its name is the target's, and for a kind whose spellings are not recorded only an ARN in another partition, service, Region or account is another resource.
  Text that may name the target makes the policy one that may apply.
- A resource policy that allows a principal is not followed as a grant.
  An agent whose role has no statement for an action is not reported as reaching a resource whose resource policy lets it in.
  `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` still reports the open case as a single-resource finding.
- The CDK assets repository holds every image that a CDK app of that account and Region publishes, so an agent's own repository can be shared with other images, and ThreatCode does not report that.
- A value of an environment variable that equals a resource's name, id or ARN is read as naming that resource where no other resource could carry the same text, even when the input means something else by it.
  A stage called `prod` beside a memory called `prod` makes the memory the agent's own, and no path to it is reported.
  The blast radius says why it took the target as the agent's own (`own_named_by`), so such a case can be told apart.
- A value that is, as a whole, a Region code, `${AWS::Region}` or `${AWS::AccountId}`, and that no resource of the input states, is taken to be a Region or an account, so it leaves nothing undetermined, even beside a resource whose name AWS makes and that could have been given that text.
- A resource of the same kind whose name is unknown, or that has no name, keeps a literal value from naming a resource of that kind by its name, and by its id where the kind's vendored name pattern admits the value, because it could have the same name; it never keeps one from naming a resource by its ARN.
  The target is then not taken as the agent's own, and a grant that is not confined to it is reported, at conditional certainty at most, under a `not_own` assumption.
- A role that may create a role and then pass it is not followed: an update counts with `iam:PassRole` that the role holds, never with one it could give itself by creating a role first.
- A resource policy that the input does not hold is not guessed at.
  That covers a policy on a resource outside the input, a policy another stack attaches, and a policy argument that the provider computes and the plan leaves unknown because the configuration does not assign it, on a resource the plan creates.
- A resource policy that the input holds and does not show is a policy that may deny, and the path it governs is conditional and names it.
  That covers a policy argument the configuration assigns and the plan leaves unknown, a template parameter, a policy the collector did not collect, and the computed policy argument of a resource that exists already (its ARN or id is known), which is the policy that resource has.
- These resource policies are not read: the permissions of a Lambda function (they only ever allow), S3 access points, the ECR registry policy and the replicas of a DynamoDB global table.
- A resource policy whose text is put together from references (`Fn::Sub`, `Fn::ToJsonString`, a `jsonencode` over a computed value) cannot be read, so the hop it governs is conditional.
- A Deny that names one role by reference is known not to apply to another role only where both roles state their names.
  Without names the two ARNs are not known to differ, and the other role's path is conditional.
- In a Terraform plan, a list of several values that are known only after apply, such as `resources = [a.arn, b.arn]`, cannot be told apart element by element.
  The reach is listed as unknown and no path is reported.
  Three fixtures give no path in their plan for this reason, where the template gives one: `browser_role`, `interpreter_role` and `runtime_exec`.
  A Terraform user with a role built from several attributes gets "unknown", not a finding.
- A `jsonencode` policy that reads several values that are not known at plan time is one opaque expression.
  The role is reported as not evaluated, with the reason `policy_opaque`.
- On a plan that creates a role, an inline policy that a `dynamic` block generates cannot be seen, because the plan marks the inline policy of every new role as unknown.
  The role is not listed as not evaluated for it, since that would flag every role the plan creates.
  Terraform source does not get as far: it gives no agent path, and the role of each agent is reported as not known.
- Terraform source gives no agent paths, because the analysis does not resolve the references between its resources; that needs a plan.
  The role of every agent is listed as not evaluated with the reason `role_reference_unknown`, a warning, so the scan does not fail for it.
- In Terraform source, a policy is evaluated for the rules only when it is written wholly in literals, such as a `jsonencode()` of literal values.
  One that reads a variable, a local, a module output or a data source is not, and neither is a trust policy written as one escaped string, such as `"{\"Version\": ...}"`, because the HCL reader keeps the backslash escapes as written and the scan does not take such text as proof.
  A trust policy written as a heredoc (`<<EOF`) is not read either.
  For such a role the AgentCore role rules are not evaluated, and a file without an agent reports nothing about it and exits 0, also when the trust policy names the AgentCore service.
  An agent in the same file that runs as the role is listed as not evaluated with `role_reference_unknown`, with the finding `AGENTCORE_ROLE_NOT_EVALUABLE`, as every agent in Terraform source is, and the role itself gets no finding.
  Write the policy with `jsonencode()`, or scan the plan.
- A Terraform module that a variable default switches off, and whose only file fails to parse, is not known to hold an agent, so no agent of it is analyzed, judged by a rule or listed as not evaluated.
  Where the rest of the input holds an AgentCore resource, the file that fails to parse is a `parse.failed` error and the scan exits with code 2.
  Otherwise a scan of the root module's file, such as `threatcode scan main.tf`, stays silent about it and exits 0, as ThreatCode's own reading of the source does.
  A scan of the directory, such as `threatcode scan .`, also reads the module's file as an input of its own, so it exits with code 2 and the error `parse.failed` for that file (`m/main.tf`), as before this work.
- Terraform state is not an input yet.
  Scan the plan JSON.
- A pattern such as `secret:name-*` can name other secrets and is reported as a wildcard.
  `secret:name-??????` is scoped, in the input and outside it.
- The ARN of a resource followed by `/*` is reported as a wildcard when the vendored CloudFormation schema gives the identifier of its kind no pattern that rules out a slash, because ThreatCode cannot rule out an id that holds one.
- Two resources in the input are taken to be two resources, unless the input states one ARN for both.
- Managed policies other than the 37 whose documents are included are not evaluated, and the role they are attached to is listed as not evaluated.
- A role that a plan reads through a data source (`data "aws_iam_role"`, an entry of mode `data`) is not judged by the role rules, also when its trust policy names the AgentCore service: such a plan alone exits 0 and reports nothing about the role.
  The plan holds the role's trust policy and every policy the plan itself attaches to it, and not what is attached to it elsewhere.
  So an agent that runs as such a role, or gains it through a hop such as `sts:AssumeRole` or `iam:PassRole`, reaches what the plan's policies grant, at most `conditional`, because a policy attached elsewhere may deny it; the role is listed once as not evaluated with `policy_opaque`, a warning, with the finding `AGENTCORE_ROLE_NOT_EVALUABLE`, because it may reach more than is listed.
  So a path that would be `definite` through a role the plan creates is `conditional`, and its finding one severity lower, through such a role, such as `AGENTCORE_PATH_SECRETS_READ` at medium instead of high; a path that is `conditional` anyway, such as one through `iam:PassRole`, keeps its severity.
  A plan that failed the default gate (`--fail-on high`) only through such findings now passes it; `--fail-on medium` brings them back, as for every conditional agent path, and the role's row says why.
  Scan the plan or the template that creates the role to have it judged in full.
- Each input of a scan is analyzed by itself, so an agent in one file and its role in another file of the same scan do not meet: the role is outside the agent's input.
- On a very large Terraform plan the resolution budget can run out before an IAM role is read.
  The plan's entries are resolved in their order, so the order then decides which roles are read: a role listed after a large fan-out of `count` instances may be cut short, and the same role listed first is read.
  Such a role is not judged by the role rules, and the scan names it in the coverage gap `agentcore.roles_not_read`, also when another role of the input was read and admits it, unless the analysis lists it as not evaluated itself (see [What was not evaluated](#what-was-not-evaluated)).
  Only a plan's fan-out of counted instances has been seen to run the budget out; the templates and the Terraform source tried for it, of up to 20 MB, spent a sixth of it or less.
- On a snapshot, ThreatCode's exposure and reachability analysis and the context it sends to an LLM read a stated null, and a key missing from a block the snapshot holds in full, as unknown, where the rules read the null as a value and the missing key as absent.
  Both readings err toward unknown.

**Cost**

- The walk builds every path of an entry before it cuts at the limits above, so its time grows with the number of entries times the reach of each.
- An input without an AgentCore resource that holds IAM roles is checked for an AgentCore execution role (see [The single-resource rules](#the-single-resource-rules)) by reading the trust policies of its roles alone, with the same output, which loads the IAM evaluator and nothing else of the analysis.
  In CPU time (medians of 15 interleaved runs on a loaded machine), such an input takes 1.05 to 1.09 times as long as before this work at 2,000 resources and 400 roles, and 1.14 to 1.15 times as long (about 0.03 to 0.04 seconds more) when small; an input without IAM roles takes 1.02 to 1.06 times as long.
  Between runs these ratios moved by about 0.05.
- A snapshot is bounded in bytes (256 MiB) and not in memory: it is parsed whole before anything is checked, so a snapshot of many small values needs many times its size in memory.

**Not covered here**

- A live account was used only for the proof lab under `lab/agentcore`: in run `r2e`, on 2026-12-16, in one dedicated account and one Region, with CloudFormation, five of its seven proofs ran on both stacks, and the action each drives was allowed on the vulnerable stack and denied on the fixed one.
  The two memory proofs and the Terraform half of the lab have not run, so whether a memory path can be exploited, and whether a Terraform deployment of the lab behaves the same, has not been tested against AWS, and nothing outside the lab's stacks has been.
  The ratings are unchanged: the agent paths of `passrole_privesc` and of the lab stacks are still what the scan calls them, conditional where it says conditional.
- Recall has not been measured: the run on public samples labelled what the scanner reported and did not list the paths it should have found, and a human has not reviewed the labels of the agent paths.
  The section "What a run on public samples showed" has the figures and what they do not show.
