# What the lab costs

List prices in US dollars for US East (N. Virginia), read from the public AWS pricing pages on 2026-11-21.
Prices differ by Region and change; read the pages again before a run.
The same numbers are in `labkit/costs.py`, which is what the deploy scripts print, and `tests/test_lab` holds the two together.
Nothing here was measured: the lab has run since, but no bill was read.

## Prices used

| Item | Price | Source |
| --- | --- | --- |
| AgentCore Runtime v1 CPU | $0.0895 per vCPU-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore Runtime v1 memory | $0.00945 per GB-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore Runtime v2 CPU | $0.1276 per vCPU-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore Runtime v2 memory | $0.0169 per GB-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore Code Interpreter CPU | $0.0895 per vCPU-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore Code Interpreter memory | $0.00945 per GB-hour | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| AgentCore short-term memory ingestion | $1.00 per GB, 12 KB minimum per event | https://aws.amazon.com/bedrock/agentcore/pricing/ |
| Secrets Manager secret | $0.40 per secret per month, prorated by the hour | https://aws.amazon.com/secrets-manager/pricing/ |
| ECR storage | $0.10 per GB-month, transfer in free | https://aws.amazon.com/ecr/pricing/ |
| CloudWatch Logs ingestion | $0.50 per GB, first 5 GB free | https://aws.amazon.com/cloudwatch/pricing/ |

The lab templates do not set a platform version, and a new runtime then uses v1 according to the Terraform provider documentation for 6.73.0.
The ceiling below uses the v2 prices, which are the higher ones.

## While a stack exists and is idle

Runtimes, memories and the code interpreter bill by use: a runtime with no session, a memory with no new event and an interpreter with no session cost nothing.
What bills by the hour is two secrets and the proof agent image in two repositories.

- Two secrets: 2 x $0.40 / 730 hours = $0.0011 per hour.
- Image storage: 2 x 0.07 GB x $0.10 / 730 hours = $0.00002 per hour.
- Together: about $0.0011 per hour, $0.027 per day.

The vulnerable and the fixed stack hold the same billable resources, so the numbers are the same for both.
The log groups AgentCore creates hold a few kilobytes and stay inside the free tier of CloudWatch Logs.
The permissions boundary, the roles, the tags and the service-linked role AgentCore creates with the first runtime cost nothing.
Short-term memory also has a price for storage and for retrieval; the lab stores a few kilobytes of marker events, which rounds to nothing.

## One run of all seven proofs

A proof run starts 26 sessions: 13 per entry agent, counting the sessions it causes in the other runtime and in the code interpreter.
A session bills from start to end for the memory it holds and for the CPU it uses.

- Typical: 26 sessions of about 90 seconds at 0.5 GB with 5 seconds of CPU each, at v1 prices, is about $0.01.
- Ceiling: 26 sessions that all run to their 300 second cap at a full vCPU and 1 GB, at v2 prices, is about $0.31.

A run deployed without memory (`--without-memory`) does not start the 8 sessions of the two memory proofs.
Its 18 sessions cost about $0.004 in the typical case and $0.22 at the ceiling.

The cap is real: the templates set the runtime session lifetime to 300 seconds and the idle timeout to 60 seconds, and the proof agent asks for 300 second interpreter sessions, which the drivers stop when a proof ends.
The memory events and the Secrets Manager calls of a proof run cost less than a tenth of a cent together.

## A whole verification

The plan is four deployments (vulnerable and fixed, with CloudFormation and with Terraform) and a proof run on each.
If each pair of stacks exists for three hours: 2 x 3 hours x $0.0011 = $0.007, plus four proof runs at $0.01 to $0.31 each.
That is about $0.05 in the typical case and under $1.30 at the ceiling.

## What is not in the estimate

- Taxes.
- Anything else in the account.
- A stack that is left standing: at $0.027 per day it is cheap to forget, and the vulnerable stack is not something to leave deployed.
  Every run has a time it is to be torn down by, at most 24 hours after its first deploy; after it, every lab script says that the run is overdue, and `bin/overdue.sh` lists it.
  Set a budget alert on the account before the first deploy: it is what tells you when you are not looking.
- The service-linked role that stays in the account after the teardown: it costs nothing.
- A proof agent that is asked for something else: it can make only the calls on its list, and none of them invokes a model.
