# `deployed_gateway`

The stack of `anonymous_gateway` as a plan over deployed infrastructure: the gateway without inbound auth and its role exist already, and the change adds the target.
It is no fixture of its own with templates and an intent: the stack, its two templates, its Terraform source and its intent are those of `anonymous_gateway`.
What this directory adds is the one form that fixture cannot have, the plan Terraform makes once the gateway is deployed.

- `deployed.json` holds the values AWS would hold for the deployed resources, written by hand and made up.
- `plan.deployed.json` is derived from `../anonymous_gateway/plan.json`, which Terraform made, and from `deployed.json`: the deployed resources are no-op with those values in the state, and the target the change creates knows the id of the gateway, which is deployed.
- `plan.deployed.provenance.json` says so.
- `expected.json` is recorded from a scan of `plan.deployed.json` and holds its path findings.

In such a plan the target's `gateway_identifier` is the text of the gateway's id and no reference.
A scan of it must report what a scan of the templates reports: anyone can call the partner's tools through the gateway, and that is certain.
`tests/test_agentcore/test_access_deployed.py` holds the plan to its derivation and the scan to the intent of `anonymous_gateway`.

The plan is not named `plan.json`, so the tests that read every `plan.json` under this directory (the golden recordings and the boundary counts) do not read it.
Nothing was deployed and no AWS API was called.
