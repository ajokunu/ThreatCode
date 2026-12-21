"""The read-only AgentCore collector: what it may call, what it keeps, what it writes.

The collector reads the configuration of one AWS account and one Region and writes
a redacted snapshot that ``threatcode scan`` reads like any other input. This
package holds the parts of it that do not talk to AWS:

- ``allowlist``: every operation the collector may call, with the parameters it may
  pass, the fields of the answer it keeps and why none of them holds a secret; the
  operations it never calls; the IAM policy that ships with ThreatCode, generated
  from both;
- ``redact``: building the kept answer from the keep-list, and replacing account
  and organization ids;
- ``snapshot``: the typed model of the snapshot file and its bounded loader.

Nothing here imports boto3 or botocore, creates a client or opens a connection.
"""

from __future__ import annotations
