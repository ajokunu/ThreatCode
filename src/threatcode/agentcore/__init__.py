"""Amazon Bedrock AgentCore support.

This package holds the data the AgentCore analysis rests on and the code that
reads it:

- ``facts``: the registry of facts checked against primary sources;
- ``snapshots``: typed access to the vendored CloudFormation schemas, IAM
  service reference and AWS managed policies;
- ``validators``: checks that keep hand-written tables in line with both.

Nothing here opens a network connection. The snapshots are refreshed by
``scripts/refresh_agentcore_data.py``.
"""

from __future__ import annotations
