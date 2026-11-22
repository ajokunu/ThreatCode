"""The scripts of the AgentCore proof lab.

Nothing in this package talks to AWS by itself. Every AWS call goes through
the ``aws`` executable, started by ``runner`` with a named profile and an
environment that holds no credentials, and every script that changes anything
refuses to start without the acknowledgment flag (see ``guard``).

The package is not installed and has no dependency outside the standard
library. The shell wrappers in ``bin/`` and ``proofs/`` start ``cli.py``.
"""

from __future__ import annotations
