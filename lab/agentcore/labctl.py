"""Entry point of the lab scripts. Started by the wrappers in bin/ and proofs/.

It puts this directory on the module search path, so that the ``labkit``
package beside it is found however Python was started, checks the Python
version, and hands over to ``labkit.cli``. It reads no environment variable.
"""

import os
import sys

if sys.version_info < (3, 10):  # noqa: UP036 - an older Python must get this message
    sys.stderr.write("REFUSED: the lab scripts need Python 3.10 or newer\n")
    raise SystemExit(2)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from labkit.cli import main  # noqa: E402 - the path has to be set first

if __name__ == "__main__":
    raise SystemExit(main())
