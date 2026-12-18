"""Entry point for `python3 -m aclproof`.

This file keeps to old syntax on purpose: the version check has to run, not
crash, on the Python 3.9 that macOS installs as `python3`.
"""

import sys

if sys.version_info < (3, 10):
    sys.stderr.write(
        "aclproof needs Python 3.10 or newer, and this is Python %d.%d\n"
        % (sys.version_info[0], sys.version_info[1])
    )
    sys.exit(3)

from aclproof.cli import main

sys.exit(main())
