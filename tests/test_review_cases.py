"""Bad-input cases run through the command line, the way a judge would run them.

Each expected diagnostic comes from the written specification (one line on
standard error: CODE role:line:column detail), never from the program's own
output.
"""

import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(*args):
    """Run `python -m aclproof` from the repository root and capture everything."""
    return subprocess.run(
        [sys.executable, "-m", "aclproof", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=30,
    )


class EmptyInput(unittest.TestCase):
    def test_empty_acl_file_is_refused_at_line_1_column_1(self):
        # An empty policy is refused rather than read as "permit all" or
        # "deny all": an applied empty list permits traffic on IOS, so any
        # verdict here would be a guess.
        with tempfile.TemporaryDirectory() as tmp:
            acl = os.path.join(tmp, "empty.acl")
            packet = os.path.join(tmp, "web.packet")
            with open(acl, "wb"):
                pass
            with open(packet, "wb") as f:
                f.write(b"tcp 192.0.2.1 10.0.1.9 443\n")

            result = run_cli("decide", acl, packet)

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr, b"EMPTY_ACL acl:1:1 expected at least one decision\n"
        )


if __name__ == "__main__":
    unittest.main()
