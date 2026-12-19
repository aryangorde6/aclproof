"""Service lists with competing address and port boundaries (§4.5)."""

import json
import unittest
from ipaddress import IPv4Address

from aclproof.engine import run

from .test_compare import findings
from .test_decide import HEADER


# Keep the supplied 24-line regression self-contained in a clean checkout.
BRANCH = b"""\
ip access-list extended BranchOut
permit tcp host 10.86.101.68 host 10.169.105.68 eq 1433
permit tcp host 10.86.101.72 host 10.169.105.71 eq 1521
permit tcp host 10.86.101.76 host 10.169.105.74 eq 3306
permit tcp host 10.86.101.81 host 10.169.105.77 eq 5432
permit tcp host 10.86.101.86 host 10.169.105.80 eq 6379
permit tcp 10.86.101.64 0.0.0.31 host 10.169.105.83 eq 27017
permit tcp 10.86.101.0 0.0.0.255 host 10.169.105.86 eq 9200
permit tcp 10.86.100.0 0.0.3.255 host 10.169.105.89 eq 15672
permit tcp 10.86.96.0 0.0.15.255 host 10.169.105.92 eq 5672
permit tcp 10.86.0.0 0.0.255.255 host 10.169.105.95 eq 9042
permit tcp 10.84.0.0 0.3.255.255 host 10.169.105.98 eq 11211
permit tcp 10.80.0.0 0.15.255.255 host 10.169.105.101 eq 873
permit tcp 10.64.0.0 0.63.255.255 10.169.105.64 0.0.0.63 eq 5986
permit tcp 10.0.0.0 0.255.255.255 10.169.105.0 0.0.0.255 eq 3389
permit tcp any 10.169.104.0 0.0.3.255 eq 9100
permit tcp any 10.169.96.0 0.0.15.255 eq 445
permit tcp any 10.169.64.0 0.0.63.255 eq 22
permit tcp any 10.169.0.0 0.0.255.255 eq 389
permit tcp any 10.168.0.0 0.3.255.255 eq 636
permit tcp any 10.160.0.0 0.15.255.255 eq 88
permit tcp any 10.128.0.0 0.63.255.255 eq 53
permit tcp any 10.0.0.0 0.255.255.255 eq 443
"""
BRANCH_CHANGE = {
    "old": BRANCH + b"permit tcp any any eq 8000\npermit tcp any any eq 8888\n",
    "new": BRANCH + b"permit tcp any any eq 9443\npermit tcp any any eq 10443\n",
    "ticket": b"permit tcp any any eq 8443\n",
}


class Services(unittest.TestCase):
    def test_branch_change(self):
        proof = run("check", BRANCH_CHANGE)
        rows = [json.loads(line) for line in proof.splitlines()]
        # Neither list grants 8443. Of the four changed ports (8000, 8888,
        # 9443, 10443), 8000 is least. All five ports apply at both zeros.
        self.assertEqual(findings(rows), [
            ["MISSING", 6, 0, 0, 8443, 0, None, "deny", "permit", 0, None, "deny"],
            ["UNEXPECTED", 6, 0, 0, 8000, 24, None, "permit", "permit", 0, None, "deny"],
        ])
        leaves = sum(row[0] == "leaf" for row in rows)
        self.assertEqual(rows[-2], ["summary", "MISSING+UNEXPECTED", False, leaves, 0, 2])
        # Four roots, two boundaries for each of 22+4+1 ports, and up to
        # four address boundaries on each of the 22 restricted services.
        self.assertLessEqual(leaves, 4 + 2 * 27 + 4 * 22)
        self.assertEqual(run("check", BRANCH_CHANGE), proof)

    def check_revocation(self, grants, rest, bound):
        # Distinct services or disjoint hosts ensure that removing the
        # first grant revokes exactly the ticket. It was permitted before.
        inputs = {"old": HEADER + b"".join(grants + rest),
                  "new": HEADER + b"".join(grants[1:] + rest),
                  "ticket": grants[0].replace(b"permit", b"deny")}
        rows = [json.loads(line) for line in run("check", inputs).splitlines()]
        leaves = sum(row[0] == "leaf" for row in rows)
        self.assertEqual(rows[-2], ["summary", "EXACT", False, leaves, 0, 0])
        self.assertLessEqual(leaves, bound)

    def test_distinct_services_on_nested_networks(self):
        # Ten nested networks on each side, smallest address products first.
        nets = []
        for bits in range(0, 20, 2):
            wildcard = (1 << bits) - 1
            base = 0x0A555555 & ~wildcard
            nets.append(f"{IPv4Address(base)} {IPv4Address(wildcard)}")
        pairs = sorted(((s, d) for s in range(10) for d in range(10)), key=sum)
        grants = [f"permit tcp {nets[s]} {nets[d]} eq {1000 + 2*i}\n".encode()
                  for i, (s, d) in enumerate(pairs)]
        # Isolating each port takes two splits, then at most two per address.
        self.check_revocation(grants, [], 4 + 6 * 100)

    def test_shared_services_and_host_defaults(self):
        # Fifty services across 100 servers. A port cut across the whole
        # list would replicate each server's all-port fallback.
        grants = [f"permit tcp any host 10.0.0.{i} eq {1000 + i % 50}\n".encode()
                  for i in range(1, 101)]
        rest = [f"deny tcp any host 10.0.0.{i}\n".encode() for i in range(1, 101)]
        # 101 boundaries separate the consecutive hosts, then two per grant.
        self.check_revocation(grants, rest, 4 + 101 + 2 * 100)
