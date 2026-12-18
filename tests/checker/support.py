"""Shared helpers for the checker tests. Expected values never come from here."""

import unittest

from aclproof.checker import Diagnostic, describe

# 27 characters: ip 1-2, access-list 4-14, extended 16-23, WEB 25-27.
HEADER = b"ip access-list extended WEB\n"
PACKET = b"tcp 192.0.2.1 10.0.0.5 443\n"
ACL = HEADER + b"permit ip any any\n"


class CheckerTestCase(unittest.TestCase):
    def refusal(self, call, *args, **kwargs):
        """Run call and return the Diagnostic it must raise."""
        with self.assertRaises(Diagnostic) as caught:
            call(*args, **kwargs)
        return caught.exception

    def assert_acl_refused(self, acl, expected):
        found = self.refusal(describe, "decide", {"acl": acl, "packet": PACKET})
        self.assertEqual(str(found), expected)
        self.assertEqual(found.exit_status, 2)

    def assert_body_refused(self, body, expected):
        """Refuse a list whose first body line is physical line 2."""
        self.assert_acl_refused(HEADER + body, expected)

    def assert_ticket_refused(self, ticket, expected):
        inputs = {"old": ACL, "new": ACL, "ticket": ticket}
        self.assertEqual(str(self.refusal(describe, "check", inputs)), expected)

    def assert_packet_refused(self, packet, location):
        found = self.refusal(describe, "decide", {"acl": ACL, "packet": packet})
        self.assertEqual(
            str(found),
            f"INVALID_PACKET packet:{location} expected unfragmented protocol "
            "source destination and applicable port",
        )
