"""Shape and values of describe(), compared by the CLI with ==."""

from aclproof.checker import describe
from tests.checker.support import ACL, HEADER, PACKET, CheckerTestCase

ALL = (0, 4294967295)


class DescribeTest(CheckerTestCase):
    def test_numbered_list_is_sorted_and_keeps_its_locations(self):
        acl = (
            HEADER
            + b"20 deny ip any any log\n"
            + b"remark web servers\n"
            + b"\n"
            + b"  10 permit tcp 10.1.1.7 0.0.0.255 host 192.0.2.1 eq www log-input\n"
        )
        # 10.1.1.0 = 10*16777216 + 1*65536 + 1*256 = 167837952, plus 255.
        # 192.0.2.1 = 192*16777216 + 2*256 + 1 = 3221225985.
        # Line 5: 10 at 3, permit 6, tcp 13, 10.1.1.7 17, wildcard 26, host 36,
        # 192.0.2.1 41, eq 51, www 54, log-input 58.
        # Line 2: 20 at 1, deny 4, ip 9, any 12, any 16, log 20.
        expected_acl = (
            "acl",
            "acl",
            "WEB",
            (
                (5, 6, 10, "permit", "tcp", 167837952, 167838207,
                 3221225985, 3221225985, 80, 80),
                (2, 4, 20, "deny", "ip", *ALL, *ALL, None, None),
            ),
            (
                ("LOGGING_IGNORED", "acl", 2, 20, "log", None, None),
                ("MASKED_ADDRESS", "acl", 5, 17, "source", 167837952, 167838207),
                ("LOGGING_IGNORED", "acl", 5, 58, "log-input", None, None),
            ),
        )
        found = describe("decide", {"acl": acl, "packet": PACKET})
        # 10.0.0.5 = 167772160 + 5.
        self.assertEqual(
            found,
            (expected_acl, ("packet", "packet", 6, 3221225985, 167772165, 443)),
        )

    def test_unnumbered_list_stays_in_file_order(self):
        body = b"permit udp any any\r\npermit tcp any any range 0 65535\ndeny icmp any any"
        (acl, _) = describe("decide", {"acl": HEADER + body, "packet": PACKET})
        self.assertEqual(
            acl[3],
            (
                (2, 1, None, "permit", "udp", *ALL, *ALL, 0, 65535),
                (3, 1, None, "permit", "tcp", *ALL, *ALL, 0, 65535),
                (4, 1, None, "deny", "icmp", *ALL, *ALL, None, None),
            ),
        )
        self.assertEqual(acl[4], ())

    def test_ticket(self):
        # Line 2, indented by one tab: deny 2, udp 7, any 11, 10.0.0.1 15.
        ticket = b"\n\tdeny udp any 10.0.0.1 0.0.0.1 range 5 9\n"
        found = describe("check", {"old": ACL, "new": ACL, "ticket": ticket})
        self.assertEqual([entry[:2] for entry in found],
                         [("acl", "old"), ("acl", "new"), ("ticket", "ticket")])
        self.assertEqual(
            found[2],
            ("ticket", "ticket", 2, 2, "deny", "udp", *ALL,
             167772160, 167772161, 5, 9,
             (("MASKED_ADDRESS", "ticket", 2, 15, "destination",
               167772160, 167772161),)),
        )

    def test_packets(self):
        for packet, expected in (
            (b"udp 0.0.0.0 255.255.255.255 0", (17, 0, 4294967295, 0)),
            (b"17 0.0.0.1 0.0.0.2 65535", (17, 1, 2, 65535)),
            (b"icmp 0.0.0.1 0.0.0.2", (1, 1, 2, None)),
            (b"0 0.0.0.1 0.0.0.2", (0, 1, 2, None)),
            (b"255 0.0.0.1 0.0.0.2", (255, 1, 2, None)),
        ):
            with self.subTest(packet=packet):
                found = describe("decide", {"acl": ACL, "packet": packet})
                self.assertEqual(found[1], ("packet", "packet", *expected))

    def test_only_plain_types_are_returned(self):
        ticket = b"permit tcp 10.0.0.1 0.0.0.1 any\n"
        pending = [describe("check", {"old": ACL, "new": ACL, "ticket": ticket})]
        while pending:
            value = pending.pop()
            self.assertIn(type(value), (tuple, int, str, type(None)))
            if type(value) is tuple:
                pending.extend(value)

    def test_full_wildcard_warns_only_when_the_base_changes(self):
        for address, count in ((b"1.2.3.4", 1), (b"0.0.0.0", 0)):
            body = b"permit ip " + address + b" 255.255.255.255 any\n"
            (acl, _) = describe("decide", {"acl": HEADER + body, "packet": PACKET})
            self.assertEqual(acl[3][0][5:7], ALL)
            self.assertEqual(len(acl[4]), count)
