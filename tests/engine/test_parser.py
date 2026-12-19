"""Source positions and diagnostic priority from §§4.1–4.3 and the §4.6 rulings."""

import sys
import unittest

from aclproof.engine import Diagnostic, describe, run


HEADER = b"ip access-list extended WEB\n"
ACL = HEADER + b"deny ip any any\n"
PACKET = b"tcp 0.0.0.0 0.0.0.1 80\n"
MAX = 4294967295
SHOW = "expected a configuration block, found display output"
BAD_HEADER = "expected ip access-list extended NAME"
TICKET = "expected one unnumbered decision without logging"
BAD_PACKET = "expected unfragmented protocol source destination and applicable port"
EMPTY = "expected at least one decision"


class Descriptions(unittest.TestCase):
    def test_decide_shape(self):
        # Three leading bytes before each action. The /30
        # starting at integer 4 includes 7. The log follows 14+8+8+4+3+4 bytes.
        acl = (HEADER + b"90 deny ip any any\n"
               b"\t2 permit tcp 0.0.0.7 0.0.0.3 any eq www log\n")
        result = describe("decide", {"acl": acl, "packet": PACKET})
        self.assertEqual(result, (
            ("acl", "acl", "WEB", (
                (3, 4, 2, "permit", "tcp", 4, 7, 0, MAX, 80, 80),
                (2, 4, 90, "deny", "ip", 0, MAX, 0, MAX, None, None),
            ), (
                ("MASKED_ADDRESS", "acl", 3, 15, "source", 4, 7),
                ("LOGGING_IGNORED", "acl", 3, 42, "log", None, None),
            )),
            ("packet", "packet", 6, 0, 1, 80),
        ))
        self.assertIs(type(result[0][3][0]), tuple)
        self.assertIs(type(result[0][4][0]), tuple)

    def test_check_shape(self):
        data = {"old": ACL, "new": HEADER + b"permit udp any any\n",
                "ticket": b"\r\n\tdeny udp any 0.0.0.3 0.0.0.1 range 0 65535"}
        old, new, ticket = describe("check", data)
        self.assertEqual(old, ("acl", "old", "WEB", (
            (2, 1, None, "deny", "ip", 0, MAX, 0, MAX, None, None),), ()))
        self.assertEqual(new, ("acl", "new", "WEB", (
            (2, 1, None, "permit", "udp", 0, MAX, 0, MAX, 0, 65535),), ()))
        # One tab and "deny udp any " precede the destination.
        self.assertEqual(ticket, (
            "ticket", "ticket", 2, 2, "deny", "udp", 0, MAX, 2, 3, 0, 65535,
            (("MASKED_ADDRESS", "ticket", 2, 15, "destination", 2, 3),),
        ))

    def test_boundaries(self):
        acl = (b"ip access-list extended " + b"Z" * 30 + b"\r\n" +
               b"1 remark " + b"x" * 100 + b"\n2147483647 permit icmp "
               b"host 255.255.255.255 0.0.0.0 255.255.255.255")
        packet = b"255 255.255.255.255 0.0.0.0".ljust(4094) + b"\r\n"
        parsed, point = describe("decide", {"acl": acl, "packet": packet})
        self.assertEqual(parsed[3], (
            (3, 12, 2147483647, "permit", "icmp", MAX, MAX, 0, MAX, None, None),))
        self.assertEqual(point, ("packet", "packet", 255, MAX, 0, None))

    def test_physical_limits_inclusive(self):
        raw = b"\n\t\r\n" + HEADER + b"deny ip any any".ljust(4096) + b"\r\n" + b"\n" * 4095
        # ACL plus padding to 4096, then 255 lines of 4096 bytes each.
        big = ACL + b" " * (4096 - len(ACL) - 1) + b"\n" + (b" " * 4095 + b"\n") * 255
        old, new = describe("diff", {"old": raw, "new": big})
        self.assertEqual(old[3][0][:2], (4, 1))
        self.assertEqual(new[3][0][:2], (2, 1))


class Refusals(unittest.TestCase):
    def rejected(self, operation, data, expected, status=2):
        for call in (describe, run):
            with self.subTest(call=call.__name__):
                with self.assertRaises(Diagnostic) as caught:
                    call(operation, data)
                error = caught.exception
                self.assertEqual(str(error), expected)
                self.assertEqual(error.exit_status, status)
                self.assertEqual(f"{error.code} {error.role}:{error.line}:{error.column} "
                                 f"{error.detail}", expected)

    def bad(self, role, marked, code, detail):
        # The marker identifies the exact offending byte, independent of
        # tokenization. Split only on LF, counting tabs as a single byte.
        before, marker, after = marked.partition(b"|")
        self.assertTrue(marker)
        line = before.count(b"\n") + 1
        col = len(before.rsplit(b"\n", 1)[-1]) + 1
        if role in ("acl", "packet"):
            op, data = "decide", {"acl": ACL, "packet": PACKET}
        else:
            op, data = "check", {"old": ACL, "new": ACL, "ticket": b"deny ip any any"}
        data[role] = before + after
        self.rejected(op, data, f"{code} {role}:{line}:{col} {detail}")

    def test_invocation(self):
        for op, data in [("read", {}), ("diff", {"new": ACL, "old": ACL}),
                         ("decide", {"acl": b""}), ("check", {}),
                         ([], {"acl": ACL, "packet": PACKET}), ("decide", None),
                         ("decide", {"acl": bytearray(ACL), "packet": PACKET}),
                         ("diff", {"old": ACL, "new": ACL, "packet": PACKET})]:
            with self.subTest(op=op, data=data):
                self.rejected(op, data, "USAGE request:1:1 invalid operation or input roles")

    def test_role_order(self):
        self.rejected("check", {"old": b"", "new": b"\x00", "ticket": b"x" * 4097},
                      "EMPTY_ACL old:1:1 " + EMPTY)
        self.bad("new", b"\tip access-list extended web |extra\n", "BAD_HEADER", BAD_HEADER)
        self.bad("new", b"\tip access-list extended |web\n\x00", "NAME_MISMATCH",
                 "ACL names differ")

    def test_source_limits_before_syntax(self):
        for role, cap in [("acl", 1048576), ("packet", 4096), ("ticket", 4096)]:
            with self.subTest(role=role):
                self.bad(role, b"\x00\n" + b" " * (cap - 3) + b"\r|\n",
                         "INPUT_TOO_LARGE", "input byte limit exceeded")
        self.bad("old", b"\n" + ACL + b"\n" * 4095 + b"|\x00" + b"x" * 4096,
                 "TOO_MANY_LINES", "body line limit exceeded")
        self.bad("new", HEADER + b"\x00" * 4096 + b"| \r\n",
                 "LINE_TOO_LONG", "line byte limit exceeded")

    def test_encoding(self):
        for byte in (0, 11, 12, 13, 31, 127, 128, 239, 255):
            with self.subTest(byte=byte):
                self.bad("acl", HEADER + b"bad\t|" + bytes([byte]) + b"X",
                         "BAD_BYTE", f"invalid byte 0x{byte:02X}")
        self.bad("packet", PACKET + b"|\r", "BAD_BYTE", "invalid byte 0x0D")
        # The initial LF is a complete empty line. The CR at EOF belongs
        # to line 2, where encoding takes precedence over header syntax.
        self.bad("acl", b"\nA|\r", "BAD_BYTE", "invalid byte 0x0D")
        self.bad("old", b"|bad\n\x00", "BAD_HEADER", BAD_HEADER)

    def test_empty(self):
        for source in (b"|", b"\t \n|", HEADER + b"|", HEADER + b"1 remark hello\t|"):
            with self.subTest(source=source):
                self.bad("acl", source, "EMPTY_ACL", EMPTY)

    def test_display_dispatch(self):
        for text in (b"show run", b"R1# show", b"R1>", b"Standard IP access list WEB",
                     b"Extended IP access list WEB"):
            with self.subTest(text=text):
                self.bad("old", b" \t|" + text, "SHOW_OUTPUT", SHOW)
                self.bad("old", ACL + b"|" + text, "SHOW_OUTPUT", SHOW)
        self.bad("new", b"ip access-list extended OTHER |(inactive)", "SHOW_OUTPUT", SHOW)
        self.bad("ticket", b"permit icmp any any |(3 matches)", "SHOW_OUTPUT", SHOW)
        self.bad("acl", HEADER + b"permit ip any any log |(4 matches)", "SHOW_OUTPUT", SHOW)

    def test_headers(self):
        for line in (b"|standard", b"|R1#show run", b"|Current configuration : 75 bytes", b"ip |access",
                     b"ip access-list extended \t|", b"ip access-list extended |a-b",
                     b"ip access-list extended |9a", b"ip access-list extended |" + b"a" * 31):
            with self.subTest(line=line):
                self.bad("acl", line, "BAD_HEADER", BAD_HEADER)
        for line, form in [(b"ip access-list |standard A", "standard"),
                           (b"|ipv6 access-list A", "ipv6"),
                           (b"|access-list 1 permit any", "numbered"),
                           (b"ip access-list extended |001", "numbered")]:
            self.bad("acl", line, "UNSUPPORTED_ACL", "unsupported ACL " + form)
        self.bad("acl", ACL + b" |ip access-list standard X", "MULTIPLE_ACLS", "one ACL per file")

    def test_remarks(self):
        for line in (b"remark\t |", b"4 remark \t" + b"x" * 50 + b"\t" + b"y" * 49 + b"|Z "):
            self.bad("old", HEADER + line, "BAD_REMARK", "remark requires 1 to 100 bytes")

    def test_numbering(self):
        for token in (b"0", b"-1", b"+1", b"01", b"2147483648", b"3x", b"9" * 4000):
            self.bad("acl", HEADER + b"\t|" + token + b" remark hi",
                     "BAD_SEQUENCE", "expected sequence 1 to 2147483647")
        for line in (b"|~", b"|ipv6 foo", b"|access-list 100", b"9 \t|", b"|Permit ip any any"):
            self.bad("acl", HEADER + line, "BAD_ACTION", "expected permit or deny")
        self.bad("acl", ACL + b" |9 permit nonsense", "MIXED_SEQUENCE", "mixed sequence numbering")
        self.bad("acl", HEADER + b"1 deny ip any any\n\t|permit", "MIXED_SEQUENCE",
                 "mixed sequence numbering")

    def test_sequence_beyond_interpreter_digit_limit(self):
        # §4.2 limits even remark sequences to 2^31-1. Older Python 3.10
        # releases have no configurable conversion limit.
        if hasattr(sys, "set_int_max_str_digits"):
            self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
            sys.set_int_max_str_digits(640)
        self.bad("acl", HEADER + b"|" + b"9" * 641 + b" remark x",
                 "BAD_SEQUENCE", "expected sequence 1 to 2147483647")

    def test_duplicates(self):
        self.bad("acl", HEADER + b"3 remark text\n\t3 deny ip any any\n  |3 deny ip any any",
                 "DUPLICATE_SEQUENCE", "sequence first used at 3:2")
        self.bad("acl", HEADER + b"10 permit tcp any any eq www log\n1 |permit tcp "
                 b"0.0.0.0 255.255.255.255 any eq 80", "DUPLICATE_ACE",
                 "decision first used at 2:4")
        self.bad("acl", HEADER + b"permit udp host 0.0.0.1 any\n|permit udp "
                 b"0.0.0.1 0.0.0.0 any range 0 65535", "DUPLICATE_ACE",
                 "decision first used at 2:1")
        self.bad("acl", HEADER + b"1 permit ip any any\n1 permit ip any any |extra",
                 "EXTRA_TOKEN", "unexpected token extra")

    def test_selectors(self):
        for value in (b"", b"any", b"host", b"x.y"):
            self.bad("ticket", b"permit |" + value, "MISSING_PROTOCOL",
                     "expected protocol before source")
        for value in ("6", "gre", "A" * 200):
            self.bad("acl", HEADER + b"deny |" + value.encode(),
                     "UNSUPPORTED_PROTOCOL", "unsupported protocol " + value[:32])

    def test_address_dispatch(self):
        for item in (b"01.2.3.4", b"256.1.1.1", b"127.1", b"10.0.0.0/8", b"any", b""):
            self.bad("ticket", b"deny tcp host |" + item, "BAD_ADDRESS", "invalid source address")
        self.bad("acl", ACL + b"permit udp any  |", "BAD_ADDRESS", "invalid destination address")
        self.bad("acl", HEADER + b"permit tcp 10.0.0.1 |eq 80 any", "BAD_WILDCARD",
                 "invalid source wildcard")
        self.bad("ticket", b"permit tcp any 10.0.0.1 \t|", "BAD_WILDCARD",
                 "invalid destination wildcard")
        self.bad("ticket", b"deny ip any 0.0.0.0 |0.0.2.255", "UNSUPPORTED_WILDCARD",
                 "non-contiguous destination wildcard")
        for op in ("eq", "range", "lt", "gt", "neq"):
            self.bad("ticket", b"permit tcp any |" + op.encode(), "SOURCE_PORT",
                     f"source port operator {op} unsupported")

    def test_ports(self):
        # Only the first character determines whether a bad operand is an
        # alias, and §4.2 excludes www from either end of a range.
        self.bad("acl", HEADER + b"permit tcp any any eq |a1",
                 "UNSUPPORTED_PORT", "unsupported port token a1")
        self.bad("acl", HEADER + b"permit tcp any any range 0 |www",
                 "UNSUPPORTED_PORT", "unsupported port token www")
        for clause in (b"tcp any any |lt 9", b"ip any any |eq 7", b"icmp any any |range 1 2",
                       b"udp any any eq |www", b"tcp any any range |www 90",
                       b"udp any any eq |ftp-data"):
            token = clause.split(b"|")[1].split()[0].decode()
            self.bad("ticket", b"permit " + clause, "UNSUPPORTED_PORT",
                     "unsupported port token " + token)
        for value in (b"01", b"+9", b"65536", b"", b"9" * 3999, b"-1"):
            self.bad("ticket", b"permit tcp any any eq \t|" + value, "BAD_PORT",
                     "expected port 0 to 65535")
        for high in (b"0", b"22"):
            self.bad("ticket", b"permit udp any any range 22 |" + high, "BAD_RANGE",
                     "expected increasing port bounds")

    def test_separated_sign_requires_a_flag(self):
        self.bad("acl", HEADER + b"permit tcp any any eq |+",
                 "BAD_PORT", "expected port 0 to 65535")
        self.bad("acl", HEADER + b"permit |+ x.y",
                 "UNSUPPORTED_PROTOCOL", "unsupported protocol +")

    def test_token_details_stop_at_32_bytes(self):
        # §4.3 includes the first 32 bytes only, with no ellipsis.
        for prefix, code, detail in (
            (b"permit tcp any any eq ", "UNSUPPORTED_PORT", "unsupported port token "),
            (b"permit icmp any any ", "ICMP_QUALIFIER", "unsupported ICMP qualifier "),
            (b"deny ip any any ", "EXTRA_TOKEN", "unexpected token "),
        ):
            with self.subTest(code=code):
                self.bad("acl", HEADER + prefix + b"|" + b"a" * 32 + b"b" * 8,
                         code, detail + "a" * 32)

    def test_keyword_priority(self):
        words = ("established fragments time-range object-group dscp precedence tos "
                 "option ttl match-all match-any syn ack fin psh rst urg").split()
        for word in words + ["+rst", "-fin", "+\t syn", "- ack"]:
            for slot in (b"permit ", b"permit tcp ", b"deny ip host ", b"permit ip 1.2.3.4 ",
                         b"permit tcp any any eq ", b"permit icmp any any ", b"deny ip any any log "):
                with self.subTest(slot=slot, word=word):
                    self.bad("acl", HEADER + slot + b"|" + word.encode(),
                             "UNSUPPORTED_KEYWORD", "unsupported keyword " + "".join(word.split()))

    def test_suffixes(self):
        self.bad("ticket", b"deny icmp any any |echo", "ICMP_QUALIFIER",
                 "unsupported ICMP qualifier echo")
        for text in (b"|www", b"|80", b"eq 80 |443", b"log |log", b"log |eq 9"):
            token = text.split(b"|")[1].split()[0].decode()
            self.bad("acl", ACL + b"permit tcp any any " + text,
                     "EXTRA_TOKEN", "unexpected token " + token)

    def test_ticket_structure(self):
        for line in (b"\n |", b"\t|+2 permit", b"|remark hello", b"|ip access-list extended X",
                     b"|denyit", b"deny ip any any |log-input", b"deny ip any any\n\n\t|permit"):
            self.bad("ticket", line, "INVALID_TICKET", TICKET)

    def test_packets(self):
        # A duplicate is still a second nonblank line (§4.3).
        self.bad("packet", b"47 0.0.0.0 0.0.0.0\n|47 0.0.0.0 0.0.0.0",
                 "INVALID_PACKET", BAD_PACKET)
        for line in (b"|", b"\r\n|", b"|ip", b"|256", b"|06", b"|gre", b"1 |any",
                     b"tcp 0.0.0.0 |01.0.0.1", b"17 0.0.0.0 0.0.0.0 \t|",
                     b"6 0.0.0.0 0.0.0.0 |www", b"tcp 0.0.0.0 0.0.0.0 |65536",
                     b"icmp 0.0.0.0 0.0.0.0 |0", PACKET + b"  |second"):
            self.bad("packet", line, "INVALID_PACKET", BAD_PACKET)

    def test_deadline(self):
        with self.assertRaises(Diagnostic) as caught:
            describe("decide", {"acl": ACL, "packet": PACKET}, deadline=0)
        self.assertEqual(str(caught.exception), "INDETERMINATE request:1:1 limit time exceeded")
        self.assertEqual(caught.exception.exit_status, 3)
