"""Diagnostics of the checker's own parser, §4.1 to §4.3.

Columns are counted by hand. "permit tcp any any " is 19 bytes, so the token
after the destination of an unindented TCP rule starts at column 20.
"""

from aclproof.checker import describe
from tests.checker.support import ACL, HEADER, PACKET, CheckerTestCase

EMPTY = "expected at least one decision"
BAD_HEADER = "expected ip access-list extended NAME"
BAD_PORT = "expected port 0 to 65535"
DISPLAY = "expected a configuration block, found display output"
BAD_TICKET = "expected one unnumbered decision without logging"


class InvocationTest(CheckerTestCase):
    def assert_usage(self, operation, inputs):
        found = self.refusal(describe, operation, inputs)
        self.assertEqual(
            str(found), "USAGE request:1:1 invalid operation or input roles"
        )
        self.assertEqual(found.exit_status, 2)

    def test_wrong_operation_or_roles(self):
        self.assert_usage("audit", {"acl": ACL, "packet": PACKET})
        self.assert_usage("decide", {"acl": ACL})
        self.assert_usage("decide", {"packet": PACKET, "acl": ACL})
        self.assert_usage("diff", {"old": ACL, "new": ACL, "ticket": b""})


class EmptyAclTest(CheckerTestCase):
    def test_empty_stream_is_1_1(self):
        self.assert_acl_refused(b"", f"EMPTY_ACL acl:1:1 {EMPTY}")

    def test_blank_streams_point_at_end_of_file(self):
        self.assert_acl_refused(b"\n\n", f"EMPTY_ACL acl:3:1 {EMPTY}")
        self.assert_acl_refused(b"\r\n", f"EMPTY_ACL acl:2:1 {EMPTY}")
        # Two spaces and a tab are three raw bytes, so end of file is column 4.
        self.assert_acl_refused(b"  \t", f"EMPTY_ACL acl:1:4 {EMPTY}")
        self.assert_acl_refused(b"\n \t", f"EMPTY_ACL acl:2:3 {EMPTY}")

    def test_header_only(self):
        self.assert_acl_refused(HEADER, f"EMPTY_ACL acl:2:1 {EMPTY}")
        self.assert_acl_refused(HEADER[:-1], f"EMPTY_ACL acl:1:28 {EMPTY}")

    def test_remarks_only(self):
        self.assert_body_refused(
            b"10 remark permit ip any any\n20 remark x\n",
            f"EMPTY_ACL acl:4:1 {EMPTY}",
        )


class HeaderTest(CheckerTestCase):
    def test_first_mismatch(self):
        for acl, location in (
            (b"permit ip any any\n", "1:1"),
            (b"IP access-list extended WEB\n", "1:1"),
            (b"ip access-group extended WEB\n", "1:4"),
            (b"ip access-list named WEB\n", "1:16"),
            (b"ip access-list extended 9WEB\n", "1:25"),
            (b"ip access-list extended W-B\n", "1:25"),
            (b"ip access-list extended W_B\n", "1:25"),
            (b"ip access-list extended WEB x\n", "1:29"),
            (b"\n  interface Gi0\n", "2:3"),
        ):
            with self.subTest(acl=acl):
                self.assert_acl_refused(acl, f"BAD_HEADER acl:{location} {BAD_HEADER}")

    def test_missing_token_is_one_past_the_line(self):
        self.assert_acl_refused(b"ip\n", f"BAD_HEADER acl:1:3 {BAD_HEADER}")
        self.assert_acl_refused(
            b"ip access-list extended \r\n", f"BAD_HEADER acl:1:25 {BAD_HEADER}"
        )

    def test_later_header_does_not_rescue_the_first_line(self):
        self.assert_acl_refused(
            b"hostname R1\n" + ACL, f"BAD_HEADER acl:1:1 {BAD_HEADER}"
        )

    def test_name_length_limit(self):
        rule = b"\npermit ip any any\n"
        prefix = b"ip access-list extended "
        name = describe(
            "decide", {"acl": prefix + b"A" * 30 + rule, "packet": PACKET}
        )[0][2]
        self.assertEqual(name, "A" * 30)
        self.assert_acl_refused(
            prefix + b"A" * 31 + rule, f"BAD_HEADER acl:1:25 {BAD_HEADER}"
        )

    def test_unsupported_list_forms(self):
        for acl, expected in (
            (b"access-list 101 permit ip any any\n", "1:1 unsupported ACL numbered"),
            (b"ip access-list extended 101\n", "1:25 unsupported ACL numbered"),
            (b"ip access-list standard WEB\n", "1:16 unsupported ACL standard"),
            (b"ipv6 access-list WEB\n", "1:1 unsupported ACL ipv6"),
        ):
            with self.subTest(acl=acl):
                self.assert_acl_refused(acl, f"UNSUPPORTED_ACL acl:{expected}")

    def test_second_header(self):
        self.assert_body_refused(
            b"permit ip any any\n ip access-list extended B\n",
            "MULTIPLE_ACLS acl:3:2 one ACL per file",
        )

    def test_names_must_match_before_the_new_body_is_read(self):
        new = b"ip access-list extended Web\nbogus\n"
        found = self.refusal(describe, "diff", {"old": ACL, "new": new})
        self.assertEqual(str(found), "NAME_MISMATCH new:1:25 ACL names differ")

    def test_complete_new_header_is_validated_before_its_name(self):
        new = b"ip access-list extended API x\n"
        found = self.refusal(describe, "diff", {"old": ACL, "new": new})
        self.assertEqual(str(found), f"BAD_HEADER new:1:29 {BAD_HEADER}")


class DisplayOutputTest(CheckerTestCase):
    def test_first_token_forms(self):
        for acl in (
            b"show access-lists\n",
            b"R1# show run\n",
            b"R1> enable\n",
            b"Extended IP access list WEB\n",
            b"Standard IP access list 10\n",
        ):
            with self.subTest(acl=acl):
                self.assert_acl_refused(acl, f"SHOW_OUTPUT acl:1:1 {DISPLAY}")
        self.assert_body_refused(
            b"permit ip any any\nR1#\n", f"SHOW_OUTPUT acl:3:1 {DISPLAY}"
        )

    def test_counter_suffix(self):
        # "permit ip any any " is 18 bytes.
        self.assert_body_refused(
            b"permit ip any any (5 matches)\n", f"SHOW_OUTPUT acl:2:19 {DISPLAY}"
        )
        self.assert_body_refused(
            b"permit ip any any log (inactive)\n", f"SHOW_OUTPUT acl:2:23 {DISPLAY}"
        )


class SourceLimitTest(CheckerTestCase):
    def test_bad_bytes(self):
        for body, expected in (
            # "permit ip any any" is 17 bytes, so the next byte is column 18.
            (b"permit ip any any\x00\n", "2:18 invalid byte 0x00"),
            (b"permit ip any any\r", "2:18 invalid byte 0x0D"),
            (b"permit\rip any any\n", "2:7 invalid byte 0x0D"),
            (b"permit ip any any\r\r\n", "2:18 invalid byte 0x0D"),
            (b"remark caf\xc3\xa9\n", "2:11 invalid byte 0xC3"),
            (b"remark x\x7f\n", "2:9 invalid byte 0x7F"),
        ):
            with self.subTest(body=body):
                self.assert_body_refused(body, f"BAD_BYTE acl:{expected}")

    def test_byte_order_mark(self):
        self.assert_acl_refused(
            b"\xef\xbb\xbf" + ACL, "BAD_BYTE acl:1:1 invalid byte 0xEF"
        )

    def test_encoding_precedes_syntax_on_one_line_but_not_across_lines(self):
        self.assert_body_refused(b"bogus \x00\n", "BAD_BYTE acl:2:7 invalid byte 0x00")
        self.assert_body_refused(
            b"bogus\n\x00\n", "BAD_ACTION acl:2:1 expected permit or deny"
        )

    def test_acl_byte_limit(self):
        # The header is 28 bytes with LF. Remarks of 64 bytes fill the rest:
        # (1048576 - 28) = 16383 * 64 + 36, so byte 1048577 is the 37th byte of
        # physical line 1 + 16383 + 1 = 16385.
        remark = b"remark " + b"x" * 56 + b"\n"
        acl = HEADER + remark * 16384
        self.assert_acl_refused(
            acl[:1_048_577], "INPUT_TOO_LARGE acl:16385:37 input byte limit exceeded"
        )

    def test_files_of_exactly_the_limit_are_read(self):
        acl = ACL + (b" " * 4095 + b"\n") * 255 + b" " * 4050
        ticket = b"permit tcp any any".ljust(4096)
        self.assertEqual(len(acl), 1_048_576)
        found = describe("check", {"old": acl, "new": ACL, "ticket": ticket})
        self.assertEqual(found[2][4:6], ("permit", "tcp"))

    def test_forbidden_byte_names_the_ticket_or_the_packet(self):
        self.assert_ticket_refused(
            b"permit ip any\x0bany\n", "BAD_BYTE ticket:1:14 invalid byte 0x0B"
        )
        found = self.refusal(
            describe, "decide", {"acl": ACL, "packet": b"\ntcp \xff\n"}
        )
        self.assertEqual(str(found), "BAD_BYTE packet:2:5 invalid byte 0xFF")

    def test_ticket_and_packet_byte_limit(self):
        # One trailing space per byte: the first excess byte is column 4097.
        self.assert_ticket_refused(
            b"permit ip any any".ljust(4097),
            "INPUT_TOO_LARGE ticket:1:4097 input byte limit exceeded",
        )
        found = self.refusal(
            describe, "decide", {"acl": ACL, "packet": b"tcp".ljust(4097)}
        )
        self.assertEqual(
            str(found), "INPUT_TOO_LARGE packet:1:4097 input byte limit exceeded"
        )

    def test_line_length_limit(self):
        rule = b"permit ip any any"
        for ending in (b"\n", b"\r\n", b""):
            with self.subTest(ending=ending):
                describe(
                    "decide",
                    {"acl": HEADER + rule.ljust(4096) + ending, "packet": PACKET},
                )
                self.assert_body_refused(
                    rule.ljust(4097) + ending,
                    "LINE_TOO_LONG acl:2:4097 line byte limit exceeded",
                )

    def test_body_line_limit_counts_blanks_and_excludes_the_header(self):
        # Header on line 3, so body line 4096 is physical line 4099.
        full = b"\n\n" + ACL + b"\n" * 4095
        describe("decide", {"acl": full, "packet": PACKET})
        self.assert_acl_refused(
            full + b"\xff", "TOO_MANY_LINES acl:4100:1 body line limit exceeded"
        )
        # Blank lines before the header are not body lines, however many.
        late = b"\n" * 5000 + ACL
        (acl, _) = describe("decide", {"acl": late, "packet": PACKET})
        self.assertEqual(acl[3][0][0], 5002)


class SequenceTest(CheckerTestCase):
    def test_unnumbered_after_numbered(self):
        self.assert_body_refused(
            b"10 permit tcp any any\n deny ip any any\n",
            "MIXED_SEQUENCE acl:3:2 mixed sequence numbering",
        )

    def test_numbered_after_unnumbered(self):
        self.assert_body_refused(
            b"permit tcp any any\n  10 deny ip any any\n",
            "MIXED_SEQUENCE acl:3:3 mixed sequence numbering",
        )

    def test_order_is_action_then_mixing_then_remainder(self):
        self.assert_body_refused(
            b"permit tcp any any\n10 allow ip any any\n",
            "BAD_ACTION acl:3:4 expected permit or deny",
        )
        self.assert_body_refused(
            b"10 permit tcp any any\ndeny bogus\n",
            "MIXED_SEQUENCE acl:3:1 mixed sequence numbering",
        )

    def test_remark_numbers_do_not_choose_the_mode(self):
        describe(
            "decide",
            {"acl": HEADER + b"10 remark x\npermit ip any any\n", "packet": PACKET},
        )

    def test_order_is_numeric_up_to_the_highest_number(self):
        # As text, 10 and 2147483647 would both come before 9.
        body = (
            b"2147483647 deny ip any any\n10 permit tcp any any\n"
            b"9 permit udp any any\n1 permit icmp any any\n"
        )
        (acl, _) = describe("decide", {"acl": HEADER + body, "packet": PACKET})
        order = [(decision[0], decision[2]) for decision in acl[3]]
        self.assertEqual(order, [(5, 1), (4, 9), (3, 10), (2, 2147483647)])

    def test_duplicate_sequence(self):
        self.assert_body_refused(
            b" 10 permit tcp any any\n20 deny udp any any\n  10 deny ip any any\n",
            "DUPLICATE_SEQUENCE acl:4:3 sequence first used at 2:2",
        )

    def test_remainder_is_validated_before_the_duplicate(self):
        self.assert_body_refused(
            b"10 permit tcp any any\n10 deny gre any any\n",
            "UNSUPPORTED_PROTOCOL acl:3:9 unsupported protocol gre",
        )

    def test_invalid_numbers(self):
        for number in (b"0", b"010", b"2147483648", b"+5", b"-5", b"5a", b"9" * 4000):
            with self.subTest(number=number[:12]):
                for tail in (b" permit ip any any\n", b" remark x\n"):
                    self.assert_body_refused(
                        number + tail,
                        "BAD_SEQUENCE acl:2:1 expected sequence 1 to 2147483647",
                    )


class DuplicateDecisionTest(CheckerTestCase):
    def test_repeat_after_normalization(self):
        # 10.1.1.9/0.0.0.255 and 10.1.1.0/0.0.0.255 are one set, www is 80,
        # and logging is not part of the key.
        self.assert_body_refused(
            b"10 permit tcp 10.1.1.0 0.0.0.255 any eq www\n"
            b"20 permit tcp 10.1.1.9 0.0.0.255 any eq 80 log\n",
            "DUPLICATE_ACE acl:3:4 decision first used at 2:4",
        )

    def test_sequence_is_reported_before_decision(self):
        self.assert_body_refused(
            b"10 permit ip any any\n10 permit ip any any\n",
            "DUPLICATE_SEQUENCE acl:3:1 sequence first used at 2:1",
        )


class RemarkTest(CheckerTestCase):
    def test_missing_text(self):
        for body, column in ((b"remark\n", 7), (b"10 remark  \n", 12)):
            with self.subTest(body=body):
                self.assert_body_refused(
                    body,
                    f"BAD_REMARK acl:2:{column} remark requires 1 to 100 bytes",
                )

    def test_text_may_hold_every_printable_byte(self):
        # Space to tilde are 95 bytes, so they fit in one remark.
        for text in (bytes(range(0x20, 0x7F)), b"a\tb", b"~", b"!"):
            remark = b"remark " + text + b"\npermit ip any any\n"
            (acl, _) = describe("decide", {"acl": HEADER + remark, "packet": PACKET})
            self.assertEqual(acl[3][0][0], 3)
        for byte in (*range(9), *range(11, 32), *range(0x7F, 256)):
            with self.subTest(byte=byte):
                self.assert_body_refused(
                    b"remark " + bytes([byte]) + b"x\n",
                    f"BAD_BYTE acl:2:8 invalid byte 0x{byte:02X}",
                )

    def test_text_limit_is_measured_after_trimming(self):
        fits = b"remark  " + b"x" * 100 + b" \t\npermit ip any any\n"
        describe("decide", {"acl": HEADER + fits, "packet": PACKET})
        # Text starts at column 9, so its byte 101 is column 109.
        self.assert_body_refused(
            b"remark  " + b"x" * 101 + b"\n",
            "BAD_REMARK acl:2:109 remark requires 1 to 100 bytes",
        )


class PortTest(CheckerTestCase):
    def test_bad_port(self):
        for tail, column in (
            (b"eq", 22),
            (b"eq ", 23),
            (b"eq 65536", 23),
            (b"eq 080", 23),
            (b"eq -1", 23),
            (b"eq 80,443", 23),
            (b"range", 25),
            (b"range 80", 28),
            (b"range 1 70000", 28),
            (b"range 1 -", 28),
        ):
            with self.subTest(tail=tail):
                self.assert_body_refused(
                    b"permit tcp any any " + tail + b"\n",
                    f"BAD_PORT acl:2:{column} {BAD_PORT}",
                )

    def test_bad_range(self):
        for tail in (b"range 80 80", b"range 80 79"):
            with self.subTest(tail=tail):
                self.assert_body_refused(
                    b"permit tcp any any " + tail + b"\n",
                    "BAD_RANGE acl:2:29 expected increasing port bounds",
                )

    def test_unsupported_ports(self):
        for rule, column, token in (
            (b"permit tcp any any eq ftp-data", 23, "ftp-data"),
            (b"permit tcp any any range www 90", 26, "www"),
            (b"permit tcp any any range 1 www", 28, "www"),
            (b"permit udp any any eq www", 23, "www"),
            (b"permit tcp any any eq WWW", 23, "WWW"),
            (b"permit udp any any eq DNS", 23, "DNS"),
            (b"permit tcp any any gt 80", 20, "gt"),
            (b"permit tcp any any lt 80", 20, "lt"),
            (b"permit udp any any neq 80", 20, "neq"),
            (b"permit ip any any eq 80", 19, "eq"),
            (b"permit icmp any any range 1 2", 21, "range"),
        ):
            with self.subTest(rule=rule):
                self.assert_body_refused(
                    rule + b"\n",
                    f"UNSUPPORTED_PORT acl:2:{column} unsupported port token {token}",
                )

    def test_source_port(self):
        for operator in ("eq", "range", "lt", "gt", "neq"):
            with self.subTest(operator=operator):
                self.assert_body_refused(
                    f"permit tcp any {operator} 80 any\n".encode(),
                    f"SOURCE_PORT acl:2:16 source port operator {operator} unsupported",
                )


class FieldTest(CheckerTestCase):
    def test_fields_left_to_right(self):
        long_token = b"z" * 40
        for body, expected in (
            (b"10", "BAD_ACTION acl:2:3 expected permit or deny"),
            (b"permit", "MISSING_PROTOCOL acl:2:7 expected protocol before source"),
            (b"permit any any", "MISSING_PROTOCOL acl:2:8 expected protocol before source"),
            (b"permit host 10.0.0.1 any", "MISSING_PROTOCOL acl:2:8 expected protocol before source"),
            (b"permit 10.0.0.1 any", "MISSING_PROTOCOL acl:2:8 expected protocol before source"),
            (b"permit 6 any any", "UNSUPPORTED_PROTOCOL acl:2:8 unsupported protocol 6"),
            # Token details stop after 32 bytes (§4.3 diagnostic dispatch).
            (b"permit " + long_token, "UNSUPPORTED_PROTOCOL acl:2:8 unsupported protocol " + "z" * 32),
            (b"permit ip", "BAD_ADDRESS acl:2:10 invalid source address"),
            (b"permit ip host", "BAD_ADDRESS acl:2:15 invalid source address"),
            (b"permit ip 10.0.0.256 0.0.0.0 any", "BAD_ADDRESS acl:2:11 invalid source address"),
            (b"permit ip 10.0.0.01 0.0.0.0 any", "BAD_ADDRESS acl:2:11 invalid source address"),
            (b"permit ip any 10.0.0.0/8", "BAD_ADDRESS acl:2:15 invalid destination address"),
            (b"permit ip any", "BAD_ADDRESS acl:2:14 invalid destination address"),
            (b"permit ip 10.0.0.1 any", "BAD_WILDCARD acl:2:20 invalid source wildcard"),
            (b"permit ip any 10.0.0.1", "BAD_WILDCARD acl:2:23 invalid destination wildcard"),
            (b"permit ip 10.0.0.0 255.0.0.0 any", "UNSUPPORTED_WILDCARD acl:2:20 non-contiguous source wildcard"),
            (b"permit ip any 10.0.0.0 0.0.0.254", "UNSUPPORTED_WILDCARD acl:2:24 non-contiguous destination wildcard"),
            (b"permit icmp any any echo", "ICMP_QUALIFIER acl:2:21 unsupported ICMP qualifier echo"),
            (b"permit icmp any any log echo", "EXTRA_TOKEN acl:2:25 unexpected token echo"),
            (b"permit ip any any log log", "EXTRA_TOKEN acl:2:23 unexpected token log"),
            (b"permit ip any any logging", "EXTRA_TOKEN acl:2:19 unexpected token logging"),
            (b"permit ip any any LOG", "EXTRA_TOKEN acl:2:19 unexpected token LOG"),
            (b"permit tcp any any eq 80 443", "EXTRA_TOKEN acl:2:26 unexpected token 443"),
            (b"permit tcp any any eq 80 eq 443", "EXTRA_TOKEN acl:2:26 unexpected token eq"),
        ):
            with self.subTest(body=body):
                self.assert_body_refused(body + b"\n", expected)

    def test_unsupported_keywords_in_every_position(self):
        for body, column, token in (
            (b"permit object-group any any", 8, "object-group"),
            (b"permit ip object-group A any", 11, "object-group"),
            (b"permit ip host syn any", 16, "syn"),
            (b"permit ip 10.0.0.0 ttl any", 20, "ttl"),
            (b"permit tcp any any established", 20, "established"),
            (b"permit tcp any any eq ack", 23, "ack"),
            (b"permit tcp any any eq 80 +syn", 26, "+syn"),
            (b"permit tcp any any log - ack", 24, "-ack"),
        ):
            with self.subTest(body=body):
                self.assert_body_refused(
                    body + b"\n",
                    f"UNSUPPORTED_KEYWORD acl:2:{column} unsupported keyword {token}",
                )


    def test_every_unsupported_keyword(self):
        # The list in §4.3, then the six flags again with a sign.
        words = (
            "established fragments time-range object-group dscp precedence tos "
            "option ttl match-all match-any syn ack fin psh rst urg "
            "+syn +ack +fin +psh +rst +urg -syn -ack -fin -psh -rst -urg"
        ).split()
        self.assertEqual(len(words), 29)
        written = [(word, word) for word in words]
        # A separated sign counts as part of the flag and is where it starts.
        written += [(f"{word[0]} {word[1:]}", word) for word in words if word[0] in "+-"]
        for text, word in written:
            with self.subTest(text=text):
                self.assert_body_refused(
                    f"permit tcp any any {text}\n".encode(),
                    f"UNSUPPORTED_KEYWORD acl:2:20 unsupported keyword {word}",
                )


    def test_signs_that_do_not_make_a_flag(self):
        for text, expected in (
            ("tcp any any +", "EXTRA_TOKEN acl:2:20 unexpected token +"),
            ("tcp any any - 5", "EXTRA_TOKEN acl:2:20 unexpected token -"),
            ("tcp any any ~syn", "EXTRA_TOKEN acl:2:20 unexpected token ~syn"),
            ("tcp any any ++syn", "EXTRA_TOKEN acl:2:20 unexpected token ++syn"),
            ("+", "UNSUPPORTED_PROTOCOL acl:2:8 unsupported protocol +"),
        ):
            with self.subTest(text=text):
                self.assert_body_refused(f"permit {text}\n".encode(), expected)


class TicketTest(CheckerTestCase):
    def test_structure_errors(self):
        for ticket, location in (
            (b"", "1:1"),
            (b" \n", "2:1"),
            (b"10 permit ip any any\n", "1:1"),
            (b"remark x\n", "1:1"),
            (b"ip access-list extended WEB\n", "1:1"),
            (b"permit ip any any log\n", "1:19"),
            (b"permit ip any any\n\n  deny ip any any\n", "3:3"),
        ):
            with self.subTest(ticket=ticket):
                self.assert_ticket_refused(
                    ticket, f"INVALID_TICKET ticket:{location} {BAD_TICKET}"
                )

    def test_field_errors_keep_their_acl_codes(self):
        self.assert_ticket_refused(
            b"permit tcp any any eq 99999\n", f"BAD_PORT ticket:1:23 {BAD_PORT}"
        )


class PacketTest(CheckerTestCase):
    def test_refusals(self):
        for packet, location in (
            (b"", "1:1"),
            (b"ip 1.1.1.1 2.2.2.2\n", "1:1"),
            (b"256 1.1.1.1 2.2.2.2\n", "1:1"),
            (b"tcp 1.1.1 2.2.2.2 80\n", "1:5"),
            (b"tcp 1.1.1.1 2.2.2.2\n", "1:20"),
            (b"6 1.1.1.1 2.2.2.2\n", "1:18"),
            (b"tcp 1.1.1.1 2.2.2.2 www\n", "1:21"),
            (b"icmp 1.1.1.1 2.2.2.2 8\n", "1:22"),
            (b"tcp 1.1.1.1 2.2.2.2 80 90\n", "1:24"),
            (b"17 1.1.1.1 2.2.2.2 80 x\n", "1:23"),
            (b"icmp\n", "1:5"),
            (b"icmp 1.1.1.1\n", "1:13"),
            (b"tcp 1.1.1.1\n", "1:12"),
            (b"tcp 1.1.1.1 2.2.2.2 80\nudp 1.1.1.1 2.2.2.2 80\n", "2:1"),
        ):
            with self.subTest(packet=packet):
                self.assert_packet_refused(packet, location)


    def test_blank_lines_around_the_packet(self):
        found = describe("decide", {"acl": ACL, "packet": b"\n \t\r\n" + PACKET + b"\n \n"})
        self.assertEqual(found[1], ("packet", "packet", 6, 3221225985, 167772165, 443))


class ChosenReadingTest(CheckerTestCase):
    """Cases §4.3 leaves open. Each is refused under any reading."""

    def test_display_suffix_after_a_header_a_ticket_and_icmp(self):
        self.assert_acl_refused(
            b"ip access-list extended WEB (inactive)\n", f"SHOW_OUTPUT acl:1:29 {DISPLAY}"
        )
        self.assert_ticket_refused(
            b"permit ip any any (x)\n", f"SHOW_OUTPUT ticket:1:19 {DISPLAY}"
        )
        self.assert_body_refused(
            b"permit icmp any any (5 matches)\n", f"SHOW_OUTPUT acl:2:21 {DISPLAY}"
        )

    def test_number_or_alias_after_an_icmp_destination_is_a_qualifier(self):
        # An ICMP type is a bare number, so it is never taken for a stray port.
        for token in ("8", "65535", "www"):
            rule = f"permit icmp any any {token}\n".encode()
            detail = f"unsupported ICMP qualifier {token}"
            with self.subTest(token=token):
                self.assert_body_refused(rule, f"ICMP_QUALIFIER acl:2:21 {detail}")
                self.assert_ticket_refused(rule, f"ICMP_QUALIFIER ticket:1:21 {detail}")

    def test_prompt_must_end_the_first_token(self):
        self.assert_acl_refused(b"R1#show run\n", f"BAD_HEADER acl:1:1 {BAD_HEADER}")

    def test_configuration_status_line_is_a_bad_header(self):
        # The table mentions status lines, but the dispatch list that says what
        # counts as display output does not include this one.
        self.assert_acl_refused(
            b"Current configuration : 75 bytes\n" + ACL,
            f"BAD_HEADER acl:1:1 {BAD_HEADER}",
        )

    def test_body_and_operand_positions(self):
        for body, expected in (
            # Only "ip access-list" counts as another header inside a body.
            (b"access-list 101 permit ip any any", "BAD_ACTION acl:2:1 expected permit or deny"),
            (b"ip", "BAD_ACTION acl:2:1 expected permit or deny"),
            (b"ip route", "BAD_ACTION acl:2:1 expected permit or deny"),
            (b"no access-list", "BAD_ACTION acl:2:1 expected permit or deny"),
            (b"~5 permit ip any any", "BAD_ACTION acl:2:1 expected permit or deny"),
            # Any token with a dot is a dotted token.
            (b"permit x.y any any", "MISSING_PROTOCOL acl:2:8 expected protocol before source"),
            # The source is incomplete, so this is not yet a source port.
            (b"permit tcp 10.0.0.1 eq 80 any", "BAD_WILDCARD acl:2:21 invalid source wildcard"),
            (b"permit tcp any any www", "EXTRA_TOKEN acl:2:20 unexpected token www"),
            (b"permit tcp any any log eq 80", "EXTRA_TOKEN acl:2:24 unexpected token eq"),
        ):
            with self.subTest(body=body):
                self.assert_body_refused(body + b"\n", expected)


class RoleOrderTest(CheckerTestCase):
    def test_first_role_in_order_is_reported(self):
        inputs = {"old": b"", "new": b"\x00", "ticket": b""}
        found = self.refusal(describe, "check", inputs)
        self.assertEqual(str(found), f"EMPTY_ACL old:1:1 {EMPTY}")
        inputs["old"] = ACL
        found = self.refusal(describe, "check", inputs)
        self.assertEqual(str(found), "BAD_BYTE new:1:1 invalid byte 0x00")


class DeadlineTest(CheckerTestCase):
    def test_passed_deadline_is_indeterminate(self):
        inputs = {"acl": ACL, "packet": PACKET}
        found = self.refusal(describe, "decide", inputs, deadline=0.0)
        self.assertEqual(
            str(found), "INDETERMINATE request:1:1 limit time exceeded"
        )
        self.assertEqual(found.exit_status, 3)
