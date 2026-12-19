"""Original byte positions and first-error priority, SPEC §§4.1–4.3 and 4.6."""

from .cli_helpers import BLOCK, HEADER, PACKET, CliCase, acl

EMPTY = "expected at least one decision"
BAD_PACKET = "expected unfragmented protocol source destination and applicable port"
BAD_TICKET = "expected one unnumbered decision without logging"
DISPLAY = "expected a configuration block, found display output"
BAD_HEADER = "expected ip access-list extended NAME"


class Inputs(CliCase):
    def bad_acls(self, cases):
        for policy, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.refuse("decide", (policy, PACKET), diagnostic)

    def test_empty_and_discarded_input_at_eof(self):
        # Each LF advances EOF, even when there was no header.
        self.bad_acls([
            ("", f"EMPTY_ACL acl:1:1 {EMPTY}"),
            (" \t\r\n  \n", f"EMPTY_ACL acl:3:1 {EMPTY}"),
            (acl("10 remark deny ip any any"), f"EMPTY_ACL acl:3:1 {EMPTY}"),
        ])

    def test_acl_byte_limit_precedes_bad_header(self):
        # Two lines, 255 full CRLF lines, then 3541 raw spaces on line 258.
        full = BLOCK + (" " * 4096 + "\r\n") * 255 + " " * 3541
        self.assertEqual(len(full), 1 << 20)
        self.decide(full)
        self.refuse("decide", ("?" + full[1:] + "!", PACKET),
                    "INPUT_TOO_LARGE acl:258:3542 input byte limit exceeded")

    def test_packet_and_ticket_limits_include_line_endings(self):
        packet = PACKET.ljust(4094) + "\r\n"
        ticket = "deny ip any any".ljust(4095) + "\n"
        self.decide(BLOCK, packet)
        self.compare((BLOCK, BLOCK, ticket), "EXACT", already=True)
        # Byte 4097 is at the start of a new physical line in both streams.
        self.refuse("decide", (BLOCK, packet + "\n"),
                    "INPUT_TOO_LARGE packet:2:1 input byte limit exceeded")
        self.refuse("check", (BLOCK, BLOCK, ticket + "\n"),
                    "INPUT_TOO_LARGE ticket:2:1 input byte limit exceeded")

    def test_body_count_excludes_preamble_and_phantom_line(self):
        full = "\t\n\n" + BLOCK + "\n" * 4095  # Body spans lines 4 through 4099.
        self.decide(full)
        self.refuse("decide", (full + "\0" * 4097, PACKET),
                    "TOO_MANY_LINES acl:4100:1 body line limit exceeded")

    def test_length_precedes_encoding_on_same_line(self):
        self.refuse("decide", (HEADER + "\0" + " " * 4096 + "\r\n", PACKET),
                    "LINE_TOO_LONG acl:2:4097 line byte limit exceeded")

    def test_bad_bytes_even_in_remarks_or_after_bad_syntax(self):
        self.bad_acls([
            (HEADER + "\tdeny \rip any any", "BAD_BYTE acl:2:7 invalid byte 0x0D"),
            (HEADER.encode() + b"remark \xff", "BAD_BYTE acl:2:8 invalid byte 0xFF"),
            ("bad\t\0", "BAD_BYTE acl:1:5 invalid byte 0x00"),
        ])

    def test_display_prompt_needs_terminal_marker(self):
        self.bad_acls([
            ("R1# show run", f"SHOW_OUTPUT acl:1:1 {DISPLAY}"),
            ("R1#show run", f"BAD_HEADER acl:1:1 {BAD_HEADER}"),
            ("ip access-list extended 101", "UNSUPPORTED_ACL acl:1:25 unsupported ACL numbered"),
        ])

    def test_role_order_then_complete_header_then_case_sensitive_name(self):
        # A valid new header already disagrees before its bad body is reached.
        new = "ip access-list extended Edge\nbad"
        self.refuse("diff", (acl("bad"), new), "BAD_ACTION old:2:1 expected permit or deny")
        self.refuse("diff", (BLOCK, "ip access-list extended Edge extra"),
                    f"BAD_HEADER new:1:30 {BAD_HEADER}")
        self.refuse("diff", (BLOCK, new), "NAME_MISMATCH new:1:25 ACL names differ")

    def test_only_ip_access_list_starts_second_block(self):
        self.bad_acls([
            (BLOCK + HEADER, "MULTIPLE_ACLS acl:3:1 one ACL per file"),
            (BLOCK + "access-list 101 deny ip any any", "BAD_ACTION acl:3:1 expected permit or deny"),
        ])

    def test_remark_counts_internal_tabs_and_allows_reused_numbers(self):
        prefix = "\t2147483647 remark \t"
        text = "permit ip any any (3 matches)".ljust(99, "\t") + "#"
        # Body starts at column 21. The tabs before '#' are inside the 100 bytes.
        self.decide(acl(prefix + text + "\t ", "2147483647 remark show",
                        "2147483647 deny ip any any"))
        self.refuse("decide", (acl(prefix + text + "!"), PACKET),
                    "BAD_REMARK acl:2:121 remark requires 1 to 100 bytes")

    def test_sequence_then_action_then_numbering_then_selector(self):
        bad = "BAD_SEQUENCE acl:2:1 expected sequence 1 to 2147483647"
        self.bad_acls([
            (acl("+1 remark fine"), bad),
            (acl("9" * 4096), bad),
            (acl("1 deny ip any any", "bad"), "BAD_ACTION acl:3:1 expected permit or deny"),
            (acl("1 deny ip any any", "\tpermit x.y any any"),
             "MIXED_SEQUENCE acl:3:2 mixed sequence numbering"),
        ])

    def test_duplicate_sequence_skips_remark_and_waits_for_syntax(self):
        # First real sequence is 3:2. Its action starts three spaces later.
        start = ("42 remark first", "\t42   permit tcp any any")
        self.bad_acls([
            (acl(*start, "  42 permit tcp any any"),
             "DUPLICATE_SEQUENCE acl:4:3 sequence first used at 3:2"),
            (acl(*start, "42 permit tcp any any range 9 9"),
             "BAD_RANGE acl:4:31 expected increasing port bounds"),
        ])

    def test_duplicate_key_is_normalized_before_sorting(self):
        # The later physical action sorts first. Both spellings select exactly port 80.
        self.bad_acls([
            (acl("10\tpermit tcp host 1.2.3.4 any eq www log",
                 "  2 permit tcp 1.2.3.4 0.0.0.0 7.7.7.7 255.255.255.255 eq 80 log-input"),
             "DUPLICATE_ACE acl:3:5 decision first used at 2:4"),
            (acl("deny udp any any", "\tdeny udp any any range 0 65535"),
             "DUPLICATE_ACE acl:3:2 decision first used at 2:1"),
        ])

    def test_late_invalid_rule_blocks_early_decision(self):
        # The sign has its own column. A long protocol is echoed only through byte 32.
        self.bad_acls([
            (BLOCK + "\tpermit tcp any any - syn",
             "UNSUPPORTED_KEYWORD acl:3:21 unsupported keyword -syn"),
            (BLOCK + "permit " + "z" * 40 + " any any",
             "UNSUPPORTED_PROTOCOL acl:3:8 unsupported protocol " + "z" * 32),
            (BLOCK + "permit x.y any any", "MISSING_PROTOCOL acl:3:8 expected protocol before source"),
        ])

    def test_wildcard_required_before_source_port_dispatch(self):
        self.bad_acls([
            (acl("permit tcp 10.0.0.1 eq 80 any"), "BAD_WILDCARD acl:2:21 invalid source wildcard"),
            (acl("permit tcp host 10.0.0.1 eq 80 any"),
             "SOURCE_PORT acl:2:26 source port operator eq unsupported"),
            (acl("permit tcp any 1.2.3.4 0.0.1.1"),
             "UNSUPPORTED_WILDCARD acl:2:24 non-contiguous destination wildcard"),
        ])

    def test_port_alias_scope_keyword_priority_and_descending_range(self):
        self.bad_acls([
            (acl("permit udp any any eq www"), "UNSUPPORTED_PORT acl:2:23 unsupported port token www"),
            (acl("permit tcp any any range 1 www"), "UNSUPPORTED_PORT acl:2:28 unsupported port token www"),
            (acl("permit tcp any any eq established"),
             "UNSUPPORTED_KEYWORD acl:2:23 unsupported keyword established"),
            (acl("permit tcp any any range 65535 0"), "BAD_RANGE acl:2:32 expected increasing port bounds"),
        ])

    def test_counters_qualifiers_and_suffix_after_logging(self):
        self.bad_acls([
            (acl("permit icmp any any (3 matches)"), f"SHOW_OUTPUT acl:2:21 {DISPLAY}"),
            (acl("permit icmp any any echo"), "ICMP_QUALIFIER acl:2:21 unsupported ICMP qualifier echo"),
            (acl("permit tcp any any log eq 80"), "EXTRA_TOKEN acl:2:24 unexpected token eq"),
        ])

    def test_missing_upper_bound_uses_untrimmed_content_length(self):
        # 26 bytes through '0', then three bytes of padding. CRLF is excluded.
        self.refuse("decide", (HEADER + "permit tcp any any range 0 \t \r\n", PACKET),
                    "BAD_PORT acl:2:30 expected port 0 to 65535")

    def test_numeric_packet_protocols_and_required_fields(self):
        policy = acl("permit udp any any eq 0", "deny icmp any any", "permit ip any any")
        self.decide(policy, "17 0.0.0.0 0.0.0.0 0", "PERMIT")
        self.decide(policy, "1 0.0.0.0 0.0.0.0")
        self.decide(policy, "255 0.0.0.0 0.0.0.0", "PERMIT")
        for packet, column in [("6 0.0.0.0 0.0.0.0", 18), ("1 0.0.0.0 0.0.0.0 80", 19),
                               ("tcp 0.0.0.0 0.0.0.0 www", 21)]:
            with self.subTest(packet=packet):
                self.refuse("decide", (policy, packet), f"INVALID_PACKET packet:1:{column} {BAD_PACKET}")

    def test_ticket_structure_and_ordinary_operand_errors(self):
        for ticket, error in [
            ("0 remark nope", f"INVALID_TICKET ticket:1:1 {BAD_TICKET}"),
            ("permit tcp any any log", f"INVALID_TICKET ticket:1:20 {BAD_TICKET}"),
            ("deny ip any any\n\n\tpermit ip any any", f"INVALID_TICKET ticket:3:2 {BAD_TICKET}"),
            ("permit tcp any any eq 080", "BAD_PORT ticket:1:23 expected port 0 to 65535"),
        ]:
            with self.subTest(ticket=ticket):
                self.refuse("check", (BLOCK, BLOCK, ticket), error)
