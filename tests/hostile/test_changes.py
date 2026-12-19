"""First-match decisions, ticket semantics and least witnesses, §§4.2 and 4.5."""

import itertools
import random

from .cli_helpers import (ALLOW, BLOCK, DENY, IMPLICIT, PERMIT, CliCase, acl,
                          witness)


class Changes(CliCase):
    def test_warning_order_is_physical_even_when_sequence_order_reverses(self):
        # All actions deny. The all-ones mask clears the whole source address.
        old = acl("20 deny ip 1.2.3.4 255.255.255.255 any log",
                  "10 deny tcp any 192.0.2.7 0.0.0.3 log-input")
        new = acl("deny ip any any log")
        ticket = "deny ip 0.0.0.3 0.0.0.3 any"
        self.compare((old, new, ticket), "EXACT", already=True, warnings=[
            "MASKED_ADDRESS old:2:12 source matches 0.0.0.0 through 255.255.255.255",
            "LOGGING_IGNORED old:2:40 log excluded from decision",
            "MASKED_ADDRESS old:3:17 destination matches 192.0.2.4 through 192.0.2.7",
            "LOGGING_IGNORED old:3:35 log-input excluded from decision",
            "LOGGING_IGNORED new:2:17 log excluded from decision",
            "MASKED_ADDRESS ticket:1:9 source matches 0.0.0.0 through 0.0.0.3",
        ])

    def test_numeric_sort_and_last_ipv4_address_and_port(self):
        # Sequence 2 precedes 10. Its lower corner opens, as does the upper corner.
        new = acl("2147483647 deny ip any any", "2 remark deny udp any any",
                  "10 deny udp any any",
                  "2 permit udp 255.255.255.254 0.0.0.1 host 255.255.255.255 range 65534 65535")
        self.compare((BLOCK, new), "CHANGED",
                     witness("OPENED", (17, 0xfffffffe, 0xffffffff, 65534), DENY, (5, 2, "permit")))
        self.decide(new, "udp 255.255.255.255 255.255.255.255 65535", "PERMIT")

    def test_explicit_and_implicit_denies_compare_equal(self):
        # Each explicit winner disappears on the other side. Neither permits anything.
        self.compare((acl("deny tcp any any log"), acl("deny udp any any")), "UNCHANGED",
                     warnings=["LOGGING_IGNORED old:2:18 log excluded from decision"])

    def test_only_other_opens(self):
        old = acl("permit tcp any any", "permit udp any any", "permit icmp any any")
        # The first three roots agree. OTHER uses 47 and has no port.
        self.compare((old, ALLOW), "CHANGED", witness("OPENED", (47, 0, 0, None), IMPLICIT, PERMIT))

    def test_diff_uses_root_then_numeric_source_destination_and_port(self):
        old = acl("permit tcp host 0.0.0.0 any eq 1", "permit icmp any any")
        new = acl("permit udp any any", "permit tcp host 10.0.0.0 any eq 0",
                  "permit tcp host 2.0.0.0 host 10.0.0.0 eq 1",
                  "permit tcp host 2.0.0.0 host 2.0.0.0 eq 443",
                  "permit tcp host 2.0.0.0 host 2.0.0.0 range 80 81")
        # TCP beats UDP, 2 beats 10, then 80 beats 443. The earlier closure prints second.
        self.compare((old, new), "CHANGED",
                     witness("OPENED", (6, 2 << 24, 2 << 24, 80), IMPLICIT, (6, None, "permit")),
                     witness("CLOSED", (6, 0, 0, 1), PERMIT, IMPLICIT))

    def test_adjacent_rules_cover_ticket_exactly(self):
        # www contributes 80, touching the next interval at its exclusive upper cut.
        new = acl("permit tcp any any eq www", "permit tcp any any range 81 83")
        self.compare((BLOCK, new, "permit tcp any any range 80 83"), "EXACT", already=False)

    def test_shadowed_permit_leaves_one_missing_port(self):
        # Unchanged deny at 80 still disagrees with the ticket.
        new = acl("10 permit tcp any any range 79 81", "1 deny tcp any any eq www")
        self.compare((BLOCK, new, "permit tcp any any range 79 81"), "MISSING",
                     witness("MISSING", (6, 0, 0, 80), DENY, (3, 1, "deny"), "permit"),
                     already=False)

    def test_shifted_deny_has_equal_size_but_two_errors(self):
        # Port 100 stayed open, while 103 was closed without authorization.
        new = acl("deny udp any any range 101 103", "permit ip any any")
        self.compare((ALLOW, new, "deny udp any any range 100 102"), "MISSING+UNEXPECTED",
                     witness("MISSING", (17, 0, 0, 100), PERMIT, (3, None, "permit"), "deny"),
                     witness("UNEXPECTED", (17, 0, 0, 103), PERMIT, DENY), already=False)

    def test_already_satisfied_can_coexist_with_both_errors(self):
        # Old covers the whole ticket. New loses it and opens UDP instead.
        self.compare((acl("permit tcp any any"), acl("permit udp any any"), "permit tcp any any"),
                     "MISSING+UNEXPECTED",
                     witness("MISSING", (6, 0, 0, 0), PERMIT, IMPLICIT, "permit"),
                     witness("UNEXPECTED", (17, 0, 0, 0), IMPLICIT, PERMIT), already=True)

    def test_seeded_check_against_first_match(self):
        for seed in (13, 31, 97, 2026):
            with self.subTest(seed=seed):
                inputs, verdict, findings, already = scenario(seed)
                self.compare(inputs, verdict, *findings, already=already)


# Generate spellings and sets together. No parser or interval tree is needed.
ADDRESSES = [("any", range(1 << 32)), ("0.0.0.0 0.0.0.1", range(2))]
ADDRESSES += [(f"host 0.0.0.{i}", (i,)) for i in range(3)]
PORTS = [("", range(65536)), (" range 0 1", range(2)), (" range 1 2", range(1, 3))]
PORTS += [(f" eq {i}", (i,)) for i in range(3)]


def random_rule(rng):
    proto = rng.choice((6, 17, 1, None))
    ports = rng.choice(PORTS) if proto in (6, 17) else ("", None)
    return (rng.choice(("permit", "deny")), proto, rng.choice(ADDRESSES),
            rng.choice(ADDRESSES), ports)


def render(rule):
    action, proto, src, dst, port = rule
    name = {6: "tcp", 17: "udp", 1: "icmp", None: "ip"}[proto]
    return f"{action} {name} {src[0]} {dst[0]}{port[0]}"


def matches(rule, packet):
    _, selector, sources, destinations, ports = rule
    proto, src, dst, port = packet
    return ((selector is None or selector == proto) and src in sources[1]
            and dst in destinations[1] and (ports[1] is None or port in ports[1]))


def first_match(rules, packet):
    for line, rule in enumerate(rules, 2):
        if matches(rule, packet):
            return line, None, rule[0]
    return IMPLICIT


def scenario(seed):
    rng = random.Random(seed)
    # Remove duplicate keys in first occurrence order. All decisions are unnumbered.
    old, new = [list(dict.fromkeys(random_rule(rng) for _ in range(9))) for _ in range(2)]
    ticket = random_rule(rng)
    inputs = (acl(*map(render, old)), acl(*map(render, new)), render(ticket))
    found = {}
    already = True
    # Every finite restriction ends at 0, 1 or 2. Thus 3 represents the entire
    # remaining tail on each axis. Enumeration is exhaustive and in witness order.
    for proto in (6, 17, 1, 47):
        ports = range(4) if proto in (6, 17) else [None]
        for packet in itertools.product([proto], range(4), range(4), ports):
            before, after = first_match(old, packet), first_match(new, packet)
            inside = matches(ticket, packet)
            expected = ticket[0] if inside else before[2]
            if inside and before[2] != expected:
                already = False
            if after[2] != expected:
                kind = "MISSING" if inside else "UNEXPECTED"
                found.setdefault(kind, witness(kind, packet, before, after, expected))
    kinds = [k for k in ("MISSING", "UNEXPECTED") if k in found]
    return inputs, "+".join(kinds) or "EXACT", [found[k] for k in kinds], already
