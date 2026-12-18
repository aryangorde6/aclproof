"""A deliberately simple proof writer, used only to feed these tests.

It finds rules with a plain ordered scan and cuts a box wherever the deciding
rule is partial. It is slow, makes no attempt at a small proof, and shares no
lookup code with the checker.
"""

import hashlib

from aclproof.checker import describe
from aclproof.checker.decision import Decision

DOMAIN = "ipv4-unfragmented-v1"
ROOTS = (("TCP", "tcp", 6), ("UDP", "udp", 17), ("ICMP", "icmp", 1), ("OTHER", None, 47))
AXES = ("src", "dst", "dport")


def as_json(*fields):
    words = {None: "null", True: "true", False: "false"}
    return "[" + ",".join(
        f'"{field}"' if isinstance(field, str)
        else words[field] if field is None or isinstance(field, bool)
        else str(field)
        for field in fields
    ) + "]"  # fmt: skip


def rule_box(rule):
    """Half-open bounds per axis. A rule without ports spans every port."""
    ports = (0, 65536) if rule.port_lo is None else (rule.port_lo, rule.port_hi + 1)
    return ((rule.src_lo, rule.src_hi + 1), (rule.dst_lo, rule.dst_hi + 1), ports)


def scan(rules, selector, box):
    """The first rule that overlaps the box on every axis, or None."""
    for rule in rules:
        if rule.selector in ("ip", selector) and all(
            low < box_end and box_low < end
            for (low, end), (box_low, box_end) in zip(rule_box(rule), box)
        ):
            return rule
    return None


def cut_for(rule, box, axis_order):
    """An edge of the rule strictly inside the box, or None if it covers it."""
    for axis in axis_order:
        for edge in rule_box(rule)[axis]:
            if box[axis][0] < edge < box[axis][1]:
                return axis, edge
    return None


def produce(operation, inputs, axis_order=lambda: (1, 2, 0), find=scan):
    """Return the records of a complete diff or check proof."""
    described = describe(operation, inputs, deadline=float("inf"))
    old, new = (tuple(Decision(*row) for row in entry[3]) for entry in described[:2])
    ticket = None
    if operation == "check":
        line, column, *key = described[2][2:12]
        ticket = Decision(line, column, None, *key)

    tree, least, leaves, satisfied = [], {}, 0, None if ticket is None else True
    for index, (name, selector, protocol) in enumerate(ROOTS):
        tree.append(as_json("root", name))
        # A root without ports is written as the full port range, never cut.
        pending = [((0, 2**32), (0, 2**32), (0, 65536))]
        while pending:
            box = pending.pop()
            winners = [find(rules, selector, box) for rules in (old, new)]
            asked = scan((ticket,), selector, box) if ticket else None
            cut = None
            for rule in (*winners, asked):
                if rule is not None and cut is None:
                    cut = cut_for(rule, box, axis_order())
            if cut is not None:
                axis, edge = cut
                tree.append(as_json("split", AXES[axis], edge))
                low, high = list(box), list(box)
                low[axis], high[axis] = (box[axis][0], edge), (edge, box[axis][1])
                pending += (tuple(high), tuple(low))
                continue

            references = [
                (rule.line, rule.seq, rule.action) if rule else (0, None, "deny")
                for rule in winners
            ]
            inside = None if ticket is None else asked is not None
            tree.append(as_json("leaf", *references[0], *references[1], inside))
            leaves += 1
            before, after = references[0][2], references[1][2]
            expected = ticket.action if inside else before
            if inside and before != ticket.action:
                satisfied = False
            if after != expected:
                if operation == "diff":
                    category = "OPENED" if after == "permit" else "CLOSED"
                else:
                    category = "MISSING" if inside else "UNEXPECTED"
                port = box[2][0] if selector in ("tcp", "udp") else None
                corner = (index, box[0][0], box[1][0], port or 0)
                header = (protocol, box[0][0], box[1][0], port)
                witness = (*header, *references[0], expected, *references[1])
                if category not in least or corner < least[category][0]:
                    least[category] = corner, witness

    order = ("OPENED", "CLOSED") if operation == "diff" else ("MISSING", "UNEXPECTED")
    present = [category for category in order if category in least]
    warnings = [warning for entry in described for warning in entry[-1]]
    if operation == "diff":
        verdict = "CHANGED" if present else "UNCHANGED"
    else:
        verdict = "+".join(present) or "EXACT"
    return [
        as_json("header", 1, 2, operation, described[0][2], DOMAIN),
        *(
            as_json("input", role, len(data), hashlib.sha256(data).hexdigest())
            for role, data in inputs.items()
        ),
        *tree,
        *(
            as_json("warning", role, line, column, code, field, low, high)
            for code, role, line, column, field, low, high in warnings
        ),
        *(as_json("witness", category, *least[category][1]) for category in present),
        as_json("summary", verdict, satisfied, leaves, len(warnings), len(present)),
        as_json("end"),
    ]
