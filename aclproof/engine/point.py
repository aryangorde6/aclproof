"""Concrete first-match evaluation for decide and witness replay."""

from .budget import Budget
from .grammar import PROTOCOLS, Packet, Rule

Winner = tuple[int, int | None, str]
IMPLICIT: Winner = (0, None, "deny")


def matches(rule: Rule, point: Packet) -> bool:
    if rule.selector != "ip" and PROTOCOLS[rule.selector] != point.protocol:
        return False
    if not (rule.src_lo <= point.src <= rule.src_hi and
            rule.dst_lo <= point.dst <= rule.dst_hi):
        return False
    return rule.port_lo is None or rule.port_lo <= point.port <= rule.port_hi


def decide(rules: tuple[Rule, ...], point: Packet, budget: Budget) -> Winner:
    for rule in rules:
        budget.examine()
        if matches(rule, point):
            return rule.line, rule.seq, rule.action
    return IMPLICIT
