"""Boxes of packet headers and the first rule that decides each one (§4.5)."""

from collections.abc import Callable
from typing import NamedTuple

from .budget import Budget
from .decision import Decision
from .sources import PROTOCOL_NUMBERS, Packet

ADDRESS_END = 2**32
PORT_END = 2**16


class RootClass(NamedTuple):
    name: str
    selector: str | None  # the rule selector that names only this class
    protocol: int  # the concrete protocol a witness uses
    has_ports: bool


# §4.4: exactly these, in this order. 47 stands for the other 253 protocols.
ROOTS = (
    RootClass("TCP", "tcp", 6, True),
    RootClass("UDP", "udp", 17, True),
    RootClass("ICMP", "icmp", 1, False),
    RootClass("OTHER", None, 47, False),
)


class Region(NamedTuple):
    """Half-open bounds: low ends are inside, high ends are not."""

    src_lo: int
    src_hi: int
    dst_lo: int
    dst_hi: int
    port_lo: int | None
    port_hi: int | None


class Winner(NamedTuple):
    """A winner reference as proofs write it (§4.4, field meaning)."""

    line: int
    seq: int | None
    action: str


IMPLICIT_DENY = Winner(0, None, "deny")


def whole_region(root: RootClass) -> Region:
    ports = (0, PORT_END) if root.has_ports else (None, None)
    return Region(0, ADDRESS_END, 0, ADDRESS_END, *ports)


def split_region(region: Region, axis: str, cut: int) -> tuple[Region, Region] | None:
    """Return the low and high halves, or None for a cut that is not allowed."""
    if axis == "src":
        low, high = region.src_lo, region.src_hi
        halves = region._replace(src_hi=cut), region._replace(src_lo=cut)
    elif axis == "dst":
        low, high = region.dst_lo, region.dst_hi
        halves = region._replace(dst_hi=cut), region._replace(dst_lo=cut)
    elif axis == "dport" and region.port_lo is not None:
        low, high = region.port_lo, region.port_hi
        halves = region._replace(port_hi=cut), region._replace(port_lo=cut)
    else:
        return None
    return halves if low < cut < high else None


def intersects(rule: Decision, root: RootClass, region: Region) -> bool:
    """Rule bounds are inclusive, so their half-open end is one higher."""
    return (
        rule.selector in ("ip", root.selector)
        and rule.src_lo < region.src_hi
        and region.src_lo < rule.src_hi + 1
        and rule.dst_lo < region.dst_hi
        and region.dst_lo < rule.dst_hi + 1
        and (
            rule.port_lo is None
            or (rule.port_lo < region.port_hi and region.port_lo < rule.port_hi + 1)
        )
    )


def contains(rule: Decision, root: RootClass, region: Region) -> bool:
    return (
        rule.selector in ("ip", root.selector)
        and rule.src_lo <= region.src_lo
        and region.src_hi <= rule.src_hi + 1
        and rule.dst_lo <= region.dst_lo
        and region.dst_hi <= rule.dst_hi + 1
        and (
            rule.port_lo is None
            or (rule.port_lo <= region.port_lo and region.port_hi <= rule.port_hi + 1)
        )
    )


def region_winner(
    rules: tuple[Decision, ...],
    root: RootClass,
    region: Region,
    count_comparison: Callable[[], None],
) -> Winner | None:
    """The one entry that decides the whole region, or None if there is none.

    The first rule that touches the region must cover all of it. A partial first
    match is refused even when a later rule has the same action (§4.5 item 3).
    """
    for rule in rules:
        count_comparison()
        if intersects(rule, root, region):
            if not contains(rule, root, region):
                return None
            return Winner(rule.line, rule.seq, rule.action)
    return IMPLICIT_DENY


def matches_packet(rule: Decision, packet: Packet) -> bool:
    """Direct test of one concrete header, independent of regions."""
    if rule.selector != "ip" and PROTOCOL_NUMBERS[rule.selector] != packet.protocol:
        return False
    if not rule.src_lo <= packet.src <= rule.src_hi:
        return False
    if not rule.dst_lo <= packet.dst <= rule.dst_hi:
        return False
    return rule.port_lo is None or rule.port_lo <= packet.port <= rule.port_hi


def packet_winner(
    rules: tuple[Decision, ...],
    packet: Packet,
    count_comparison: Callable[[], None],
) -> Winner:
    """Replay the full ordered list on one header."""
    for rule in rules:
        count_comparison()
        if matches_packet(rule, packet):
            return Winner(rule.line, rule.seq, rule.action)
    return IMPLICIT_DENY
