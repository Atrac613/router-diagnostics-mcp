"""Correlate Cisco IOS LOOPPAK records without modifying stored events."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address

from ..models import RawSyslogRecord

_HEADER = re.compile(r"<\d{1,3}>(\d{1,10}): ([\w.-]{1,255}): (.+)")
_PACKET = re.compile(
    r"src=([\d.]{7,15}), dst=([\d.]{7,15}), hl=\d+, tl=\d+, "
    r"prot=(\d{1,3}), sport=(\d{1,5}), dport=(\d{1,5})"
)
_PATH = re.compile(r"in=([\w./:-]{1,64}), nexthop=([\d.]{7,15}), out=([\w./:-]{1,64})")


@dataclass(frozen=True, slots=True)
class LoopPacket:
    src_ip: str
    dst_ip: str
    protocol_number: int
    src_port: int
    dst_port: int
    input_interface: str
    next_hop: str
    output_interface: str


def correlate_looppak(records: list[RawSyslogRecord]) -> LoopPacket | None:
    if len(records) != 5:
        return None
    first = records[0]
    bodies = []
    previous = first.received_at
    for offset, record in enumerate(records):
        if record.sender_ip != first.sender_ip or not (
            previous <= record.received_at <= first.received_at + timedelta(seconds=2)
        ):
            return None
        previous = record.received_at
        header = _HEADER.fullmatch(record.raw_message)
        if not header:
            return None
        seq, host, body = header.groups()
        if offset == 0:
            start, hostname = int(seq), host
        elif host != hostname or int(seq) != start + offset:
            return None
        bodies.append(body)

    if not re.search(r"%IP-\d-LOOPPAK: Looping packet detected and dropped", bodies[0]):
        return None
    packet = _PACKET.fullmatch(bodies[1])
    path = _PATH.fullmatch(bodies[2])
    if not packet or not path or not bodies[3].startswith("options=") or not bodies[4].startswith("-Traceback="):
        return None
    src, dst, protocol, sport, dport = packet.groups()
    incoming, hop, outgoing = path.groups()
    try:
        for address in (src, dst, hop):
            IPv4Address(address)
    except ValueError:
        return None
    if int(protocol) > 255 or max(int(sport), int(dport)) > 65535:
        return None
    return LoopPacket(src, dst, int(protocol), int(sport), int(dport), incoming, hop, outgoing)
