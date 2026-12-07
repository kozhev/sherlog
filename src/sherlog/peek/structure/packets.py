"""Packet content summary for captures: own header decoding, no scapy.

Counts facts from the first ``limit`` packets: link-layer protocol, IP protocol, IP
pairs, hosts and destination ports. Nothing is guessed: packets this module cannot
decode (unknown link type, short packet, non-first IP fragment...) are counted under
``not_decoded`` with the reason.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter

ETHERTYPES = {
    0x0800: "IPv4",
    0x86DD: "IPv6",
    0x0806: "ARP",
    0x8035: "RARP",
    0x88CC: "LLDP",
    0x8863: "PPPoE-discovery",
    0x8864: "PPPoE-session",
    0x888E: "EAPOL",
}
IP_PROTOCOLS = {
    1: "icmp",
    2: "igmp",
    6: "tcp",
    17: "udp",
    41: "ipv6-in-ipv4",
    47: "gre",
    50: "esp",
    58: "icmpv6",
}
_VLAN = (0x8100, 0x88A8)
TOP = 10


class PacketStats:
    def __init__(self, limit: int = 5000):
        self.limit = limit
        self.seen = 0
        self.decoded = 0
        self.link: Counter[str] = Counter()
        self.ip_protocols: Counter[str] = Counter()
        self.pairs: Counter[str] = Counter()
        self.hosts: Counter[str] = Counter()
        self.dst_ports: Counter[str] = Counter()
        self.not_decoded: Counter[str] = Counter()

    @property
    def full(self) -> bool:
        return self.seen >= self.limit

    def add(self, linktype: int, data: bytes) -> None:
        if self.full:
            return
        self.seen += 1
        net = self._link(linktype, data)
        if net is None:
            return
        ethertype, payload = net
        self.link[ETHERTYPES.get(ethertype, f"0x{ethertype:04x}")] += 1
        if ethertype == 0x0800:
            self._ipv4(payload)
        elif ethertype == 0x86DD:
            self._ipv6(payload)
        else:
            self.decoded += 1  # a non-IP frame, fully accounted for by its ethertype

    def _link(self, linktype: int, d: bytes) -> tuple[int, bytes] | None:
        if linktype == 1:  # Ethernet, optionally with 802.1Q/802.1ad tags
            if len(d) < 14:
                self.not_decoded["short ethernet frame"] += 1
                return None
            off, et = 12, struct.unpack(">H", d[12:14])[0]
            while et in _VLAN:
                if len(d) < off + 6:
                    self.not_decoded["short vlan tag"] += 1
                    return None
                off += 4
                et = struct.unpack(">H", d[off : off + 2])[0]
            if et <= 1500:  # an 802.3 length field, not an ethertype (LLC frames)
                self.not_decoded["802.3/LLC frame"] += 1
                return None
            return et, d[off + 2 :]
        if linktype == 113:  # Linux cooked v1
            if len(d) < 16:
                self.not_decoded["short SLL header"] += 1
                return None
            return struct.unpack(">H", d[14:16])[0], d[16:]
        if linktype == 276:  # Linux cooked v2
            if len(d) < 20:
                self.not_decoded["short SLL2 header"] += 1
                return None
            return struct.unpack(">H", d[0:2])[0], d[20:]
        if linktype in (0, 108):  # BSD loopback: 4-byte address family (0: host byte order)
            if len(d) < 4:
                self.not_decoded["short loopback header"] += 1
                return None
            orders = ("<", ">") if linktype == 0 else (">",)
            for order in orders:
                family = struct.unpack(order + "I", d[:4])[0]
                if family == 2:
                    return 0x0800, d[4:]
                if family in (24, 28, 30):  # AF_INET6 on the BSDs, macOS, Linux
                    return 0x86DD, d[4:]
            self.not_decoded["loopback with unknown address family"] += 1
            return None
        if linktype in (101, 228, 229):  # raw IP
            if not d:
                self.not_decoded["empty raw packet"] += 1
                return None
            version = d[0] >> 4
            if version not in (4, 6):
                self.not_decoded[f"raw packet with IP version {version}"] += 1
                return None
            return (0x0800 if version == 4 else 0x86DD), d
        self.not_decoded[f"link type {linktype} not decoded"] += 1
        return None

    def _ipv4(self, d: bytes) -> None:
        if len(d) < 20 or d[0] >> 4 != 4:
            self.not_decoded["short or invalid IPv4 header"] += 1
            return
        ihl = (d[0] & 0x0F) * 4
        proto = d[9]
        src, dst = ipaddress.IPv4Address(d[12:16]), ipaddress.IPv4Address(d[16:20])
        frag_offset = struct.unpack(">H", d[6:8])[0] & 0x1FFF
        self._ip(str(src), str(dst), proto)
        if frag_offset:
            self.not_decoded["IPv4 fragment (no ports)"] += 1
            return
        self._ports(proto, d[ihl:])

    def _ipv6(self, d: bytes) -> None:
        if len(d) < 40 or d[0] >> 4 != 6:
            self.not_decoded["short or invalid IPv6 header"] += 1
            return
        nh = d[6]
        src, dst = ipaddress.IPv6Address(d[8:24]), ipaddress.IPv6Address(d[24:40])
        self._ip(str(src), str(dst), nh)
        self._ports(nh, d[40:])  # extension headers are counted as their own protocol

    def _ip(self, src: str, dst: str, proto: int) -> None:
        self.ip_protocols[IP_PROTOCOLS.get(proto, str(proto))] += 1
        a, b = sorted((src, dst))
        self.pairs[f"{a} <-> {b}"] += 1
        self.hosts[src] += 1
        self.hosts[dst] += 1

    def _ports(self, proto: int, d: bytes) -> None:
        if proto in (6, 17):
            if len(d) < 4:
                self.not_decoded["short tcp/udp header"] += 1
                return
            dport = struct.unpack(">H", d[2:4])[0]
            self.dst_ports[f"{IP_PROTOCOLS[proto]}/{dport}"] += 1
        self.decoded += 1

    def fields(self) -> dict:
        return {
            "packets_examined": self.seen,
            "packets_examined_limit": self.limit,
            "packets_decoded": self.decoded,
            "link_protocols": self.link.most_common(TOP),
            "ip_protocols": self.ip_protocols.most_common(TOP),
            "top_ip_pairs": self.pairs.most_common(TOP),
            "top_hosts": self.hosts.most_common(TOP),
            "top_dst_ports": self.dst_ports.most_common(TOP),
            "not_decoded": dict(self.not_decoded.most_common()),
        }
