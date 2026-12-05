"""Packet decoding on hand-built frames: every packet is either decoded or counted with why."""

import struct

from sherlog.peek.structure.packets import PacketStats


def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, frag: int = 0) -> bytes:
    return (
        bytes([0x45, 0])
        + struct.pack(">H", 20 + len(payload))
        + b"\x00\x00"
        + struct.pack(">H", frag)
        + bytes([64, proto])
        + b"\x00\x00"
        + src
        + dst
        + payload
    )


UDP_DNS = struct.pack(">HHHH", 40000, 53, 8, 0)
TCP_443 = struct.pack(">HH", 50000, 443) + b"\x00" * 16
A, B = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
ETH = b"\xaa" * 6 + b"\xbb" * 6


def test_ethernet_vlan_ipv4_udp():
    s = PacketStats()
    s.add(1, ETH + b"\x08\x00" + ipv4(A, B, 17, UDP_DNS))
    s.add(1, ETH + b"\x81\x00\x00\x05\x08\x00" + ipv4(B, A, 6, TCP_443))
    f = s.fields()
    assert f["packets_decoded"] == 2 and f["not_decoded"] == {}
    assert dict(f["top_ip_pairs"]) == {"10.0.0.1 <-> 10.0.0.2": 2}
    assert dict(f["top_dst_ports"]) == {"udp/53": 1, "tcp/443": 1}


def test_ipv6_tcp_and_loopback_both_orders():
    v6 = (
        bytes([0x60, 0, 0, 0])
        + struct.pack(">H", len(TCP_443))
        + bytes([6, 64])
        + bytes(15)
        + b"\x01"
        + bytes(15)
        + b"\x02"
        + TCP_443
    )
    s = PacketStats()
    s.add(1, ETH + b"\x86\xdd" + v6)
    s.add(0, struct.pack("<I", 2) + ipv4(A, B, 17, UDP_DNS))  # little-endian capture host
    s.add(0, struct.pack(">I", 2) + ipv4(A, B, 17, UDP_DNS))  # big-endian capture host
    f = s.fields()
    assert f["packets_decoded"] == 3 and dict(f["ip_protocols"]) == {"tcp": 1, "udp": 2}
    assert "::1 <-> ::2" in dict(f["top_ip_pairs"])


def test_what_cannot_be_decoded_is_counted_not_guessed():
    s = PacketStats()
    s.add(1, ETH + struct.pack(">H", 38) + b"\x42" * 38)  # 802.3 length field (LLC)
    s.add(1, ETH + b"\x08\x00" + ipv4(A, B, 17, b"rest", frag=10))  # non-first fragment
    s.add(127, b"\x00" * 40)  # radiotap
    s.add(1, b"\x00" * 5)  # short frame
    f = s.fields()
    assert f["packets_decoded"] == 0
    assert f["not_decoded"] == {
        "802.3/LLC frame": 1,
        "IPv4 fragment (no ports)": 1,
        "link type 127 not decoded": 1,
        "short ethernet frame": 1,
    }


def test_limit_is_respected():
    s = PacketStats(limit=3)
    for _ in range(10):
        s.add(1, ETH + b"\x08\x00" + ipv4(A, B, 17, UDP_DNS))
    assert s.fields()["packets_examined"] == 3 and s.full
