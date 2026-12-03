"""Portable, dependency-free PCAP/PCAPNG reader and traffic summarizer."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, BinaryIO, Iterable, Iterator, Optional

from packetscope_meta import APP_NAME, AUTHORS, VERSION

WELL_KNOWN_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS/QUIC", 445: "SMB", 514: "Syslog",
    587: "SMTP-TLS", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


class CaptureError(Exception):
    """Raised when a capture is unsupported or structurally invalid."""


@dataclass
class RawPacket:
    timestamp: Optional[float]
    captured_length: int
    wire_length: int
    linktype: int
    data: bytes


@dataclass
class Packet:
    index: int
    timestamp: Optional[float]
    captured_length: int
    wire_length: int
    linktype: int
    src: Optional[str] = None
    dst: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    network: Optional[str] = None
    transport: Optional[str] = None
    application: Optional[str] = None
    detail: Optional[str] = None
    tcp_flags: Optional[str] = None
    raw_data: Optional[bytes] = None

    @property
    def dominant_protocol(self) -> str:
        return self.application or self.transport or self.network or "Unknown"

    @property
    def layers(self) -> list[str]:
        return [x for x in (self.network, self.transport, self.application) if x]


def _read_exact(stream: BinaryIO, length: int, what: str) -> bytes:
    data = stream.read(length)
    if len(data) != length:
        raise CaptureError(f"Capture ended unexpectedly while reading {what}.")
    return data


def read_pcap(stream: BinaryIO) -> Iterator[RawPacket]:
    magic = _read_exact(stream, 4, "PCAP magic")
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }
    if magic not in formats:
        raise CaptureError("This file is not a supported classic PCAP capture.")
    endian, resolution = formats[magic]
    header = _read_exact(stream, 20, "PCAP global header")
    major, minor, _zone, _sigfigs, _snaplen, linktype = struct.unpack(endian + "HHiIII", header)
    if major != 2:
        raise CaptureError(f"Unsupported PCAP version {major}.{minor}; expected version 2.x.")
    while True:
        record = stream.read(16)
        if not record:
            return
        if len(record) != 16:
            raise CaptureError("Capture ends with an incomplete PCAP packet header.")
        sec, fraction, caplen, origlen = struct.unpack(endian + "IIII", record)
        if caplen > 256 * 1024 * 1024:
            raise CaptureError("A packet declares an implausibly large captured length (over 256 MiB).")
        data = _read_exact(stream, caplen, "PCAP packet data")
        yield RawPacket(sec + fraction * resolution, caplen, origlen, linktype, data)


def _pcapng_options(data: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    pos = 0
    while pos + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, pos)
        pos += 4
        if code == 0:
            return
        padded = (length + 3) & ~3
        if pos + padded > len(data):
            return
        yield code, data[pos : pos + length]
        pos += padded


def read_pcapng(stream: BinaryIO) -> Iterator[RawPacket]:
    interfaces: list[dict[str, Any]] = []
    endian: Optional[str] = None
    while True:
        head = stream.read(8)
        if not head:
            return
        if len(head) != 8:
            raise CaptureError("Capture ends with an incomplete PCAPNG block header.")
        block_type_bytes, length_bytes = head[:4], head[4:]
        if block_type_bytes == b"\x0a\x0d\x0d\x0a":
            bom = _read_exact(stream, 4, "PCAPNG byte-order marker")
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("PCAPNG section has an invalid byte-order marker.")
            total_length = struct.unpack(endian + "I", length_bytes)[0]
            if total_length < 28 or total_length % 4:
                raise CaptureError("PCAPNG section header has an invalid block length.")
            rest = _read_exact(stream, total_length - 12, "PCAPNG section header")
            trailing = struct.unpack(endian + "I", rest[-4:])[0]
            if trailing != total_length:
                raise CaptureError("PCAPNG section header length markers do not match.")
            major, minor = struct.unpack_from(endian + "HH", rest, 0)
            if major != 1:
                raise CaptureError(f"Unsupported PCAPNG version {major}.{minor}; expected version 1.x.")
            interfaces = []
            continue
        if endian is None:
            raise CaptureError("PCAPNG file does not begin with a section header block.")
        total_length = struct.unpack(endian + "I", length_bytes)[0]
        if total_length < 12 or total_length % 4:
            raise CaptureError("PCAPNG block has an invalid length.")
        rest = _read_exact(stream, total_length - 8, "PCAPNG block")
        if struct.unpack(endian + "I", rest[-4:])[0] != total_length:
            raise CaptureError("PCAPNG block length markers do not match.")
        body = rest[:-4]
        block_type = struct.unpack(endian + "I", block_type_bytes)[0]
        if block_type == 1:
            if len(body) < 8:
                continue
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            iface: dict[str, Any] = {"linktype": linktype, "resolution": 1e-6, "offset": 0}
            for code, value in _pcapng_options(body[8:], endian):
                if code == 9 and value:
                    resolution_byte = value[0]
                    base = 2 if resolution_byte & 0x80 else 10
                    exponent = resolution_byte & 0x7F
                    iface["resolution"] = base ** (-exponent)
                elif code == 14 and len(value) >= 8:
                    iface["offset"] = struct.unpack(endian + "q", value[:8])[0]
            interfaces.append(iface)
        elif block_type == 6:
            if len(body) < 20:
                continue
            interface_id, high, low, caplen, origlen = struct.unpack_from(endian + "IIIII", body, 0)
            if caplen > 256 * 1024 * 1024:
                raise CaptureError("A packet declares an implausibly large captured length (over 256 MiB).")
            if 20 + caplen > len(body):
                raise CaptureError("PCAPNG enhanced packet block is shorter than its captured packet length.")
            if interface_id >= len(interfaces):
                continue
            iface = interfaces[interface_id]
            ticks = (high << 32) | low
            timestamp = iface["offset"] + ticks * iface["resolution"]
            data = body[20 : 20 + caplen]
            yield RawPacket(timestamp, caplen, origlen, iface["linktype"], data)
        elif block_type == 3:
            if len(body) < 4 or not interfaces:
                continue
            origlen = struct.unpack_from(endian + "I", body, 0)[0]
            snaplen = 65535
            data = body[4:]
            caplen = min(origlen, len(data), snaplen)
            yield RawPacket(None, caplen, origlen, interfaces[0]["linktype"], data[:caplen])


def iter_capture(path: str) -> Iterator[RawPacket]:
    try:
        stream = open(path, "rb")
    except OSError as exc:
        raise CaptureError(f"Cannot open capture file: {exc}") from exc
    with stream:
        signature = stream.read(4)
        stream.seek(0)
        if signature == b"\x0a\x0d\x0d\x0a":
            yield from read_pcapng(stream)
        else:
            yield from read_pcap(stream)


def _transport_label(protocol_number: int, payload: bytes) -> str:
    if protocol_number == 6:
        return "TCP"
    if protocol_number == 17:
        return "UDP"
    if protocol_number == 1:
        return "ICMP"
    if protocol_number == 58:
        return "ICMPv6"
    if protocol_number == 2:
        return "IGMP"
    return {4: "IPv4-in-IPv4", 41: "IPv6-in-IPv4", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF"}.get(protocol_number, f"IP protocol {protocol_number}")


def _transport_detail(protocol_number: int, payload: bytes) -> Optional[str]:
    if protocol_number == 1 and payload:
        return {0: "Echo reply", 3: "Destination unreachable", 8: "Echo request", 11: "Time exceeded"}.get(payload[0], f"ICMP type {payload[0]}")
    if protocol_number == 58 and payload:
        return {128: "Echo request", 129: "Echo reply", 1: "Destination unreachable", 3: "Time exceeded"}.get(payload[0], f"ICMPv6 type {payload[0]}")
    return None


def _application(src_port: Optional[int], dst_port: Optional[int], transport: Optional[str], payload: bytes) -> Optional[str]:
    ports = {src_port, dst_port}
    if transport == "UDP" and ports & {53, 5353, 5355}:
        return "DNS" if 53 in ports else "mDNS/LLMNR"
    if transport in ("UDP", "TCP") and ports & {67, 68}:
        return "DHCP"
    if transport == "UDP" and 123 in ports:
        return "NTP"
    if transport == "TCP" and ports & {53, 5353}:
        return "DNS"
    if transport == "TCP" and payload.startswith(b"SSH-"):
        return "SSH"
    if transport == "TCP" and (payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"HTTP/1."))):
        return "HTTP"
    if transport == "TCP" and len(payload) >= 5 and payload[0] in (20, 21, 22, 23) and payload[1] == 3 and payload[2] <= 4:
        return "TLS"
    if transport == "UDP" and 443 in ports and payload and payload[0] & 0x80:
        return "QUIC"
    return None


def decode_packet(raw: RawPacket, index: int) -> Packet:
    packet = Packet(index, raw.timestamp, raw.captured_length, raw.wire_length, raw.linktype, raw_data=raw.data)
    data = raw.data
    offset = 0
    ethertype: Optional[int] = None
    linktype = raw.linktype
    if linktype == 1:
        if len(data) < 14:
            return packet
        ethertype = struct.unpack_from("!H", data, 12)[0]
        offset = 14
        vlan_count = 0
        while ethertype in (0x8100, 0x88A8, 0x9100) and vlan_count < 4:
            if len(data) < offset + 4:
                return packet
            ethertype = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
            vlan_count += 1
        packet.network = "Ethernet"
    elif linktype == 113:
        if len(data) < 16:
            return packet
        ethertype = struct.unpack_from("!H", data, 14)[0]
        offset = 16
        packet.network = "Linux cooked"
    elif linktype == 276:
        if len(data) < 20:
            return packet
        ethertype = struct.unpack_from("!H", data, 0)[0]
        offset = 20
        packet.network = "Linux cooked v2"
    elif linktype in (0, 108):
        if len(data) < 4:
            return packet
        family_little = struct.unpack_from("<I", data, 0)[0]
        family_big = struct.unpack_from(">I", data, 0)[0]
        family = family_little if family_little in (2, 10, 24, 28, 30) else family_big
        ethertype = 0x0800 if family == 2 else (0x86DD if family in (10, 24, 28, 30) else None)
        offset = 4
        packet.network = "Loopback"
    elif linktype in (101, 12, 228, 229):
        if not data:
            return packet
        version = data[0] >> 4
        ethertype = 0x0800 if version == 4 else (0x86DD if version == 6 else None)
        packet.network = "Raw IP"
    elif linktype == 9:
        if len(data) < 2:
            return packet
        offset = 2 if data[0] == 0xFF and data[1] == 0x03 else 0
        if len(data) < offset + 2:
            return packet
        proto = struct.unpack_from("!H", data, offset)[0]
        offset += 2
        ethertype = {0x0021: 0x0800, 0x0057: 0x86DD}.get(proto)
        packet.network = "PPP"
    else:
        packet.network = f"Link type {linktype}"
        return packet

    if ethertype == 0x0806:
        packet.network = "ARP"
        return packet
    if ethertype == 0x0800:
        if len(data) < offset + 20:
            return packet
        version_ihl = data[offset]
        ihl = (version_ihl & 0x0F) * 4
        if version_ihl >> 4 != 4 or ihl < 20 or len(data) < offset + ihl:
            return packet
        packet.network = "IPv4"
        packet.src = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
        packet.dst = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
        proto = data[offset + 9]
        fragment = struct.unpack_from("!H", data, offset + 6)[0]
        fragment_offset = fragment & 0x1FFF
        transport_offset = offset + ihl
        payload = data[transport_offset:]
        packet.transport = _transport_label(proto, payload)
        packet.detail = _transport_detail(proto, payload)
        if fragment_offset:
            packet.detail = "Non-initial IPv4 fragment; transport fields unavailable"
            return packet
    elif ethertype == 0x86DD:
        if len(data) < offset + 40 or data[offset] >> 4 != 6:
            return packet
        packet.network = "IPv6"
        packet.src = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
        packet.dst = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
        proto = data[offset + 6]
        transport_offset = offset + 40
        extension_count = 0
        while proto in (0, 43, 44, 51, 60, 135) and extension_count < 8:
            if transport_offset + 2 > len(data):
                return packet
            next_proto = data[transport_offset]
            if proto == 44:
                ext_len = 8
                if transport_offset + 8 > len(data):
                    return packet
                frag_field = struct.unpack_from("!H", data, transport_offset + 2)[0]
                if (frag_field & 0xFFF8) != 0:
                    packet.transport = _transport_label(next_proto, data[transport_offset + ext_len :])
                    packet.detail = "Non-initial IPv6 fragment; transport fields unavailable"
                    return packet
            elif proto == 51:
                ext_len = (data[transport_offset + 1] + 2) * 4
            else:
                ext_len = (data[transport_offset + 1] + 1) * 8
            if transport_offset + ext_len > len(data):
                return packet
            transport_offset += ext_len
            proto = next_proto
            extension_count += 1
        payload = data[transport_offset:]
        packet.transport = _transport_label(proto, payload)
        packet.detail = _transport_detail(proto, payload)
    else:
        return packet

    if packet.transport == "TCP":
        if len(payload) < 20:
            return packet
        packet.src_port, packet.dst_port = struct.unpack_from("!HH", payload, 0)
        header_len = (payload[12] >> 4) * 4
        if header_len < 20 or len(payload) < header_len:
            return packet
        flag_byte = payload[13]
        flags = []
        for mask, label in ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")):
            if flag_byte & mask:
                flags.append(label)
        packet.tcp_flags = ",".join(flags) or "none"
        app_payload = payload[header_len:]
        packet.application = _application(packet.src_port, packet.dst_port, "TCP", app_payload)
        if packet.tcp_flags != "none":
            packet.detail = packet.tcp_flags
    elif packet.transport == "UDP":
        if len(payload) < 8:
            return packet
        packet.src_port, packet.dst_port, udp_len = struct.unpack_from("!HHH", payload, 0)
        app_payload = payload[8 : min(len(payload), udp_len)]
        packet.application = _application(packet.src_port, packet.dst_port, "UDP", app_payload)
    return packet


def parse_time(value: Optional[str]) -> Optional[float]:
    if value is None or not value.strip():
        return None
    text = value.strip()
    try:
        numeric = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(numeric):
            raise ValueError(f"Invalid time {value!r}; Unix seconds must be finite.")
        return numeric
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid time {value!r}; use ISO 8601 (for example 2025-02-20T10:00:00Z) or Unix seconds.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _ip_matches(addr: Optional[str], query: str) -> bool:
    if not addr or not query:
        return False
    query = query.strip()
    if addr.casefold() == query.casefold():
        return True
    if "/" in query:
        try:
            net = ipaddress.ip_network(query, strict=False)
            return ipaddress.ip_address(addr) in net
        except ValueError:
            pass
    return False


def _endpoint_matches(packet: Packet, query: str) -> bool:
    query = query.strip()
    if not query:
        return True
    if "/" in query:
        try:
            net = ipaddress.ip_network(query, strict=False)
            for host in (packet.src, packet.dst):
                if host:
                    try:
                        if ipaddress.ip_address(host) in net:
                            return True
                    except ValueError:
                        pass
            return False
        except ValueError:
            pass
    address: Optional[str] = None
    port: Optional[int] = None
    if query.startswith("[") and "]" in query:
        close = query.index("]")
        address = query[1:close]
        tail = query[close + 1 :]
        if tail.startswith(":") and tail[1:].isdigit():
            port = int(tail[1:])
    else:
        try:
            ipaddress.ip_address(query)
            address = query
        except ValueError:
            if query.count(":") == 1:
                host, maybe_port = query.rsplit(":", 1)
                if maybe_port.isdigit():
                    address, port = host, int(maybe_port)
    if address is None:
        return False
    for host, host_port in ((packet.src, packet.src_port), (packet.dst, packet.dst_port)):
        if host and host.lower() == address.lower() and (port is None or port == host_port):
            return True
    return False


def filter_packets(
    packets: Iterable[Packet], *, start: Optional[float] = None, end: Optional[float] = None,
    endpoint: Optional[str] = None, protocol: Optional[str] = None, port: Optional[int] = None,
    source: Optional[str] = None, destination: Optional[str] = None,
) -> tuple[list[Packet], dict[str, Any]]:
    filters = {"start": start, "end": end, "endpoint": endpoint, "protocol": protocol, "port": port, "source": source, "destination": destination}
    selected: list[Packet] = []
    total = 0
    for packet in packets:
        total += 1
        if start is not None and (packet.timestamp is None or packet.timestamp < start):
            continue
        if end is not None and (packet.timestamp is None or packet.timestamp > end):
            continue
        if endpoint and not _endpoint_matches(packet, endpoint):
            continue
        if protocol and not any(protocol.casefold() in name.casefold() for name in packet.layers + [packet.dominant_protocol]):
            continue
        if port is not None and port not in (packet.src_port, packet.dst_port):
            continue
        if source and not _ip_matches(packet.src, source):
            continue
        if destination and not _ip_matches(packet.dst, destination):
            continue
        selected.append(packet)
    used = {key: value for key, value in filters.items() if value is not None and value != ""}
    return selected, {"input_packets": total, "matched_packets": len(selected), "filters": used}


def _format_endpoint(address: Optional[str], port: Optional[int]) -> str:
    if address is None:
        return "Unknown"
    if port is None:
        return address
    if ":" in address:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def _iso(timestamp: Optional[float]) -> Optional[str]:
    if timestamp is None:
        return None
    try:
        return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _file_sha256(path: str) -> Optional[str]:
    try:
        if not os.path.isfile(path):
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * pct
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def summarize(packets: list[Packet], capture_path: str, filter_meta: dict[str, Any]) -> dict[str, Any]:
    protocol_counts: Counter[str] = Counter()
    protocol_bytes: Counter[str] = Counter()
    layer_counts: Counter[str] = Counter()
    tcp_flag_counts: Counter[str] = Counter()
    port_stats: dict[int, dict[str, int]] = defaultdict(lambda: {"packets": 0, "bytes": 0})
    size_buckets = {"<100 B": 0, "100-512 B": 0, "513-1500 B": 0, ">1500 B": 0}
    endpoints: dict[str, dict[str, int]] = defaultdict(lambda: {"packets_sent": 0, "packets_received": 0, "bytes_sent": 0, "bytes_received": 0})
    conversations: dict[tuple[Any, ...], dict[str, Any]] = {}

    all_times = [p.timestamp for p in packets if p.timestamp is not None and _iso(p.timestamp) is not None]
    sizes = [max(0, p.wire_length) for p in packets]
    total_wire = sum(sizes)
    total_captured = sum(max(0, p.captured_length) for p in packets)

    for p in packets:
        size = max(0, p.wire_length)
        protocol_counts[p.dominant_protocol] += 1
        protocol_bytes[p.dominant_protocol] += size
        layer_counts.update(p.layers)

        if size < 100:
            size_buckets["<100 B"] += 1
        elif size <= 512:
            size_buckets["100-512 B"] += 1
        elif size <= 1500:
            size_buckets["513-1500 B"] += 1
        else:
            size_buckets[">1500 B"] += 1

        if p.tcp_flags and p.tcp_flags != "none":
            for fl in p.tcp_flags.split(","):
                tcp_flag_counts[fl] += 1

        if p.transport in ("TCP", "UDP"):
            seen_ports = set()
            for port_num in (p.src_port, p.dst_port):
                if port_num is not None and port_num not in seen_ports:
                    seen_ports.add(port_num)
                    port_stats[port_num]["packets"] += 1
                    port_stats[port_num]["bytes"] += size

        src = _format_endpoint(p.src, p.src_port)
        dst = _format_endpoint(p.dst, p.dst_port)
        if p.src:
            endpoints[p.src]["packets_sent"] += 1
            endpoints[p.src]["bytes_sent"] += size
        if p.dst:
            endpoints[p.dst]["packets_received"] += 1
            endpoints[p.dst]["bytes_received"] += size
        if p.src and p.dst:
            left, right = sorted((src, dst), key=str.casefold)
            key = (left, right, p.transport or "Other")
            entry = conversations.setdefault(
                key,
                {
                    "endpoint_a": left,
                    "endpoint_b": right,
                    "transport": p.transport or "Other",
                    "packets": 0,
                    "bytes": 0,
                    "packets_a_to_b": 0,
                    "bytes_a_to_b": 0,
                    "packets_b_to_a": 0,
                    "bytes_b_to_a": 0,
                    "first_seen": p.timestamp,
                    "last_seen": p.timestamp,
                },
            )
            entry["packets"] += 1
            entry["bytes"] += size
            if src.casefold() == left.casefold():
                entry["packets_a_to_b"] += 1
                entry["bytes_a_to_b"] += size
            else:
                entry["packets_b_to_a"] += 1
                entry["bytes_b_to_a"] += size
            if p.timestamp is not None:
                entry["first_seen"] = p.timestamp if entry["first_seen"] is None else min(entry["first_seen"], p.timestamp)
                entry["last_seen"] = p.timestamp if entry["last_seen"] is None else max(entry["last_seen"], p.timestamp)

    endpoint_rows = []
    for address, values in endpoints.items():
        tot_b = values["bytes_sent"] + values["bytes_received"]
        tot_p = values["packets_sent"] + values["packets_received"]
        endpoint_rows.append({
            "endpoint": address,
            **values,
            "packets": tot_p,
            "bytes": tot_b,
            "share_percent": round(100.0 * tot_b / max(total_wire, 1), 2),
        })
    endpoint_rows.sort(key=lambda row: (-row["bytes"], row["endpoint"]))

    conv_rows = sorted(conversations.values(), key=lambda row: (-row["bytes"], row["endpoint_a"], row["endpoint_b"]))
    for row in conv_rows:
        t0, t1 = row["first_seen"], row["last_seen"]
        row["duration_seconds"] = round(max(0.0, t1 - t0), 6) if (t0 is not None and t1 is not None) else None
        row["avg_packet_bytes"] = round(row["bytes"] / max(row["packets"], 1), 1)
        row["share_percent"] = round(100.0 * row["bytes"] / max(total_wire, 1), 2)
        row["first_seen"] = _iso(t0)
        row["last_seen"] = _iso(t1)

    sorted_sizes = sorted(sizes)
    duration_sec = round(max(all_times) - min(all_times), 6) if len(all_times) >= 2 else None
    packet_stats = {
        "min_bytes": sorted_sizes[0] if sorted_sizes else 0,
        "max_bytes": sorted_sizes[-1] if sorted_sizes else 0,
        "avg_bytes": round(total_wire / len(sizes), 1) if sizes else 0.0,
        "median_bytes": round(_percentile(sorted_sizes, 0.50), 1) if sorted_sizes else 0.0,
        "p95_bytes": round(_percentile(sorted_sizes, 0.95), 1) if sorted_sizes else 0.0,
        "size_buckets": size_buckets,
        "packets_per_second": round(len(packets) / duration_sec, 2) if (duration_sec and duration_sec > 0) else None,
        "bytes_per_second": round(total_wire / duration_sec, 1) if (duration_sec and duration_sec > 0) else None,
        "kbps": round((total_wire * 8) / (duration_sec * 1000.0), 2) if (duration_sec and duration_sec > 0) else None,
    }

    top_ports = [
        {
            "port": port,
            "service": WELL_KNOWN_PORTS.get(port, "ephemeral" if port >= 32768 else "unassigned/custom"),
            "packets": st["packets"],
            "bytes": st["bytes"],
        }
        for port, st in sorted(port_stats.items(), key=lambda kv: (-kv[1]["bytes"], -kv[1]["packets"], kv[0]))[:15]
    ]

    cues: list[dict[str, str]] = []
    if endpoint_rows and len(packets) >= 10:
        share = endpoint_rows[0]["bytes"] / max(total_wire, 1)
        if share >= 0.60:
            cues.append({"observation": f"{endpoint_rows[0]['endpoint']} accounts for {share:.0%} of endpoint-attributed bytes.", "follow_up": "Check whether this traffic volume and direction are expected for the system."})
    ports: Counter[int] = Counter()
    for p in packets:
        if p.transport in ("TCP", "UDP"):
            for number in (p.src_port, p.dst_port):
                if number is not None and 1023 < number < 32768:
                    ports[number] += 1
    common = {1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5432, 5900, 6379, 8080, 8081, 8443, 9000, 9090, 9200, 27017}
    uncommon = [(port, count) for port, count in ports.items() if port not in common and count >= 2]
    if uncommon:
        common_text = ", ".join(f"{p} ({n} packets)" for p, n in sorted(uncommon, key=lambda item: (-item[1], item[0]))[:5])
        cues.append({"observation": f"Repeated traffic used ports outside this tool's common-service list: {common_text}.", "follow_up": "Identify the application or local policy owner for these ports; a port number alone does not identify intent."})
    if packets:
        minute_counts: Counter[int] = Counter()
        for p in packets:
            if p.timestamp is not None:
                minute_counts[int(p.timestamp // 60)] += 1
        if len(minute_counts) >= 2 and sum(minute_counts.values()) >= 20:
            average = sum(minute_counts.values()) / len(minute_counts)
            busiest_minute, busiest_count = max(minute_counts.items(), key=lambda pair: pair[1])
            if busiest_count >= 5 * average:
                cues.append({"observation": f"Traffic is concentrated in one minute ({busiest_count} packets versus {average:.1f} packets per observed minute on average).", "follow_up": "Inspect that time window and compare it with known application activity."})
    dns_count = sum(1 for p in packets if p.application in ("DNS", "mDNS/LLMNR"))
    if dns_count >= 10 and dns_count / max(len(packets), 1) >= 0.25:
        cues.append({"observation": f"Name-service traffic forms {dns_count / len(packets):.0%} of matched packets ({dns_count} packets).", "follow_up": "Review query names, response codes, and request rates in Wireshark/TShark; this summary does not decode DNS names."})
    if tcp_flag_counts.get("RST", 0) >= 5:
        cues.append({"observation": f"Observed {tcp_flag_counts['RST']:,} TCP RST (reset) packets.", "follow_up": "Check for closed ports, firewall blocks, or abrupt connection teardowns."})
    if not cues:
        cues.append({"observation": "No simple volume or repetition cue crossed this tool's conservative thresholds.", "follow_up": "This does not establish that the traffic is benign; use the filters and packet-level tools to investigate the project question."})

    return {
        "tool": {"name": APP_NAME, "version": VERSION, "authors": list(AUTHORS)},
        "analysis_engine": "Built-in Python parser",
        "capture": {
            "file": os.path.basename(capture_path),
            "sha256": _file_sha256(capture_path),
            "packets_analyzed": len(packets),
            "wire_bytes": total_wire,
            "captured_bytes": total_captured,
            "first_packet_utc": _iso(min(all_times) if all_times else None),
            "last_packet_utc": _iso(max(all_times) if all_times else None),
            "duration_seconds": duration_sec,
        },
        "packet_stats": packet_stats,
        "tcp_flags_summary": dict(tcp_flag_counts.most_common()),
        "top_ports": top_ports,
        "filter": filter_meta,
        "protocol_counts": [
            {
                "protocol": name,
                "packets": count,
                "bytes": protocol_bytes[name],
                "share_percent": round(100.0 * protocol_bytes[name] / max(total_wire, 1), 2),
            }
            for name, count in protocol_counts.most_common()
        ],
        "layer_counts": [{"layer": name, "packets": count} for name, count in layer_counts.most_common()],
        "conversation_count": len(conv_rows),
        "conversations": conv_rows,
        "endpoints": endpoint_rows,
        "review_cues": cues,
        "interpretation_note": "Review cues are prompts for investigation, not a malware or attribution verdict. Protocol labels are inferred from visible headers and signatures.",
    }


def _human_bytes(value: int | float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    amount = float(value or 0)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= 1024
    return f"{int(value or 0)} B"


def _aligned_table(headers: list[str], rows: list[list[str]], aligns: list[str], markdown: bool = False) -> list[str]:
    """Render a perfectly aligned table for monospace preview (both Markdown and plain text)."""
    str_rows = [[str(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in str_rows:
        for i, cell in enumerate(r):
            if len(cell) > widths[i]:
                widths[i] = len(cell)

    def fmt_row(cells: list[str]) -> str:
        parts = []
        for cell, w, al in zip(cells, widths, aligns):
            if al == "r":
                parts.append(cell.rjust(w))
            elif al == "c":
                parts.append(cell.center(w))
            else:
                parts.append(cell.ljust(w))
        if markdown:
            return "| " + " | ".join(parts) + " |"
        return "  ".join(parts)

    out = [fmt_row(headers)]
    if markdown:
        seps = []
        for w, al in zip(widths, aligns):
            if al == "r":
                seps.append("-" * max(2, w - 1) + ":")
            elif al == "c":
                seps.append(":" + "-" * max(1, w - 2) + ":")
            else:
                seps.append("-" * max(3, w))
        out.append("| " + " | ".join(seps) + " |")
    else:
        out.append("  ".join("-" * w for w in widths))

    for r in str_rows:
        out.append(fmt_row(r))
    return out


def render_text(report: dict[str, Any]) -> str:
    cap = report["capture"]
    pstats = report.get("packet_stats") or {}
    lines = [
        "PACKETSCOPE  |  NETWORK TRAFFIC INVESTIGATION REPORT",
        "=" * 86,
        f"Capture          : {cap['file']}",
    ]
    if cap.get("sha256"):
        lines.append(f"SHA-256          : {cap['sha256']}")
    lines += [
        f"Analysis Engine  : {report.get('analysis_engine', 'Built-in Python parser')}",
        f"Authors          : {', '.join(report.get('tool', {}).get('authors', AUTHORS))}",
        f"Packets Analyzed : {cap['packets_analyzed']:,}    Conversations: {report['conversation_count']:,}    Endpoints: {len(report.get('endpoints', [])):,}",
        f"Traffic Volume   : {_human_bytes(cap['wire_bytes'])} on wire ({_human_bytes(cap['captured_bytes'])} captured)",
        f"Time Span (UTC)  : {cap['first_packet_utc'] or 'unknown'}  to  {cap['last_packet_utc'] or 'unknown'}",
    ]
    if cap.get("mode") == "live":
        promisc = "on" if cap.get("promiscuous_mode") else "off"
        lines.append(f"Live Source      : TShark interface {cap.get('interface', 'unknown')} (promiscuous {promisc})")
    if cap["duration_seconds"] is not None:
        lines.append(f"Duration         : {cap['duration_seconds']:,.3f} seconds")
    if pstats:
        rate_str = (
            f"{pstats['packets_per_second']} pkts/s  |  {pstats['kbps']} kbps"
            if pstats.get("packets_per_second") is not None else "n/a"
        )
        lines += [
            f"Packet Sizes     : min {pstats.get('min_bytes', 0)} B | avg {pstats.get('avg_bytes', 0)} B | median {pstats.get('median_bytes', 0)} B | p95 {pstats.get('p95_bytes', 0)} B | max {pstats.get('max_bytes', 0)} B",
            f"Average Rate     : {rate_str}",
        ]
        buckets = pstats.get("size_buckets") or {}
        if buckets:
            lines.append("Size Buckets     : " + "  |  ".join(f"{k}: {v:,}" for k, v in buckets.items()))
    if report["filter"]["filters"]:
        lines.append(f"Filters Applied  : {json.dumps(report['filter']['filters'], ensure_ascii=False)}")

    # Protocol Table
    lines += ["", "PROTOCOL COUNTS & VOLUME", "=" * 86]
    if report["protocol_counts"]:
        p_rows = [
            [
                row["protocol"],
                f"{row['packets']:,}",
                _human_bytes(row["bytes"]) if "bytes" in row else "—",
                f"{row['share_percent']:.1f}%" if "share_percent" in row else "—",
            ]
            for row in report["protocol_counts"]
        ]
        lines += _aligned_table(["Protocol", "Packets", "Wire Volume", "Share"], p_rows, ["l", "r", "r", "r"], markdown=False)
    else:
        lines.append("No packets matched.")

    # Conversations Table
    lines += ["", "CONVERSATIONS (SIZE, SHARE, AVG PACKET, DIRECTION & DURATION)", "=" * 86]
    if report["conversations"]:
        c_rows = []
        for row in report["conversations"][:25]:
            dur = f"{row['duration_seconds']:.3f}s" if row.get("duration_seconds") is not None else "—"
            sh = f"{row['share_percent']:.1f}%" if row.get("share_percent") is not None else "—"
            avg_b = f"{row['avg_packet_bytes']} B" if row.get("avg_packet_bytes") is not None else "—"
            dir_s = f"{_human_bytes(row['bytes_a_to_b'])} / {_human_bytes(row['bytes_b_to_a'])}" if "bytes_a_to_b" in row else "—"
            c_rows.append([
                row["endpoint_a"], row["endpoint_b"], row["transport"],
                f"{row['packets']:,}", _human_bytes(row["bytes"]), sh, avg_b, dir_s, dur,
            ])
        lines += _aligned_table(
            ["Endpoint A", "Endpoint B", "Proto", "Pkts", "Convo Size", "Share", "Avg Pkt", "A->B / B->A", "Duration"],
            c_rows, ["l", "l", "c", "r", "r", "r", "r", "r", "r"], markdown=False,
        )
        if len(report["conversations"]) > 25:
            lines.append(f"... {len(report['conversations']) - 25:,} more conversations in full export")
    else:
        lines.append("No IP conversations found.")

    # Endpoints Table
    lines += ["", "TOP ENDPOINTS", "=" * 86]
    if report["endpoints"]:
        e_rows = [
            [
                row["endpoint"],
                f"{row['packets']:,}",
                _human_bytes(row["bytes"]),
                f"{row['share_percent']:.1f}%" if "share_percent" in row else "—",
                f"{row['packets_sent']:,} / {_human_bytes(row['bytes_sent'])}",
                f"{row['packets_received']:,} / {_human_bytes(row['bytes_received'])}",
            ]
            for row in report["endpoints"][:15]
        ]
        lines += _aligned_table(
            ["Endpoint", "Packets", "Total Volume", "Share", "Sent (pkts / vol)", "Received (pkts / vol)"],
            e_rows, ["l", "r", "r", "r", "r", "r"], markdown=False,
        )
    else:
        lines.append("No IP endpoints found.")

    # Active Ports Table
    if report.get("top_ports"):
        lines += ["", "TOP ACTIVE PORTS (TCP/UDP)", "=" * 86]
        pt_rows = [[str(r["port"]), r["service"], f"{r['packets']:,}", _human_bytes(r["bytes"])] for r in report["top_ports"][:12]]
        lines += _aligned_table(["Port", "Service", "Packets", "Volume"], pt_rows, ["r", "l", "r", "r"], markdown=False)

    # TCP Flags
    if report.get("tcp_flags_summary"):
        lines += ["", "TCP FLAGS SUMMARY", "=" * 86]
        fl_rows = [[k, f"{v:,}"] for k, v in report["tcp_flags_summary"].items()]
        lines += _aligned_table(["Flag", "Occurrences"], fl_rows, ["l", "r"], markdown=False)

    lines += ["", "REVIEW CUES", "=" * 86]
    for cue in report["review_cues"]:
        lines.append(f"* {cue['observation']}")
        lines.append(f"  Follow-up: {cue['follow_up']}")
    lines += ["", "Limits: visible-header summary only; encrypted payloads are not decrypted. Cues are not verdicts."]
    return "\n".join(lines)


def render_markdown(report: dict[str, Any]) -> str:
    cap = report["capture"]
    pstats = report.get("packet_stats") or {}
    lines = [
        "# PacketScope Traffic Investigation Report", "",
        f"**Capture:** `{cap['file']}`  ",
    ]
    if cap.get("sha256"):
        lines.append(f"**File SHA-256:** `{cap['sha256']}`  ")
    if cap.get("mode") == "live":
        lines.append(f"**Live interface:** `{cap.get('interface', 'unknown')}` via TShark (promiscuous: `{cap.get('promiscuous_mode', False)}`)  ")
    lines += [
        f"**Analysis engine:** {report.get('analysis_engine', 'Built-in Python parser')}  ",
        f"**Authors:** {', '.join(report.get('tool', {}).get('authors', AUTHORS))}  ",
        f"**Packets analyzed:** {cap['packets_analyzed']:,}  ",
        f"**Conversations:** {report['conversation_count']:,}  ",
        f"**Unique endpoints:** {len(report.get('endpoints', [])):,}  ",
        f"**Wire volume:** {_human_bytes(cap['wire_bytes'])} ({cap['wire_bytes']:,} bytes)  ",
        f"**Captured volume:** {_human_bytes(cap['captured_bytes'])} ({cap['captured_bytes']:,} bytes)  ",
        f"**UTC window:** {cap['first_packet_utc'] or 'unknown'} to {cap['last_packet_utc'] or 'unknown'}  ",
        f"**Duration:** {cap['duration_seconds'] if cap['duration_seconds'] is not None else 'unknown'} seconds", "",
    ]
    if report["filter"]["filters"]:
        lines += [f"**Filters applied:** `{json.dumps(report['filter']['filters'], ensure_ascii=False)}`", ""]

    if pstats:
        m_rows = [
            ["Min / Avg / Median / p95 / Max size", f"{pstats.get('min_bytes', 0)} B / {pstats.get('avg_bytes', 0)} B / {pstats.get('median_bytes', 0)} B / {pstats.get('p95_bytes', 0)} B / {pstats.get('max_bytes', 0)} B"],
            ["Average packet rate", f"{pstats['packets_per_second']} pkts/sec" if pstats.get("packets_per_second") is not None else "n/a"],
            ["Average throughput", f"{pstats['kbps']} kbps ({_human_bytes(pstats['bytes_per_second'])}/s)" if pstats.get("kbps") is not None else "n/a"],
        ]
        for bucket, count in (pstats.get("size_buckets") or {}).items():
            m_rows.append([f"Frame size {bucket}", f"{count:,} pkts"])
        lines += ["## Traffic volume & packet size metrics", ""]
        lines += _aligned_table(["Metric", "Value"], m_rows, ["l", "r"], markdown=True)
        lines.append("")

    lines += ["## Protocol counts & volume", ""]
    if report["protocol_counts"]:
        p_rows = [
            [
                row["protocol"],
                f"{row['packets']:,}",
                _human_bytes(row["bytes"]) if "bytes" in row else "—",
                f"{row['share_percent']:.1f}%" if "share_percent" in row else "—",
            ]
            for row in report["protocol_counts"]
        ]
    else:
        p_rows = [["No matches", "0", "0 B", "0.0%"]]
    lines += _aligned_table(["Protocol", "Packets", "Wire Volume", "Share"], p_rows, ["l", "r", "r", "r"], markdown=True)

    lines += ["", "## Conversations (size, direction & duration)", ""]
    if report["conversations"]:
        c_rows = []
        for row in report["conversations"]:
            dur = f"{row['duration_seconds']:.3f}s" if row.get("duration_seconds") is not None else "—"
            sh = f"{row['share_percent']:.1f}%" if row.get("share_percent") is not None else "—"
            avg_b = f"{row['avg_packet_bytes']} B" if row.get("avg_packet_bytes") is not None else "—"
            dir_s = f"{_human_bytes(row['bytes_a_to_b'])} / {_human_bytes(row['bytes_b_to_a'])}" if "bytes_a_to_b" in row else "—"
            c_rows.append([
                row["endpoint_a"], row["endpoint_b"], row["transport"],
                f"{row['packets']:,}", f"{_human_bytes(row['bytes'])} ({row['bytes']:,} B)",
                sh, avg_b, dir_s, dur,
            ])
    else:
        c_rows = [["—", "—", "—", "0", "0 B", "0%", "—", "—", "—"]]
    lines += _aligned_table(
        ["Endpoint A", "Endpoint B", "Proto", "Pkts", "Conversation Size", "Share", "Avg Pkt", "A->B / B->A", "Duration"],
        c_rows, ["l", "l", "c", "r", "r", "r", "r", "r", "r"], markdown=True,
    )

    lines += ["", "## Endpoints", ""]
    if report["endpoints"]:
        e_rows = [
            [
                row["endpoint"],
                f"{row['packets']:,}",
                f"{_human_bytes(row['bytes'])} ({row['bytes']:,} B)",
                f"{row['share_percent']:.1f}%" if "share_percent" in row else "—",
                f"{row['packets_sent']:,} / {_human_bytes(row['bytes_sent'])}",
                f"{row['packets_received']:,} / {_human_bytes(row['bytes_received'])}",
            ]
            for row in report["endpoints"]
        ]
    else:
        e_rows = [["—", "0", "0 B", "0%", "0 / 0 B", "0 / 0 B"]]
    lines += _aligned_table(
        ["Endpoint", "Packets", "Total Volume", "Share", "Sent (pkts / vol)", "Received (pkts / vol)"],
        e_rows, ["l", "r", "r", "r", "r", "r"], markdown=True,
    )

    if report.get("top_ports"):
        lines += ["", "## Top active ports (TCP/UDP)", ""]
        pt_rows = [[str(r["port"]), r["service"], f"{r['packets']:,}", _human_bytes(r["bytes"])] for r in report["top_ports"]]
        lines += _aligned_table(["Port", "Service", "Packets", "Volume"], pt_rows, ["r", "l", "r", "r"], markdown=True)

    if report.get("tcp_flags_summary"):
        lines += ["", "## TCP flags summary", ""]
        fl_rows = [[flag, f"{cnt:,}"] for flag, cnt in report["tcp_flags_summary"].items()]
        lines += _aligned_table(["Flag", "Occurrences"], fl_rows, ["l", "r"], markdown=True)

    lines += ["", "## Review cues", ""]
    for cue in report["review_cues"]:
        lines.append(f"- **Observation:** {cue['observation']}  \n  **Follow-up:** {cue['follow_up']}")
    lines += ["", f"> {report['interpretation_note']}", "", "**Limit:** Encrypted payloads are not decrypted. Confirm important findings in Wireshark/TShark.", ""]
    return "\n".join(lines)


def render_csv(report: dict[str, Any]) -> str:
    from io import StringIO
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("section", "name", "packets", "bytes", "details"))
    writer.writerow(("metadata", "tool", "", "", report.get("tool", {}).get("name", APP_NAME)))
    writer.writerow(("metadata", "authors", "", "", ", ".join(report.get("tool", {}).get("authors", AUTHORS))))
    writer.writerow(("metadata", "analysis_engine", "", "", report.get("analysis_engine", "Built-in Python parser")))
    if report.get("capture", {}).get("sha256"):
        writer.writerow(("metadata", "sha256", "", "", report["capture"]["sha256"]))
    pstats = report.get("packet_stats") or {}
    if pstats:
        writer.writerow(("packet_stats", "size_summary", "", "", f"min={pstats.get('min_bytes')}B; avg={pstats.get('avg_bytes')}B; median={pstats.get('median_bytes')}B; p95={pstats.get('p95_bytes')}B; max={pstats.get('max_bytes')}B; kbps={pstats.get('kbps')}"))
    for row in report["protocol_counts"]:
        writer.writerow(("protocol", row["protocol"], row["packets"], row.get("bytes", ""), f"share={row.get('share_percent', '')}%"))
    for row in report["layer_counts"]:
        writer.writerow(("layer", row["layer"], row["packets"], "", "layer occurrence; counts can overlap"))
    for row in report["endpoints"]:
        details = f"share={row.get('share_percent', '')}%; sent={row['packets_sent']} packets/{row['bytes_sent']} bytes; received={row['packets_received']} packets/{row['bytes_received']} bytes"
        writer.writerow(("endpoint", row["endpoint"], row["packets"], row["bytes"], details))
    for row in report["conversations"]:
        name = f"{row['endpoint_a']} <-> {row['endpoint_b']}"
        details = (
            f"transport={row['transport']}; size={_human_bytes(row['bytes'])}; share={row.get('share_percent', '')}%; "
            f"avg_pkt={row.get('avg_packet_bytes', '')}B; duration={row.get('duration_seconds', '')}s; "
            f"a_to_b={row.get('bytes_a_to_b', '')}B; b_to_a={row.get('bytes_b_to_a', '')}B; "
            f"first={row['first_seen']}; last={row['last_seen']}"
        )
        writer.writerow(("conversation", name, row["packets"], row["bytes"], details))
    for row in report.get("top_ports", []):
        writer.writerow(("port", f"{row['port']} ({row['service']})", row["packets"], row["bytes"], "TCP/UDP port"))
    for flag, cnt in (report.get("tcp_flags_summary") or {}).items():
        writer.writerow(("tcp_flag", flag, cnt, "", "TCP flag occurrence"))
    for cue in report["review_cues"]:
        writer.writerow(("review_cue", cue["observation"], "", "", cue["follow_up"]))
    return output.getvalue()


def render_report(report: dict[str, Any], format_name: str) -> str:
    if format_name == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if format_name == "markdown":
        return render_markdown(report)
    if format_name == "csv":
        return render_csv(report)
    return render_text(report)
