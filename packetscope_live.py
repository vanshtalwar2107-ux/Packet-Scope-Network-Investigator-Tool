"""Live capture and streaming summaries using the Wireshark TShark CLI."""

from __future__ import annotations

import csv
import math
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Optional

from packetscope_core import Packet, _format_endpoint, _iso, filter_packets, parse_time, render_report
from packetscope_meta import APP_NAME, AUTHORS, VERSION
from packetscope_ui import paint, print_dashboard


class TsharkError(Exception):
    """Raised when TShark cannot list interfaces or capture packets."""


def _tshark_env(config_dir: str) -> dict[str, str]:
    env = os.environ.copy()
    # Keep capture behavior reproducible and avoid depending on a user's possibly
    # read-only personal Wireshark preferences directory.
    env["WIRESHARK_CONFIG_DIR"] = config_dir
    return env


FIELDS = (
    "frame.time_epoch", "frame.len", "frame.cap_len",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.flags", "_ws.col.Protocol", "frame.protocols", "icmp.type", "icmpv6.type",
)


def find_tshark(explicit_path: Optional[str] = None) -> str:
    if explicit_path:
        candidate = Path(explicit_path).expanduser()
        if candidate.is_file():
            return str(candidate)
        located = shutil.which(explicit_path)
        if located:
            return located
        raise TsharkError(f"TShark was not found at {explicit_path!r}.")
    located = shutil.which("tshark") or shutil.which("tshark.exe")
    if located:
        return located
    if os.name == "nt":
        roots = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")]
        for root in roots:
            if root:
                candidate = Path(root) / "Wireshark" / "tshark.exe"
                if candidate.is_file():
                    return str(candidate)
    raise TsharkError(
        "TShark is required for live capture but was not found. Install Wireshark/TShark, "
        "then put tshark on PATH or pass --tshark PATH. Offline PCAP analysis still works without it."
    )


def list_interfaces(tshark: str) -> list[tuple[str, str]]:
    try:
        with tempfile.TemporaryDirectory(prefix="packetscope-wireshark-") as config_dir:
            result = subprocess.run(
                [tshark, "-D"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                env=_tshark_env(config_dir), creationflags=_NO_WINDOW,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TsharkError(f"Could not ask TShark for capture interfaces: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise TsharkError(detail or "TShark could not list capture interfaces. Check its installation and capture permissions.")
    found = []
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if match:
            found.append((match.group(1), match.group(2)))
    if not found:
        raise TsharkError("TShark found no capture interfaces. Check that an adapter is available and enabled.")
    return found


def _normalize_protocol(value: str) -> str:
    label = value.strip()
    folded = label.casefold()
    if folded.startswith(("tls", "ssl")):
        return "TLS"
    if folded in ("http", "http2", "http/2"):
        return "HTTP/2" if folded != "http" else "HTTP"
    aliases = {
        "domain name system": "DNS", "dns": "DNS", "mdns": "mDNS", "llmnr": "LLMNR",
        "tcp": "TCP", "udp": "UDP", "icmp": "ICMP", "icmpv6": "ICMPv6", "icmp6": "ICMPv6",
        "arp": "ARP", "ipv4": "IPv4", "ipv6": "IPv6", "quic": "QUIC", "ssh": "SSH",
        "dhcp": "DHCP", "bootp": "DHCP", "ntp": "NTP", "sctp": "SCTP", "dns over tls": "TLS",
    }
    return aliases.get(folded, label or "Unknown")


def packet_from_tshark_row(row: list[str], index: int) -> Optional[Packet]:
    if len(row) < len(FIELDS):
        row = row + [""] * (len(FIELDS) - len(row))
    try:
        timestamp = float(row[0]) if row[0] else None
        wire_length = int(float(row[1])) if row[1] else 0
        captured_length = int(float(row[2])) if row[2] else wire_length
    except (ValueError, OverflowError):
        return None
    src = row[3].strip() or row[5].strip() or None
    dst = row[4].strip() or row[6].strip() or None
    tcp_src, tcp_dst = row[7].strip(), row[8].strip()
    udp_src, udp_dst = row[9].strip(), row[10].strip()
    src_port_text = tcp_src or udp_src
    dst_port_text = tcp_dst or udp_dst
    try:
        src_port = int(src_port_text) if src_port_text else None
        dst_port = int(dst_port_text) if dst_port_text else None
    except ValueError:
        src_port = dst_port = None
    protocol_label = _normalize_protocol(row[12])
    layer_names = [part.casefold() for part in row[13].split(":") if part]
    if tcp_src or tcp_dst or "tcp" in layer_names:
        transport = "TCP"
    elif udp_src or udp_dst or "udp" in layer_names:
        transport = "UDP"
    elif "icmpv6" in layer_names or row[15].strip():
        transport = "ICMPv6"
    elif "icmp" in layer_names or row[14].strip():
        transport = "ICMP"
    elif "sctp" in layer_names:
        transport = "SCTP"
    else:
        transport = None
    known_address = src or dst
    if known_address and ":" in known_address:
        network = "IPv6"
    elif known_address:
        network = "IPv4"
    elif "arp" in layer_names:
        network = "ARP"
    elif "ipv6" in layer_names:
        network = "IPv6"
    elif "ip" in layer_names or "ipv4" in layer_names:
        network = "IPv4"
    else:
        network = None
    network_labels = {"IPv4", "IPv6", "ARP", "Ethernet", "TCP", "UDP", "ICMP", "ICMPv6", "SCTP", "Unknown"}
    application = None if protocol_label in network_labels else protocol_label
    if protocol_label == "Unknown" and transport:
        application = None
    detail = row[11].strip() or None
    if transport in ("ICMP", "ICMPv6"):
        type_text = row[14].strip() if transport == "ICMP" else row[15].strip()
        detail = {"0": "Echo reply", "8": "Echo request", "128": "Echo request", "129": "Echo reply", "3": "Destination unreachable", "1": "Destination unreachable", "11": "Time exceeded"}.get(type_text, detail)
    return Packet(index, timestamp, captured_length, wire_length, 1, src, dst, src_port, dst_port, network, transport, application, detail)


class LiveSummary:
    """Bounded-memory aggregate for a streaming TShark capture."""

    def __init__(self, filters: dict[str, Any], interface: str = "unknown", promiscuous: bool = False):
        self.filters = filters
        self.interface = interface
        self.promiscuous = promiscuous
        self.capture_runtime_seconds: Optional[float] = None
        self.input_packets = 0
        self.matched_packets = 0
        self.wire_bytes = 0
        self.captured_bytes = 0
        self.protocol_counts: Counter[str] = Counter()
        self.layer_counts: Counter[str] = Counter()
        self.endpoint_totals: dict[str, dict[str, int]] = defaultdict(lambda: {"packets_sent": 0, "packets_received": 0, "bytes_sent": 0, "bytes_received": 0})
        self.conversations: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.first_time: Optional[float] = None
        self.last_time: Optional[float] = None
        self.minute_counts: Counter[int] = Counter()
        self.dns_packets = 0
        self.port_counts: Counter[int] = Counter()

    def add_input(self) -> None:
        self.input_packets += 1

    def add_match(self, packet: Packet) -> None:
        self.matched_packets += 1
        size = max(0, packet.wire_length)
        self.wire_bytes += size
        self.captured_bytes += max(0, packet.captured_length)
        self.protocol_counts[packet.dominant_protocol] += 1
        self.layer_counts.update(packet.layers)
        if packet.timestamp is not None:
            if _iso(packet.timestamp) is not None:
                self.first_time = packet.timestamp if self.first_time is None else min(self.first_time, packet.timestamp)
                self.last_time = packet.timestamp if self.last_time is None else max(self.last_time, packet.timestamp)
                self.minute_counts[int(packet.timestamp // 60)] += 1
        if packet.application in ("DNS", "mDNS", "LLMNR"):
            self.dns_packets += 1
        for port in (packet.src_port, packet.dst_port):
            if port is not None and 1023 < port < 32768:
                self.port_counts[port] += 1
        src = _format_endpoint(packet.src, packet.src_port)
        dst = _format_endpoint(packet.dst, packet.dst_port)
        if packet.src:
            row = self.endpoint_totals[packet.src]
            row["packets_sent"] += 1
            row["bytes_sent"] += size
        if packet.dst:
            row = self.endpoint_totals[packet.dst]
            row["packets_received"] += 1
            row["bytes_received"] += size
        if packet.src and packet.dst:
            left, right = sorted((src, dst), key=str.casefold)
            transport = packet.transport or "Other"
            key = (left, right, transport)
            flow = self.conversations.setdefault(key, {"endpoint_a": left, "endpoint_b": right, "transport": transport, "packets": 0, "bytes": 0, "first_seen": packet.timestamp, "last_seen": packet.timestamp})
            flow["packets"] += 1
            flow["bytes"] += size
            if packet.timestamp is not None:
                flow["first_seen"] = packet.timestamp if flow["first_seen"] is None else min(flow["first_seen"], packet.timestamp)
                flow["last_seen"] = packet.timestamp if flow["last_seen"] is None else max(flow["last_seen"], packet.timestamp)

    def status(self, elapsed: float) -> str:
        top = self.protocol_counts.most_common(1)
        top_text = f"top {top[0][0]} {top[0][1]}" if top else "waiting for packets"
        return (f"LIVE  {self.input_packets:,} captured / {self.matched_packets:,} matched  |  "
                f"{self.wire_bytes:,} bytes  |  {self.conversation_count:,} conversations  |  "
                f"{len(self.endpoint_totals):,} endpoints  |  {top_text}  |  {elapsed:.0f}s")

    @property
    def conversation_count(self) -> int:
        return len(self.conversations)

    def report(self) -> dict[str, Any]:
        endpoints = []
        for address, totals in self.endpoint_totals.items():
            endpoints.append({"endpoint": address, **totals, "packets": totals["packets_sent"] + totals["packets_received"], "bytes": totals["bytes_sent"] + totals["bytes_received"]})
        endpoints.sort(key=lambda row: (-row["bytes"], row["endpoint"]))
        conversations = sorted(self.conversations.values(), key=lambda row: (-row["bytes"], row["endpoint_a"], row["endpoint_b"]))
        for row in conversations:
            row["first_seen"] = _iso(row["first_seen"])
            row["last_seen"] = _iso(row["last_seen"])
        cues: list[dict[str, str]] = []
        if endpoints and self.matched_packets >= 10:
            share = endpoints[0]["bytes"] / max(self.wire_bytes, 1)
            if share >= 0.60:
                cues.append({"observation": f"{endpoints[0]['endpoint']} accounts for {share:.0%} of endpoint-attributed bytes.", "follow_up": "Check whether this traffic volume and direction are expected for the system."})
        common_ports = {1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5432, 5900, 6379, 8080, 8081, 8443, 9000, 9090, 9200, 27017}
        uncommon = [(port, count) for port, count in self.port_counts.items() if port not in common_ports and count >= 2]
        if uncommon:
            shown = ", ".join(f"{port} ({count} packets)" for port, count in sorted(uncommon, key=lambda item: (-item[1], item[0]))[:5])
            cues.append({"observation": f"Repeated traffic used ports outside this tool's common-service list: {shown}.", "follow_up": "Identify the application or local policy owner; a port number alone does not identify intent."})
        if len(self.minute_counts) >= 2 and sum(self.minute_counts.values()) >= 20:
            average = sum(self.minute_counts.values()) / len(self.minute_counts)
            busiest = max(self.minute_counts.values())
            if busiest >= 5 * average:
                cues.append({"observation": f"Traffic is concentrated in one minute ({busiest} packets versus {average:.1f} packets per observed minute on average).", "follow_up": "Inspect that time window and compare it with known application activity."})
        if self.dns_packets >= 10 and self.dns_packets / max(self.matched_packets, 1) >= 0.25:
            cues.append({"observation": f"Name-service traffic forms {self.dns_packets / self.matched_packets:.0%} of matched packets ({self.dns_packets} packets).", "follow_up": "Review names and response codes in Wireshark/TShark; this summary does not decode DNS names."})
        if not cues:
            cues.append({"observation": "No simple volume or repetition cue crossed this tool's conservative thresholds.", "follow_up": "This does not establish that the traffic is benign; inspect the capture and apply relevant filters."})
        elapsed = None
        if self.first_time is not None and self.last_time is not None:
            elapsed = round(max(0.0, self.last_time - self.first_time), 6)
        return {
            "tool": {"name": APP_NAME, "version": VERSION, "authors": list(AUTHORS)},
            "capture": {"file": "live capture", "mode": "live", "capture_backend": "TShark", "interface": self.interface, "promiscuous_mode": self.promiscuous, "packets_captured": self.input_packets, "packets_analyzed": self.matched_packets, "wire_bytes": self.wire_bytes, "captured_bytes": self.captured_bytes, "first_packet_utc": _iso(self.first_time), "last_packet_utc": _iso(self.last_time), "duration_seconds": elapsed, "capture_runtime_seconds": self.capture_runtime_seconds},
            "filter": {"input_packets": self.input_packets, "matched_packets": self.matched_packets, "filters": self.filters},
            "analysis_engine": "TShark live stream",
            "protocol_counts": [{"protocol": name, "packets": count} for name, count in self.protocol_counts.most_common()],
            "layer_counts": [{"layer": name, "packets": count} for name, count in self.layer_counts.most_common()],
            "conversation_count": self.conversation_count,
            "conversations": conversations,
            "endpoints": endpoints,
            "review_cues": cues,
            "interpretation_note": "Live summary from TShark's decoded fields. Review cues are prompts, not verdicts; encrypted payloads are not decrypted.",
        }


def _interface_choice(tshark: str) -> str:
    interfaces = list_interfaces(tshark)
    print("Available capture interfaces:")
    for number, label in interfaces:
        print(f"  {number}. {label}")
    available = {number for number, _ in interfaces}
    while True:
        selected = input("Choose interface number (or type an interface name): ").strip()
        if selected in available:
            return selected
        if selected:
            print("That choice was not in the list. Try an interface number from above.")


def _stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def run_live(args: argparse.Namespace) -> int:
    if args.duration is not None and (not math.isfinite(args.duration) or args.duration <= 0):
        raise ValueError("--duration must be greater than zero.")
    if not math.isfinite(args.refresh) or args.refresh <= 0:
        raise ValueError("--refresh must be greater than zero.")
    if args.port is not None and not 0 <= args.port <= 65535:
        raise ValueError("--port must be between 0 and 65535.")
    start, end = parse_time(args.start), parse_time(args.end)
    if start is not None and end is not None and start > end:
        raise ValueError("--start must be earlier than or equal to --end.")
    tshark = find_tshark(args.tshark)
    interface = args.interface or _interface_choice(tshark)
    if not args.yes:
        print("Only capture an interface and network where you have permission. PacketScope will show packet metadata; it will not decrypt payloads.")
        if input(f"Start live capture on interface {interface!r}? Type YES to continue: ").strip() != "YES":
            print("Live capture cancelled.")
            return 0
    command = [tshark, "-n", "-l"]
    if not getattr(args, "promiscuous", False):
        command.append("-p")  # Observe only traffic normally visible to this interface.
    command.extend(("-i", str(interface), "-T", "fields", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"))
    if args.capture_filter:
        command.extend(("-f", args.capture_filter))
    for field in FIELDS:
        command.extend(("-e", field))
    config_dir = tempfile.TemporaryDirectory(prefix="packetscope-wireshark-")
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1, env=_tshark_env(config_dir.name), creationflags=_NO_WINDOW)
    except OSError as exc:
        config_dir.cleanup()
        raise TsharkError(f"Could not start TShark: {exc}") from exc

    messages: queue.Queue[Any] = queue.Queue(maxsize=5000)
    stderr_tail: deque[str] = deque(maxlen=80)

    def read_packets() -> None:
        try:
            assert process.stdout is not None
            for row in csv.reader(process.stdout):
                messages.put(row)
        finally:
            messages.put(None)

    def read_errors() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            stderr_tail.append(line.rstrip())

    packet_reader = threading.Thread(target=read_packets, name="packetscope-tshark-output", daemon=True)
    error_reader = threading.Thread(target=read_errors, name="packetscope-tshark-errors", daemon=True)
    packet_reader.start()
    error_reader.start()

    filters: dict[str, Any] = {}
    if args.capture_filter:
        filters["capture_filter"] = args.capture_filter
    for name in ("start", "end", "endpoint", "protocol", "port", "source", "destination"):
        value = getattr(args, name, None)
        if value is not None and value != "":
            filters[name] = value
    summary = LiveSummary(filters, str(interface), getattr(args, "promiscuous", False))
    started = time.monotonic()
    last_refresh = 0.0
    interrupted = False
    stopping = False
    index = 0
    print(paint("  LIVE CAPTURE  /  TSHARK STREAM", "cyan"))
    print(f"  Interface {interface!r}  |  Press Ctrl+C to stop and create the final summary.")

    def process_row(row: list[str]) -> None:
        nonlocal index
        summary.add_input()
        index += 1
        packet = packet_from_tshark_row(row, index)
        if packet is None:
            return
        matched, _ = filter_packets([packet], start=start, end=end, endpoint=args.endpoint, protocol=args.protocol, port=args.port, source=args.source, destination=args.destination)
        if matched:
            summary.add_match(packet)

    try:
        while True:
            elapsed = time.monotonic() - started
            if args.duration is not None and elapsed >= args.duration and not stopping:
                stopping = True
                _stop_process(process)
            try:
                item = messages.get(timeout=min(args.refresh, 0.5))
            except queue.Empty:
                item = ...
            if item is None:
                break
            if item is not ...:
                process_row(item)
            elapsed = time.monotonic() - started
            if elapsed - last_refresh >= args.refresh:
                status = summary.status(elapsed)
                sys.stdout.write("\r" + paint(status[:180].ljust(180), "green"))
                sys.stdout.flush()
                last_refresh = elapsed
    except KeyboardInterrupt:
        interrupted = True
        stopping = True
        _stop_process(process)
        while True:
            try:
                item = messages.get(timeout=5)
            except queue.Empty:
                break
            if item is None:
                break
            process_row(item)
    finally:
        if process.poll() is None:
            _stop_process(process)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        packet_reader.join(timeout=2)
        error_reader.join(timeout=2)
        sys.stdout.write("\n")
        config_dir.cleanup()

    return_code = process.returncode
    if return_code and summary.input_packets == 0 and not stopping:
        detail = "\n".join(line for line in stderr_tail if line)
        raise TsharkError(detail or f"TShark stopped with exit code {return_code}. Check the interface name and capture permissions.")
    if return_code and stderr_tail and not stopping:
        print("TShark message: " + " | ".join(line for line in stderr_tail if line)[-3:], file=sys.stderr)
    if interrupted:
        print("Capture stopped by user.")
    elif args.duration is not None:
        print(f"Capture duration reached ({args.duration:g} seconds).")
    summary.capture_runtime_seconds = round(time.monotonic() - started, 3)
    report = summary.report()
    rendered = render_report(report, args.format)
    if args.output:
        out_path = Path(args.output).expanduser()
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise TsharkError(f"Cannot write report to {str(out_path)!r}: {exc}") from exc
        print(paint(f"Report saved: {out_path}", "green"))
        if args.format == "text":
            print_dashboard(report)
    else:
        if args.format == "text":
            print_dashboard(report)
        else:
            sys.stdout.write(rendered)
            if not rendered.endswith("\n"):
                sys.stdout.write("\n")
    return 0


def show_interfaces(tshark_path: Optional[str]) -> int:
    tshark = find_tshark(tshark_path)
    for number, label in list_interfaces(tshark):
        print(f"{number}. {label}")
    return 0
