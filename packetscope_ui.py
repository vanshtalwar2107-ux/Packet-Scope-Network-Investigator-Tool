"""Portable terminal styling and investigation dashboard for PacketScope."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from typing import Any

from packetscope_meta import AUTHOR_LINE


RESET = "\033[0m"
COLORS = {
    "cyan": "\033[96m",
    "blue": "\033[94m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "muted": "\033[90m",
    "bold": "\033[1m",
    "magenta": "\033[95m",
}


def enable_terminal_colors() -> None:
    """Enable ANSI colors on modern Windows terminals when possible."""
    if os.name != "nt" or not getattr(sys.stdout, "isatty", lambda: False)():
        return
    try:
        import ctypes

        handle = ctypes.windll.kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            ctypes.windll.kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except (AttributeError, OSError):
        pass


def color_enabled() -> bool:
    return (
        getattr(sys.stdout, "isatty", lambda: False)()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "") != "dumb"
    )


def paint(value: Any, color: str, enabled: bool | None = None) -> str:
    text = str(value)
    use_color = color_enabled() if enabled is None else enabled
    return f"{COLORS.get(color, '')}{text}{RESET}" if use_color and color in COLORS else text


def banner() -> str:
    logo = paint("PACKETSCOPE", "cyan")
    subtitle = paint("NETWORK TRAFFIC INVESTIGATION  |  PCAP  |  TSHARK  |  WIRESHARK", "muted")
    authors = paint(AUTHOR_LINE, "magenta")
    return f"\n  {logo}\n  {subtitle}\n  {authors}\n"


def print_dashboard(report: dict[str, Any]) -> None:
    """Print a compact, colored report overview followed by evidence cues."""
    cap = report.get("capture", {})
    protocols = report.get("protocol_counts", [])
    endpoints = report.get("endpoints", [])
    conversations = report.get("conversations", [])
    filters = report.get("filter", {}).get("filters", {})
    filter_meta = report.get("filter", {})
    enabled = color_enabled()
    width = 78
    line = paint("=" * width, "blue", enabled)
    print("\n" + line)
    print(paint("  PACKETSCOPE  /  INVESTIGATION DASHBOARD", "bold", enabled))
    print(line)
    source = cap.get("file") or "capture"
    mode = cap.get("mode", "offline")
    backend = cap.get("capture_backend")
    if backend:
        source = f"{source}  |  {backend} interface {cap.get('interface', 'unknown')}"
    print("  " + paint(f"{'SOURCE':<18}", "cyan", enabled) + source)
    print("  " + paint(f"{'MODE':<18}", "cyan", enabled) + str(mode).upper())
    print("  " + paint(f"{'ANALYSIS ENGINE':<18}", "cyan", enabled) + str(report.get("analysis_engine", "TShark live stream" if mode == "live" else "Built-in Python parser")))
    metric_rows = []
    if cap.get("mode") == "live":
        metric_rows.extend([
            ("Packets captured", f"{cap.get('packets_captured', 0):,}"),
            ("Packets analyzed", f"{cap.get('packets_analyzed', 0):,}"),
        ])
    else:
        metric_rows.append(("Packets analyzed", f"{cap.get('packets_analyzed', 0):,}"))
    metric_rows.extend([
        ("Conversations", f"{report.get('conversation_count', 0):,}"),
        ("Endpoints", f"{len(endpoints):,}"),
        ("Traffic volume", _human_bytes(cap.get("wire_bytes", 0))),
    ])
    if cap.get("capture_runtime_seconds") is not None:
        metric_rows.append(("Capture runtime", f"{cap['capture_runtime_seconds']:.1f} sec"))
    print("\n  " + paint("KEY METRICS", "yellow", enabled))
    for index in range(0, len(metric_rows), 2):
        first = metric_rows[index]
        second = metric_rows[index + 1] if index + 1 < len(metric_rows) else ("", "")
        first_label = paint(f"{first[0]:<21}", "cyan", enabled)
        first_value = paint(f"{first[1]:>12}", "green", enabled)
        second_label = paint(f"{second[0]:<21}", "cyan", enabled)
        second_value = paint(f"{second[1]:>12}", "green", enabled)
        print(f"  {first_label} {first_value}     {second_label} {second_value}")
    if filter_meta.get("input_packets") is not None:
        print("  " + paint(f"{'FILTER MATCHES':<28}", "cyan", enabled) + f" {filter_meta.get('matched_packets', cap.get('packets_analyzed', 0)):,} / {filter_meta.get('input_packets', 0):,} packets")

    first_packet = cap.get("first_packet_utc")
    last_packet = cap.get("last_packet_utc")
    if first_packet or last_packet:
        print("\n  " + paint("TIME COVERAGE (UTC)", "yellow", enabled))
        print(f"  {first_packet or 'unknown'}  ->  {last_packet or 'unknown'}")

    print("\n  " + paint("PROTOCOL MIX", "yellow", enabled))
    if not protocols:
        print("  No packets matched the selected filters.")
    else:
        max_count = max(item.get("packets", 0) for item in protocols) or 1
        for item in protocols[:8]:
            count = item.get("packets", 0)
            bar = "#" * max(1, round(24 * count / max_count))
            print(f"  {item.get('protocol', 'Unknown'):<16} {count:>9,}  {paint(bar, 'cyan', enabled)}")

    print("\n  " + paint("TOP ENDPOINTS", "yellow", enabled))
    if endpoints:
        for item in endpoints[:5]:
            print(f"  {item.get('endpoint', '?'):<43} {item.get('bytes', 0):>12,} bytes  {item.get('packets', 0):>8,} pkts")
    else:
        print("  No IP endpoints in the matched packets.")

    print("\n  " + paint("BUSIEST CONVERSATIONS", "yellow", enabled))
    if conversations:
        for item in conversations[:5]:
            pair = f"{item.get('endpoint_a', '?')}  <->  {item.get('endpoint_b', '?')}"
            print(f"  {pair[:58]:<58} {item.get('packets', 0):>8,} pkts  {_human_bytes(item.get('bytes', 0)):>9}")
    else:
        print("  No IP conversations in the matched packets.")

    if filters:
        print("\n  " + paint("FILTERS APPLIED", "yellow", enabled))
        for key, value in filters.items():
            print(f"  {key:<20} {_display_filter(key, value)}")

    cues = report.get("review_cues", [])
    if cues:
        print("\n  " + paint("REVIEW CUES  (investigation prompts, not verdicts)", "magenta", enabled))
        for cue in cues[:4]:
            print(f"  * {cue.get('observation', '')}")
            print(f"    Follow-up: {cue.get('follow_up', '')}")
    print("\n  " + paint("LIMIT", "red", enabled) + "  Encrypted payloads are not decrypted; verify findings in Wireshark/TShark.")
    print(line)


def _human_bytes(value: int | float) -> str:
    size = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{size:.0f} B"
        size /= 1024
    return f"{size:.1f} TiB"


def _display_filter(name: str, value: Any) -> str:
    if name not in ("start", "end"):
        return str(value)
    try:
        timestamp = float(value)
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)
