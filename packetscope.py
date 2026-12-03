#!/usr/bin/env python3
"""PacketScope: portable network traffic investigation toolkit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from packetscope_core import CaptureError, decode_packet, filter_packets, iter_capture, parse_time, render_report, summarize
from packetscope_integrations import IntegrationError, find_dumpcap, open_capture_in_wireshark, record_pcapng, integration_status
from packetscope_live import TsharkError, find_tshark, list_interfaces, run_live, show_interfaces
from packetscope_meta import APP_NAME, AUTHORS, VERSION
from packetscope_scapy import iter_capture_scapy, scapy_available, scapy_version
from packetscope_ui import banner, enable_terminal_colors, paint, print_dashboard


DEFAULT_SAMPLE = str(Path(__file__).resolve().parent / "examples" / "sample.pcap")
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packetscope",
        description="Analyze an authorized PCAP/PCAPNG file or summarize an authorized live capture.",
        epilog=(
            "Examples:\n"
            "  python packetscope.py analyze examples/sample.pcap\n"
            "  python packetscope.py analyze capture.pcapng --engine scapy --protocol DNS --format markdown --output report.md\n"
            "  python packetscope.py analyze capture.pcap --start 2025-02-20T10:00:00Z --end 2025-02-20T10:10:00Z\n"
            "  python packetscope.py analyze capture.pcap --endpoint 192.0.2.10 --port 443 --format json --output report.json\n"
            "  python packetscope.py interfaces\n"
            "  python packetscope.py live --interface 1 --duration 60\n"
            "  python packetscope.py record --interface 1 --duration 60 --output lab-session.pcapng\n"
            "  python packetscope.py open lab-session.pcapng\n"
            "  python packetscope.py interactive"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    commands = parser.add_subparsers(dest="command")
    analyze = commands.add_parser("analyze", help="Analyze a PCAP or PCAPNG file")
    analyze.add_argument("capture", help="Input .pcap or .pcapng file")
    analyze.add_argument("--engine", choices=("builtin", "scapy"), default="builtin", help="Offline reader: dependency-free built-in parser (default) or optional Scapy")
    analyze.add_argument("--start", help="Include packets at/after UTC ISO 8601 time or Unix seconds")
    analyze.add_argument("--end", help="Include packets at/before UTC ISO 8601 time or Unix seconds")
    analyze.add_argument("--endpoint", help="Match either endpoint IP (or IP:port; IPv6 with port as [address]:port)")
    analyze.add_argument("--protocol", help="Case-insensitive protocol label substring, e.g. DNS, TCP, TLS, ICMP")
    analyze.add_argument("--port", type=int, help="Match source or destination TCP/UDP port")
    analyze.add_argument("--source", help="Match source IP address")
    analyze.add_argument("--destination", help="Match destination IP address")
    analyze.add_argument("--format", choices=("text", "markdown", "json", "csv"), default="text", help="Report format (default: text)")
    analyze.add_argument("--output", help="Write the report to a file; default prints to the terminal")
    interfaces = commands.add_parser("interfaces", help="List interfaces available to TShark for live capture")
    interfaces.add_argument("--tshark", help="Path to tshark executable if it is not on PATH")
    live = commands.add_parser("live", help="Capture and summarize packets live with TShark")
    live.add_argument("--interface", help="Interface number from 'interfaces', or an interface name")
    live.add_argument("--duration", type=float, help="Stop after this many seconds; default runs until Ctrl+C")
    live.add_argument("--refresh", type=float, default=1.0, help="Seconds between live status updates (default: 1)")
    live.add_argument("--capture-filter", help="Optional TShark/libpcap capture filter, for example 'port 53'")
    live.add_argument("--promiscuous", action="store_true", help="Ask the interface to include other visible local-network frames where supported")
    live.add_argument("--start", help="Include packets at/after UTC ISO 8601 time or Unix seconds")
    live.add_argument("--end", help="Include packets at/before UTC ISO 8601 time or Unix seconds")
    live.add_argument("--endpoint", help="Post-capture filter for either endpoint IP or IP:port")
    live.add_argument("--protocol", help="Post-capture protocol label filter, e.g. DNS, TCP, TLS")
    live.add_argument("--port", type=int, help="Post-capture source or destination TCP/UDP port")
    live.add_argument("--source", help="Post-capture exact source IP address")
    live.add_argument("--destination", help="Post-capture exact destination IP address")
    live.add_argument("--format", choices=("text", "markdown", "json", "csv"), default="text", help="Final report format")
    live.add_argument("--output", help="Save final report to a file")
    live.add_argument("--tshark", help="Path to tshark executable if it is not on PATH")
    live.add_argument("--yes", action="store_true", help="Confirm you are authorized to capture on this interface")
    record = commands.add_parser("record", help="Record a reviewable PCAPNG with Wireshark Dumpcap")
    record.add_argument("--interface", help="Interface number from 'dumpcap -D'")
    record.add_argument("--duration", type=float, help="Stop after this many seconds; default runs until Ctrl+C")
    record.add_argument("--capture-filter", help="Optional TShark/libpcap filter, for example 'port 53'")
    record.add_argument("--output", required=True, help="Output .pcapng file")
    record.add_argument("--promiscuous", action="store_true", help="Ask the adapter to include other visible local-network frames")
    record.add_argument("--tshark", help="TShark executable path, used to locate the Wireshark tool suite")
    record.add_argument("--yes", action="store_true", help="Confirm you are authorized to capture on this interface")
    record.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    open_cmd = commands.add_parser("open", help="Open a capture in Wireshark, or inspect it with TShark")
    open_cmd.add_argument("capture", help="Input .pcap or .pcapng file")
    open_cmd.add_argument("--tshark", help="TShark executable path if it is not on PATH")
    commands.add_parser("interactive", help="Open the guided terminal workflow")
    commands.add_parser("gui", help="Launch the interactive investigation board (GUI)")
    commands.add_parser("board", help="Launch the interactive investigation board (GUI)")
    parser.add_argument("--cli", action="store_true", help="Run in terminal CLI mode instead of launching GUI board")
    return parser


def analyze(capture: str, args: argparse.Namespace) -> int:
    start = parse_time(args.start)
    end = parse_time(args.end)
    if start is not None and end is not None and start > end:
        raise ValueError("--start must be earlier than or equal to --end.")
    if args.port is not None and not 0 <= args.port <= 65535:
        raise ValueError("--port must be between 0 and 65535.")
    if args.output:
        source_path = Path(capture).expanduser().resolve()
        output_path = Path(args.output).expanduser().resolve()
        if source_path == output_path:
            raise ValueError("The report output path must not be the same file as the capture.")
    reader = iter_capture if getattr(args, "engine", "builtin") == "builtin" else iter_capture_scapy
    packet_records = (decode_packet(raw, index) for index, raw in enumerate(reader(capture), start=1))
    selected, filter_meta = filter_packets(
        packet_records,
        start=start,
        end=end,
        endpoint=args.endpoint,
        protocol=args.protocol,
        port=args.port,
        source=args.source,
        destination=args.destination,
    )
    report = summarize(selected, capture, filter_meta)
    report["tool"] = {"name": APP_NAME, "version": VERSION, "authors": list(AUTHORS)}
    report["analysis_engine"] = "Built-in Python parser" if getattr(args, "engine", "builtin") == "builtin" else f"Scapy {scapy_version() or 'reader'}"
    rendered = render_report(report, args.format)
    if args.output:
        output_path = Path(args.output).expanduser()
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise CaptureError(f"Cannot write report to {str(output_path)!r}: {exc}") from exc
        print(paint(f"Report saved: {output_path}", "green"))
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


def _ask(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{paint(label, 'cyan')}{suffix}: ").strip() or default


def _choose_format(default: str = "text") -> str:
    print("\n  Export format: 1 Text  |  2 Markdown  |  3 JSON  |  4 CSV")
    choice = _ask("Choose format", {"text": "1", "markdown": "2", "json": "3", "csv": "4"}.get(default, "1"))
    formats = {"1": "text", "2": "markdown", "3": "json", "4": "csv", "text": "text", "markdown": "markdown", "json": "json", "csv": "csv"}
    if choice.lower() not in formats:
        raise ValueError("Choose 1-4, or type text, markdown, json, or csv.")
    return formats[choice.lower()]


def _filters_flow() -> argparse.Namespace:
    print("\n  Add any filters you need. Leave a prompt blank to skip it.")
    print("  Filters combine with AND. Example project set: protocol DNS + port 53 + an endpoint.")
    start = _ask("Start time UTC (ISO 8601 or Unix seconds)") or None
    end = _ask("End time UTC (ISO 8601 or Unix seconds)") or None
    endpoint = _ask("Endpoint IP or IP:port") or None
    protocol = _ask("Protocol label (DNS, TCP, TLS, QUIC, etc.)") or None
    port_text = _ask("Source or destination TCP/UDP port (one number)")
    try:
        port = int(port_text) if port_text else None
    except ValueError as exc:
        raise ValueError("Port must be a whole number.") from exc
    source = _ask("Exact source IP") or None
    destination = _ask("Exact destination IP") or None
    return argparse.Namespace(start=start, end=end, endpoint=endpoint, protocol=protocol, port=port, source=source, destination=destination)


def _gui_flow() -> int:
    try:
        from packetscope_gui import launch_gui
        launch_gui()
        return 0
    except Exception as exc:
        print(paint(f"\n  Could not launch GUI board: {exc}", "red"))
        return 1


def _saved_capture_flow(capture_default: str = DEFAULT_SAMPLE) -> int:
    print(paint("\n  ANALYZE A SAVED CAPTURE", "yellow"))
    print("  PacketScope reads PCAP and PCAPNG locally. Offline analysis needs no capture privileges.")
    capture = _ask("Capture path", capture_default)
    if scapy_available():
        engine = _ask("Offline reader: 1 built-in Python  |  2 Scapy (optional)", "1")
        if engine not in ("1", "2", "builtin", "scapy"):
            raise ValueError("Choose 1 for built-in or 2 for Scapy.")
        engine = "scapy" if engine in ("2", "scapy") else "builtin"
    else:
        print("  Scapy is not installed in this build; using the built-in reader.")
        engine = "builtin"
    filters = _filters_flow()
    fmt = _choose_format("text")
    default_name = {"text": "packetscope-report.txt", "markdown": "packetscope-report.md", "json": "packetscope-report.json", "csv": "packetscope-report.csv"}[fmt]
    output = _ask("Report file (blank prints dashboard only)", default_name if fmt != "text" else "") or None
    args = argparse.Namespace(**vars(filters), engine=engine, format=fmt, output=output)
    return analyze(capture, args)


def _select_interface(tshark_path: Optional[str]) -> tuple[str, str]:
    tshark = find_tshark(tshark_path)
    interfaces = list_interfaces(tshark)
    print(paint("\n  AVAILABLE TSHARK INTERFACES", "yellow"))
    for number, label in interfaces:
        print(f"  {paint(number, 'cyan')}. {label}")
    choices = {number for number, _ in interfaces}
    while True:
        selected = _ask("Interface number (0 cancels)")
        if selected == "0":
            return "", tshark
        if selected in choices:
            return selected, tshark
        print(paint("  Enter one of the listed numbers.", "red"))


def _live_flow() -> int:
    print(paint("\n  LIVE TSHARK DASHBOARD", "yellow"))
    print("  TShark streams packet metadata into a live dashboard; it does not decrypt payloads.")
    tshark_path = _ask("TShark path (blank uses PATH or Wireshark install)") or None
    interface, _tshark = _select_interface(tshark_path)
    if not interface:
        return 0
    duration_text = _ask("Duration in seconds (blank runs until Ctrl+C)", "60")
    try:
        duration = float(duration_text) if duration_text else None
    except ValueError as exc:
        raise ValueError("Duration must be a number of seconds.") from exc
    print("\n  TShark capture filter examples: port 53  |  tcp port 443  |  port 53 or port 443")
    capture_filter = _ask("Capture filter (leave blank to capture all visible traffic)") or None
    filters = _filters_flow()
    promiscuous = _ask("Request promiscuous mode for other visible LAN frames? [y/N]", "n").lower() in ("y", "yes")
    fmt = _choose_format("text")
    output = _ask("Report file (optional)") or None
    args = argparse.Namespace(
        interface=interface,
        duration=duration,
        refresh=1.0,
        capture_filter=capture_filter,
        promiscuous=promiscuous,
        **vars(filters),
        format=fmt,
        output=output,
        tshark=tshark_path,
        yes=False,
    )
    return run_live(args)


def _record_flow() -> int:
    print(paint("\n  RECORD A WIRESHARK-READY PCAPNG", "yellow"))
    print("  Dumpcap (included with Wireshark) records packets for later review and reproducible analysis.")
    tshark_path = _ask("TShark path (blank uses PATH or Wireshark install)") or None
    dumpcap = find_dumpcap(tshark_path)
    from packetscope_integrations import choose_dumpcap_interface

    interface = choose_dumpcap_interface(dumpcap)
    if not interface:
        return 0
    duration_text = _ask("Duration in seconds (blank runs until Ctrl+C)", "60")
    try:
        duration = float(duration_text) if duration_text else None
    except ValueError as exc:
        raise ValueError("Duration must be a number of seconds.") from exc
    capture_filter = _ask("TShark capture filter (optional, e.g. port 53)") or None
    promiscuous = _ask("Request promiscuous mode for other visible LAN frames? [y/N]", "n").lower() in ("y", "yes")
    from datetime import datetime

    default_path = f"captures/packetscope-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcapng"
    output = _ask("PCAPNG output path", default_path)
    output_path = Path(output).expanduser()
    if output_path.suffix.casefold() != ".pcapng":
        output_path = output_path.with_suffix(".pcapng")
    output = str(output_path)
    result = record_pcapng(interface=interface, duration=duration, output=output, capture_filter=capture_filter, promiscuous=promiscuous, tshark_path=tshark_path)
    saved_path = str(Path(output).expanduser().resolve())
    if result == 0 and Path(saved_path).exists() and _ask("Analyze this saved capture now? [Y/n]", "y").lower() not in ("n", "no"):
        _saved_capture_flow(saved_path)
    if result == 0 and Path(saved_path).exists() and _ask("Open this capture in Wireshark? [y/N]", "n").lower() in ("y", "yes"):
        open_capture_in_wireshark(saved_path, tshark_path)
    return result


def _open_flow() -> int:
    capture = _ask("PCAP/PCAPNG file to open in Wireshark")
    tshark_path = _ask("TShark path (blank uses PATH)") or None
    return open_capture_in_wireshark(capture, tshark_path)


def _tools_screen() -> int:
    print(paint("\n  INTEGRATION STATUS", "yellow"))
    for row in integration_status():
        print("  " + row)
    print("\n  TShark interfaces:")
    try:
        show_interfaces(None)
    except TsharkError as exc:
        print(paint(f"  {exc}", "red"))
    return 0


def _guide_screen() -> int:
    print(paint("\n  PROJECT WORKFLOW", "yellow"))
    print("  1. Analyze an authorized classroom/lab PCAP or PCAPNG file.")
    print("  2. Use at least three filters, such as protocol, endpoint, port, or time range.")
    print("  3. Export text, Markdown, JSON, or CSV and record the filters used.")
    print("  4. Open the same capture in Wireshark and verify representative packets.")
    print("  5. Interpret patterns cautiously. TLS/QUIC/VPN payloads stay encrypted.")
    print("\n  TOOL ROLES")
    print("  Python parser  - dependency-free offline PCAP/PCAPNG analysis")
    print("  Scapy          - optional alternate offline PCAP/PCAPNG reader")
    print("  TShark         - live decoded-field stream and interface discovery")
    print("  Dumpcap        - raw PCAPNG recording for replay/reproducibility")
    print("  Wireshark GUI  - packet-level visual inspection when installed")
    print("\n  Use only captures and interfaces you are authorized to inspect.")
    return 0


def interactive() -> int:
    enable_terminal_colors()
    while True:
        print("\n" + banner())
        print(paint("  CAPTURE  /  ANALYZE  /  FILTER  /  EXPORT", "bold"))
        print("  Choose a workflow (live capture requires Wireshark/TShark):\n")
        options = [
            ("1", "Interactive Board (GUI)", "Visual filters board, inspector & charts"),
            ("2", "Analyze PCAP / PCAPNG", "terminal analysis, built-in or Scapy"),
            ("3", "Live capture dashboard", "TShark, real-time terminal summary"),
            ("4", "Record raw PCAPNG", "Dumpcap, replayable in Wireshark"),
            ("5", "Open a capture in Wireshark", "GUI review with TShark fallback"),
            ("6", "Check tools and interfaces", "Python / Scapy / TShark / Dumpcap"),
            ("7", "Project guide", "forensics rules, evidence, legal limits"),
            ("0", "Exit", ""),
        ]
        for key, label, detail in options:
            print(f"  {paint(key, 'cyan')}  {label:<31} {paint(detail, 'muted')}")
        choice = _ask("Select workflow", "1")
        if choice == "0":
            print(paint("\n  PacketScope closed. Keep your captures authorized and reports reproducible.\n", "muted"))
            return 0
        actions = {"1": _gui_flow, "2": _saved_capture_flow, "3": _live_flow, "4": _record_flow, "5": _open_flow, "6": _tools_screen, "7": _guide_screen}
        action = actions.get(choice)
        if not action:
            print(paint("  Choose a number from the menu.", "red"))
            continue
        try:
            action()
        except (CaptureError, IntegrationError, TsharkError, ValueError, OSError) as exc:
            print(paint(f"\n  PacketScope: {exc}", "red"))
        if choice != "2":
            input("\n  Press Enter to return to the dashboard...")


def main(argv: list[str] | None = None) -> int:
    enable_terminal_colors()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in ("gui", "board"):
        return _gui_flow()
    if args.command in (None, "interactive"):
        if not getattr(args, "cli", False) and args.command != "interactive":
            try:
                from packetscope_gui import launch_gui
                launch_gui()
                return 0
            except Exception:
                pass  # Fall back to interactive terminal if GUI cannot initialize
        try:
            return interactive()
        except (CaptureError, ValueError, OSError) as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
        except (EOFError, KeyboardInterrupt):
            print("\nPacketScope: cancelled.", file=sys.stderr)
            return 130
    if args.command == "analyze":
        try:
            return analyze(args.capture, args)
        except (CaptureError, ValueError, OSError) as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
    if args.command == "interfaces":
        try:
            return show_interfaces(args.tshark)
        except TsharkError as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
    if args.command == "record":
        try:
            return record_pcapng(interface=args.interface, duration=args.duration, output=args.output, capture_filter=args.capture_filter, promiscuous=args.promiscuous, tshark_path=args.tshark, yes=args.yes, force=args.force)
        except (IntegrationError, ValueError, OSError) as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
    if args.command == "open":
        try:
            return open_capture_in_wireshark(args.capture, args.tshark)
        except (IntegrationError, OSError) as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
    if args.command == "live":
        try:
            return run_live(args)
        except (TsharkError, ValueError, OSError) as exc:
            print(f"PacketScope: {exc}", file=sys.stderr)
            return 2
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
