"""Optional Wireshark GUI and Dumpcap capture integrations."""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
from pathlib import Path
from typing import Optional

from packetscope_live import TsharkError, find_tshark, list_interfaces
from packetscope_ui import paint
from packetscope_scapy import scapy_version


class IntegrationError(Exception):
    """Raised when an optional Wireshark component cannot be used."""


def _sibling_tool(tool_name: str, tshark_path: Optional[str] = None) -> Optional[str]:
    names = (tool_name, tool_name + ".exe") if os.name == "nt" else (tool_name,)
    if tshark_path:
        folder = Path(tshark_path).expanduser().parent
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return str(candidate)
    for name in names:
        located = shutil.which(name)
        if located:
            return located
    if os.name == "nt":
        roots = (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"))
        for root in roots:
            if root:
                for name in names:
                    candidate = Path(root) / "Wireshark" / name
                    if candidate.is_file():
                        return str(candidate)
    return None


def find_dumpcap(tshark_path: Optional[str] = None) -> str:
    if tshark_path:
        try:
            tshark = find_tshark(tshark_path)
        except TsharkError:
            tshark = None
    else:
        try:
            tshark = find_tshark()
        except TsharkError:
            tshark = None
    located = _sibling_tool("dumpcap", tshark)
    if located:
        return located
    raise IntegrationError("Dumpcap was not found. Install Wireshark/TShark, then ensure dumpcap is on PATH or beside tshark.")


def find_wireshark(tshark_path: Optional[str] = None) -> Optional[str]:
    if tshark_path:
        try:
            tshark = find_tshark(tshark_path)
        except TsharkError:
            tshark = None
    else:
        try:
            tshark = find_tshark()
        except TsharkError:
            tshark = None
    located = _sibling_tool("wireshark", tshark)
    if located:
        return located
    if sys.platform == "darwin":
        app = Path("/Applications/Wireshark.app/Contents/MacOS/Wireshark")
        if app.is_file():
            return str(app)
    return None


def _dumpcap_interfaces(dumpcap: str) -> list[tuple[str, str]]:
    try:
        result = subprocess.run([dumpcap, "-D"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, creationflags=_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IntegrationError(f"Could not list capture interfaces with Dumpcap: {exc}") from exc
    if result.returncode:
        raise IntegrationError((result.stderr or result.stdout).strip() or "Dumpcap could not list capture interfaces.")
    found = []
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if match:
            found.append((match.group(1), match.group(2)))
    if not found:
        raise IntegrationError("Dumpcap found no capture interfaces.")
    return found


def choose_dumpcap_interface(dumpcap: str) -> str:
    interfaces = _dumpcap_interfaces(dumpcap)
    print(paint("\n  AVAILABLE WIRESHARK CAPTURE INTERFACES", "yellow"))
    for number, label in interfaces:
        print(f"  {paint(number, 'cyan')}. {label}")
    choices = {number for number, _ in interfaces}
    while True:
        selected = input("  Interface number (0 cancels): ").strip()
        if selected == "0":
            return ""
        if selected in choices:
            return selected
        print(paint("  Enter one of the listed numbers.", "red"))


def record_pcapng(
    *,
    interface: Optional[str],
    duration: Optional[float],
    output: str,
    capture_filter: Optional[str] = None,
    promiscuous: bool = False,
    tshark_path: Optional[str] = None,
    yes: bool = False,
    force: bool = False,
) -> int:
    """Record a reviewable PCAPNG using Wireshark's Dumpcap capture engine."""
    if duration is not None and (not math.isfinite(duration) or duration <= 0):
        raise ValueError("Capture duration must be a finite number greater than zero seconds.")
    dumpcap = find_dumpcap(tshark_path)
    if interface is None:
        interface = choose_dumpcap_interface(dumpcap)
        if not interface:
            print("Capture cancelled.")
            return 0
    available = {number for number, _ in _dumpcap_interfaces(dumpcap)}
    if interface not in available:
        raise IntegrationError(f"Interface {interface!r} was not listed by Dumpcap. Run the interface list and select a listed number.")
    out_path = Path(output).expanduser().resolve()
    if out_path.suffix.casefold() != ".pcapng":
        out_path = out_path.with_suffix(".pcapng")
    if out_path.exists() and not force:
        if not sys.stdin.isatty() or input(f"Output already exists: {out_path}\nOverwrite it? [y/N]: ").strip().lower() not in ("y", "yes"):
            raise IntegrationError("Capture was not started because the output file already exists.")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not yes:
        print("Capture only an interface and network where you have permission.")
        if input(f"Record a raw capture from interface {interface!r} to {out_path}? Type YES to continue: ").strip() != "YES":
            print("Capture cancelled.")
            return 130

    if out_path.exists():
        out_path.unlink()

    command = [dumpcap, "-q", "-i", interface, "-w", str(out_path)]
    if duration is not None:
        command.extend(("-a", f"duration:{duration:g}"))
    if capture_filter:
        command.extend(("-f", capture_filter))
    if not promiscuous:
        command.append("-p")
    try:
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", creationflags=_NO_WINDOW)
    except OSError as exc:
        raise IntegrationError(f"Could not start Dumpcap: {exc}") from exc

    started = time.monotonic()
    print(paint("\n  [REC] RECORDING PCAPNG", "red"))
    try:
        while process.poll() is None:
            elapsed = time.monotonic() - started
            if duration is None:
                status = f"  Interface {interface}  |  {elapsed:6.1f}s elapsed  |  Ctrl+C stops and saves"
            else:
                remaining = max(0.0, duration - elapsed)
                status = f"  Interface {interface}  |  {elapsed:6.1f}s elapsed  |  {remaining:6.1f}s remaining  |  {out_path.name}"
            sys.stdout.write("\r" + paint(status[:150].ljust(150), "cyan"))
            sys.stdout.flush()
            if duration is None:
                time.sleep(0.5)
            else:
                time.sleep(min(0.5, max(0.05, duration - elapsed)))
    except KeyboardInterrupt:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        print("\nCapture stopped by user; finalizing the PCAPNG file.")
    finally:
        sys.stdout.write("\n")
        sys.stdout.flush()
    stderr = process.stderr.read() if process.stderr else ""
    return_code = process.wait()
    if return_code:
        details = stderr.strip()
        raise IntegrationError(details or f"Dumpcap stopped with exit code {return_code}. Check capture permissions and the interface.")
    if not out_path.is_file():
        raise IntegrationError("Dumpcap stopped without creating a capture file.")
    size = out_path.stat().st_size
    print(paint("  CAPTURE SAVED", "green"))
    print(f"  File: {out_path}\n  Size: {size:,} bytes\n  Format: PCAPNG (opens directly in Wireshark and PacketScope)")
    return 0


def open_capture_in_wireshark(capture: str, tshark_path: Optional[str] = None) -> int:
    path = Path(capture).expanduser().resolve()
    if not path.is_file():
        raise IntegrationError(f"Capture file not found: {path}")
    wireshark = find_wireshark(tshark_path)
    if wireshark:
        try:
            subprocess.Popen([wireshark, str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise IntegrationError(f"Could not open Wireshark: {exc}") from exc
        print(paint(f"Opened in Wireshark: {path}", "green"))
        return 0
    try:
        tshark = find_tshark(tshark_path)
    except TsharkError as exc:
        raise IntegrationError("Wireshark GUI and TShark were not found. Install Wireshark/TShark to inspect this capture.") from exc
    print(paint("Wireshark GUI was not found; showing a TShark protocol hierarchy instead.", "yellow"))
    with tempfile.TemporaryDirectory(prefix="packetscope-wireshark-") as config_dir:
        env = os.environ.copy()
        env["WIRESHARK_CONFIG_DIR"] = config_dir
        result = subprocess.run([tshark, "-r", str(path), "-q", "-z", "io,phs"], text=True, encoding="utf-8", errors="replace", env=env)
    if result.returncode:
        raise IntegrationError("TShark could not read the selected capture.")
    return 0


def integration_status() -> list[str]:
    rows = [f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}: ready"]
    try:
        tshark = find_tshark()
        version = subprocess.run([tshark, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, creationflags=_NO_WINDOW)
        first_line = next(iter((version.stdout or version.stderr).splitlines()), "TShark version unavailable")
        rows.append(f"TShark: {first_line} [{tshark}]")
        try:
            interfaces = list_interfaces(tshark)
            rows.append(f"TShark capture interfaces: {len(interfaces)} available")
        except TsharkError as exc:
            rows.append(f"TShark interfaces: unavailable ({exc})")
    except (TsharkError, OSError, subprocess.TimeoutExpired) as exc:
        tshark = None
        rows.append(f"TShark: not available ({exc})")
    dumpcap = _sibling_tool("dumpcap", tshark)
    rows.append(f"Dumpcap PCAPNG recorder: {dumpcap or 'not found (install Wireshark)'}")
    if dumpcap:
        try:
            rows.append(f"Dumpcap capture interfaces: {len(_dumpcap_interfaces(dumpcap))} available")
        except IntegrationError as exc:
            rows.append(f"Dumpcap interfaces: unavailable ({exc})")
    wireshark = find_wireshark(tshark)
    rows.append(f"Wireshark GUI: {wireshark or 'not found (optional; TShark still works)'}")
    version = scapy_version()
    rows.append(f"Scapy offline reader: {('Scapy ' + version + ' ready') if version else 'not installed (optional; install requirements-scapy.txt)'}")
    return rows
