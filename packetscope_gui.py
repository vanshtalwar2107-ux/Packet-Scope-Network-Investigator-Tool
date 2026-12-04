"""PacketScope — Network Traffic Investigation Console.

Made by Vansh Talwar & Aditi Ranjan
"""

from __future__ import annotations

import csv
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Optional

# Enable Windows High-DPI scaling and distinct taskbar AppUserModelID
if sys.platform == "win32":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("PacketScope.NetworkInvestigation.2")
    except Exception:
        pass

from packetscope_core import (
    Packet, decode_packet, filter_packets,
    iter_capture, parse_time, render_report, summarize,
)
from packetscope_meta import APP_NAME, AUTHORS, AUTHOR_LINE
from packetscope_scapy import iter_capture_scapy, scapy_available, scapy_version

try:
    from packetscope_integrations import (
        find_dumpcap, open_capture_in_wireshark, record_pcapng, integration_status,
    )
    from packetscope_live import (
        FIELDS, find_tshark, list_interfaces,
        packet_from_tshark_row, _tshark_env,
    )
    HAS_INTEGRATIONS = True
except Exception:
    HAS_INTEGRATIONS = False

# ── Balanced Shaded Palettes (Zero Blue — Soft Graphite & Warm Paper) ──────
THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "BG":          "#1c1d21",  # Balanced soft graphite (not pitch black)
        "SIDEBAR_BG":  "#22242a",  # Shaded charcoal sidebar
        "SURFACE":     "#25272e",  # Workspace surface
        "PANEL_BG":    "#282a32",  # Header / toolbar
        "CARD_BG":     "#2d3039",  # Clearly elevated shaded cards
        "ELEV":        "#383c47",  # Buttons / inputs
        "ELEV_HI":     "#454a57",  # Hover fill
        "BORDER":      "#3d414d",  # Crisp subtle border
        "BORDER_HI":   "#5a6070",  # Focused border

        "PRIMARY":     "#f4f4f5",  # Soft alabaster CTA
        "PRIMARY_FG":  "#18191d",  # Dark charcoal text on CTA
        "PRIMARY_HOV": "#e2e2e6",
        "ACCENT":      "#f4f4f5",
        "ACCENT_SOFT": "#393d48",  # Shaded active nav item

        "EMERALD":     "#10b981",  # Apply / OK / HTTP
        "EMERALD_BG":  "#1b332c",
        "EMERALD_TXT": "#6ee7b7",
        "AMBER":       "#f59e0b",  # Warnings / Cues / ARP / QUIC
        "AMBER_BG":    "#382e1d",
        "AMBER_TXT":   "#fcd34d",
        "CRIMSON":     "#ef4444",  # Live REC / Stop / RST
        "CRIMSON_HOV": "#dc2626",
        "CRIMSON_BG":  "#3b2226",
        "CRIMSON_TXT": "#fca5a5",
        "VIOLET":      "#a78bfa",  # TLS / DHCP
        "TEAL":        "#2dd4bf",  # DNS / NTP
        "ORANGE":      "#fb923c",  # SYN
        "ROSE":        "#f472b6",  # SSH

        "TEXT":        "#f3f4f6",  # Soft crisp white
        "TEXT_MUTED":  "#b5b9c4",  # Readable silver-gray
        "TEXT_DIM":    "#8b909e",  # Muted labels
        "ROW_BASE":    "#23252c",
        "ROW_ALT":     "#282b33",
        "ROW_SEL_BG":  "#464b59",  # Smooth shaded selection
        "ROW_SEL_FG":  "#ffffff",
        "SPARK_FILL":  "#393d48",
        "SPARK_LINE":  "#f3f4f6",
    },
    "light": {
        "BG":          "#eceef1",  # Warm shaded stone canvas
        "SIDEBAR_BG":  "#f5f6f8",  # Soft light rail
        "SURFACE":     "#f8f9fa",  # Clean surface
        "PANEL_BG":    "#ffffff",  # Crisp white header
        "CARD_BG":     "#ffffff",  # Elevated white cards
        "ELEV":        "#e4e6eb",  # Shaded neutral buttons
        "ELEV_HI":     "#d5d8e0",  # Hover fill
        "BORDER":      "#d5d8e0",  # Clean hairline border
        "BORDER_HI":   "#9ca3af",  # Focused border

        "PRIMARY":     "#22242a",  # Graphite CTA
        "PRIMARY_FG":  "#ffffff",
        "PRIMARY_HOV": "#353841",
        "ACCENT":      "#22242a",
        "ACCENT_SOFT": "#e4e6eb",

        "EMERALD":     "#059669",
        "EMERALD_BG":  "#e6f6ef",
        "EMERALD_TXT": "#047857",
        "AMBER":       "#d97706",
        "AMBER_BG":    "#fef5e4",
        "AMBER_TXT":   "#b45309",
        "CRIMSON":     "#dc2626",
        "CRIMSON_HOV": "#b91c1c",
        "CRIMSON_BG":  "#fdecec",
        "CRIMSON_TXT": "#b91c1c",
        "VIOLET":      "#7c3aed",
        "TEAL":        "#0d9488",
        "ORANGE":      "#ea580c",
        "ROSE":        "#db2777",

        "TEXT":        "#18191d",
        "TEXT_MUTED":  "#525661",
        "TEXT_DIM":    "#767b87",
        "ROW_BASE":    "#ffffff",
        "ROW_ALT":     "#f6f7f9",
        "ROW_SEL_BG":  "#2d3039",
        "ROW_SEL_FG":  "#ffffff",
        "SPARK_FILL":  "#dde0e6",
        "SPARK_LINE":  "#22242a",
    },
}

PROTO_STYLE_DARK = {
    "DNS":        {"bg": "#1f3030", "fg": "#7ee8dc", "dot": "#2dd4bf"},
    "mDNS/LLMNR": {"bg": "#1f3030", "fg": "#7ee8dc", "dot": "#2dd4bf"},
    "HTTP":       {"bg": "#1e332a", "fg": "#7ee8b7", "dot": "#10b981"},
    "HTTP/2":     {"bg": "#1e332a", "fg": "#7ee8b7", "dot": "#10b981"},
    "TLS":        {"bg": "#2c263d", "fg": "#d2c4fc", "dot": "#a78bfa"},
    "QUIC":       {"bg": "#362d1e", "fg": "#fcd977", "dot": "#f59e0b"},
    "SSH":        {"bg": "#382432", "fg": "#f9b4d8", "dot": "#f472b6"},
    "TCP":        {"bg": "#262830", "fg": "#e5e7eb", "dot": "#a1a7b5"},
    "TCP_SYN":    {"bg": "#36291e", "fg": "#fdc48c", "dot": "#fb923c"},
    "TCP_RST":    {"bg": "#3a2327", "fg": "#fcaeae", "dot": "#ef4444"},
    "UDP":        {"bg": "#282b33", "fg": "#d6d9e0", "dot": "#8b909e"},
    "ICMP":       {"bg": "#3a2327", "fg": "#fdaeb8", "dot": "#f43f5e"},
    "ICMPv6":     {"bg": "#3a2327", "fg": "#fdaeb8", "dot": "#f43f5e"},
    "ARP":        {"bg": "#362f1e", "fg": "#fde89a", "dot": "#eab308"},
    "DHCP":       {"bg": "#2c263d", "fg": "#e2d8fe", "dot": "#c084fc"},
    "NTP":        {"bg": "#1f3030", "fg": "#a7f3eb", "dot": "#2dd4bf"},
}

PROTO_STYLE_LIGHT = {
    "DNS":        {"bg": "#f0fdfa", "fg": "#0f766e", "dot": "#0d9488"},
    "mDNS/LLMNR": {"bg": "#f0fdfa", "fg": "#0f766e", "dot": "#0d9488"},
    "HTTP":       {"bg": "#ecfdf5", "fg": "#047857", "dot": "#059669"},
    "HTTP/2":     {"bg": "#ecfdf5", "fg": "#047857", "dot": "#059669"},
    "TLS":        {"bg": "#f5f3ff", "fg": "#6d28d9", "dot": "#7c3aed"},
    "QUIC":       {"bg": "#fffbeb", "fg": "#b45309", "dot": "#d97706"},
    "SSH":        {"bg": "#fdf2f8", "fg": "#be185d", "dot": "#db2777"},
    "TCP":        {"bg": "#ffffff", "fg": "#18191d", "dot": "#525661"},
    "TCP_SYN":    {"bg": "#fff7ed", "fg": "#c2410c", "dot": "#ea580c"},
    "TCP_RST":    {"bg": "#fef2f2", "fg": "#b91c1c", "dot": "#dc2626"},
    "UDP":        {"bg": "#f8f9fa", "fg": "#2d3039", "dot": "#767b87"},
    "ICMP":       {"bg": "#fff1f2", "fg": "#be123c", "dot": "#e11d48"},
    "ICMPv6":     {"bg": "#fff1f2", "fg": "#be123c", "dot": "#e11d48"},
    "ARP":        {"bg": "#fefce8", "fg": "#a16207", "dot": "#ca8a04"},
    "DHCP":       {"bg": "#faf5ff", "fg": "#7e22ce", "dot": "#9333ea"},
    "NTP":        {"bg": "#f0fdfa", "fg": "#0f766e", "dot": "#0d9488"},
}

UI_FONT   = "Segoe UI" if sys.platform == "win32" else ("SF Pro Display" if sys.platform == "darwin" else "DejaVu Sans")
MONO_FONT = "Cascadia Code" if sys.platform == "win32" else ("Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono")

PRESET_SPECS: list[tuple[str, dict[str, str]]] = [
    ("All packets — clear filters", {}),
    ("Forensic demo — DNS · port 53 · host", {
        "quick": "protocol:DNS port:53 endpoint:198.51.100.53",
        "protocol": "DNS", "port": "53", "endpoint": "198.51.100.53",
    }),
    ("DNS queries & answers — port 53", {"quick": "DNS port 53", "protocol": "DNS", "port": "53"}),
    ("Web traffic — HTTP / HTTPS (80–443)", {"quick": "HTTP", "protocol": "HTTP", "port_from": "80", "port_to": "443"}),
    ("Encrypted channels — TLS", {"quick": "TLS", "protocol": "TLS"}),
    ("TCP handshakes — SYN only", {"quick": "SYN", "flag": "SYN"}),
    ("Resets & drops — RST", {"quick": "RST", "flag": "RST"}),
    ("ARP — address resolution", {"quick": "ARP", "protocol": "ARP"}),
    ("Large packets — over 1500 B", {"quick": "", "min_size": "1501"}),
    ("Small frames — under 100 B", {"quick": "", "max_size": "100"}),
]
PRESET_LABELS = [label for label, _ in PRESET_SPECS]


# ── Helpers ────────────────────────────────────────────────────────────────

def _set_windows_titlebar_mode(window: tk.Misc, dark: bool) -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        value = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):
            res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)
            )
            if res == 0:
                break
    except Exception:
        pass


def find_asset(filename: str) -> Optional[str]:
    """Locate a bundled icon/asset file in PyInstaller _MEIPASS, exe folder, or workspace."""
    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "assets" / filename)
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).parent / "assets" / filename)
    here = Path(__file__).resolve().parent
    candidates.extend([
        here / "assets" / filename,
        here / filename,
        Path.cwd() / "assets" / filename,
        Path.cwd() / filename,
    ])
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def find_sample_pcap() -> Optional[str]:
    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "examples" / "sample.pcap")
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).parent / "examples" / "sample.pcap")
        candidates.append(Path(sys.executable).parent / "sample.pcap")
    candidates.append(Path(__file__).resolve().parent / "examples" / "sample.pcap")
    candidates.append(Path.cwd() / "examples" / "sample.pcap")
    candidates.append(Path.cwd() / "sample.pcap")
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def get_active_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return None


def detect_best_interface(interfaces: list[tuple[str, str]]) -> int:
    if not interfaces:
        return 0
    local_ip = get_active_local_ip()
    active_alias = ""
    if local_ip and sys.platform == "win32":
        try:
            ps_cmd = (
                f"Get-NetIPAddress -AddressFamily IPv4 -IPAddress {local_ip} "
                "| Select-Object -ExpandProperty InterfaceAlias"
            )
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                text=True, timeout=1.5, creationflags=_NO_WINDOW
            ).strip()
            if out:
                active_alias = out.lower()
        except Exception:
            pass
    if active_alias:
        for idx, (_, name) in enumerate(interfaces):
            if active_alias in name.lower():
                return idx
    for prio in ("wi-fi", "wireless", "ethernet", "local area connection"):
        for idx, (_, name) in enumerate(interfaces):
            n_low = name.lower()
            if prio in n_low and not any(k in n_low for k in ("virtual", "vmware", "loopback")):
                return idx
    return 0


def format_interface_label(num: str, raw_name: str, is_best: bool = False) -> str:
    """Put the human-readable adapter name FIRST so it is completely readable."""
    star = "★ " if is_best else ""
    m = re.search(r"\((.+?)\)\s*$", raw_name)
    if m:
        friendly = m.group(1).strip()
        dev = raw_name[:m.start()].strip()
        short_dev = dev.split("\\")[-1] if "\\" in dev else dev
        if short_dev.startswith("NPF_"):
            short_dev = short_dev[:16] + "…" if len(short_dev) > 17 else short_dev
        return f"{star}[{num}] {friendly}  ({short_dev})"
    return f"{star}[{num}] {raw_name}"


def extract_iface_num(label: str) -> str:
    m = re.search(r"\[(\d+)\]", label)
    if m:
        return m.group(1)
    m2 = re.match(r"^\s*(\d+)\.", label)
    return m2.group(1) if m2 else ""


def parse_filter_query(query: str) -> dict[str, Any]:
    q = query.strip()
    res: dict[str, Any] = {
        "protocol": None, "endpoint": None, "source": None,
        "destination": None, "port": None, "flags": set(),
        "is_valid": True,
    }
    if not q:
        return res
    q_norm = re.sub(r"\s*==+\s*", "=", q)
    q_norm = re.sub(r"\s*=\s*", "=", q_norm)
    q_norm = re.sub(r"\s*:\s*", ":", q_norm)
    tokens = [t.strip() for t in re.split(r"[,;\s]+|(?:\s+and\s+)", q_norm, flags=re.IGNORECASE) if t.strip() and t.lower() != "and"]

    i = 0
    while i < len(tokens):
        token = tokens[i]
        low = token.lower()
        if low in ("port", "p") and i + 1 < len(tokens) and tokens[i + 1].isdigit():
            res["port"] = int(tokens[i + 1]); i += 2; continue
        if low in ("proto", "protocol") and i + 1 < len(tokens):
            res["protocol"] = tokens[i + 1].upper(); i += 2; continue
        if low in ("src", "source") and i + 1 < len(tokens):
            res["source"] = tokens[i + 1]; i += 2; continue
        if low in ("dst", "dest", "destination") and i + 1 < len(tokens):
            res["destination"] = tokens[i + 1]; i += 2; continue
        if low in ("host", "endpoint", "ip") and i + 1 < len(tokens):
            res["endpoint"] = tokens[i + 1]; i += 2; continue

        if "=" in token or ":" in token:
            sep = "=" if "=" in token else ":"
            k, v = token.split(sep, 1)
            k, v = k.lower().strip(), v.strip(" \"'")
            if k in ("ip.src", "src", "source"):
                res["source"] = v
            elif k in ("ip.dst", "dst", "dest", "destination"):
                res["destination"] = v
            elif k in ("ip.addr", "ip", "host", "endpoint"):
                res["endpoint"] = v
            elif k in ("tcp.port", "udp.port", "port", "p"):
                if v.isdigit() and 0 <= int(v) <= 65535:
                    res["port"] = int(v)
                else:
                    res["is_valid"] = False
            elif k in ("proto", "protocol"):
                res["protocol"] = v.upper()
            elif "tcp.flags" in k or k in ("flag", "flags"):
                res["flags"].add(v.upper())
            else:
                res["is_valid"] = False
            i += 1; continue

        if token.isdigit() and 0 <= int(token) <= 65535:
            res["port"] = int(token); i += 1; continue
        if "/" in token or (token.count(".") == 3 and any(c.isdigit() for c in token)):
            res["endpoint"] = token; i += 1; continue
        if token.upper() in ("SYN", "ACK", "FIN", "RST", "PSH", "URG"):
            res["flags"].add(token.upper()); i += 1; continue

        proto_map = {
            "DNS": "DNS", "HTTP": "HTTP", "HTTPS": "TLS", "TLS": "TLS",
            "SSL": "TLS", "TCP": "TCP", "UDP": "UDP", "ICMP": "ICMP",
            "ICMPV6": "ICMPv6", "ARP": "ARP", "SSH": "SSH", "DHCP": "DHCP",
            "NTP": "NTP", "QUIC": "QUIC",
        }
        res["protocol"] = proto_map.get(token.upper(), token)
        i += 1
    return res


def _human_bytes(value: int | float) -> str:
    size = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} TiB"


def _iso(timestamp: Optional[float]) -> str:
    if timestamp is None:
        return "—"
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except (OverflowError, OSError, ValueError):
        return "—"


def _table_time(timestamp: Optional[float]) -> str:
    iso = _iso(timestamp)
    if not iso or iso == "—":
        return "—"
    match = re.search(r"(\d{2}:\d{2}:\d{2}\.\d{3})", iso)
    return match.group(1) if match else iso


def _format_hexdump(data: bytes, max_bytes: int = 512) -> str:
    if not data:
        return "(no raw packet bytes available for this frame)"
    view = data[:max_bytes]
    lines = []
    for offset in range(0, len(view), 16):
        chunk = view[offset : offset + 16]
        hex_parts = [f"{b:02x}" for b in chunk]
        hex_str = (" ".join(hex_parts[:8]) + "  " + " ".join(hex_parts[8:])) if len(hex_parts) > 8 else " ".join(hex_parts)
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}   {hex_str:<49}  |{ascii_str}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes not shown; total {len(data)} bytes)")
    return "\n".join(lines)


# ── Main Application ──────────────────────────────────────────────────────

class PacketScopeApp:
    """PacketScope Network Traffic Investigation Console."""

    def __init__(self, root: tk.Tk, theme_name: str = "dark"):
        self.root = root
        self.theme_name = theme_name
        self.C = THEMES[self.theme_name]
        self.P = PROTO_STYLE_DARK if self.theme_name == "dark" else PROTO_STYLE_LIGHT

        self.root.title(f"{APP_NAME} — Network Traffic Investigation Console")
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        win_w = min(1500, max(1140, screen_w - 60))
        win_h = min(920, max(700, screen_h - 90))
        x = max(0, (screen_w - win_w) // 2)
        y = max(0, (screen_h - win_h) // 2 - 15)
        self.root.geometry(f"{win_w}x{win_h}+{x}+{y}")
        self.root.minsize(1060, 660)
        self.root.configure(bg=self.C["BG"])
        self._app_icon_img: Optional[tk.PhotoImage] = None
        self._sidebar_icon_img: Optional[tk.PhotoImage] = None
        self._apply_window_icon(self.root)
        _set_windows_titlebar_mode(self.root, self.theme_name == "dark")

        self.mono_font = MONO_FONT
        try:
            import tkinter.font as tkfont
            fams = set(tkfont.families())
            for cand in ("Cascadia Code", "JetBrains Mono", "Consolas", "Menlo", "DejaVu Sans Mono", "Courier New"):
                if cand in fams:
                    self.mono_font = cand
                    break
        except Exception:
            pass

        # State
        self.capture_path: Optional[str] = None
        self.live_saved_pcapng: Optional[str] = None  # Backing PCAPNG for live captures -> Wireshark
        self.all_packets: list[Packet] = []
        self.filtered_packets: list[Packet] = []
        self.report: Optional[dict[str, Any]] = None
        self.filter_meta: Optional[dict[str, Any]] = None
        self.engine = tk.StringVar(value="builtin")
        self.filter_drawer_open = False
        self.current_page = "packets"
        self.report_fmt_var = tk.StringVar(value="markdown")
        self._chip_widgets: dict[str, tk.Button] = {}
        self._nav_buttons: dict[str, tuple[tk.Frame, tk.Frame, tk.Label, tk.Label]] = {}
        self._pages: dict[str, tk.Frame] = {}
        self._pulse_phase = 0

        # Live capture state
        self.live_process: Optional[subprocess.Popen] = None
        self.dumpcap_process: Optional[subprocess.Popen] = None
        self.live_thread: Optional[threading.Thread] = None
        self.is_live = False
        self.live_start_time = 0.0
        self.live_duration_limit: Optional[float] = None
        self.capture_dur_var = tk.StringVar(value="∞")
        self.live_queue: queue.Queue[Packet] = queue.Queue(maxsize=20000)
        self.live_interfaces_cache: list[tuple[str, str]] = []
        self.live_iface_options: list[str] = []
        self.selected_iface_num = tk.StringVar()
        self.selected_iface_label = tk.StringVar(value="Scanning network adapters…")

        # Filter inputs
        self.quick_filter_var = tk.StringVar()
        self.preset_var = tk.StringVar(value=PRESET_LABELS[0])
        self.filt_start = tk.StringVar()
        self.filt_end = tk.StringVar()
        self.filt_src_ip = tk.StringVar()
        self.filt_dst_ip = tk.StringVar()
        self.filt_endpoint = tk.StringVar()
        self.filt_protocol = tk.StringVar()
        self.filt_port = tk.StringVar()
        self.filt_src_port = tk.StringVar()
        self.filt_dst_port = tk.StringVar()
        self.filt_port_range_from = tk.StringVar()
        self.filt_port_range_to = tk.StringVar()
        self.filt_min_size = tk.StringVar()
        self.filt_max_size = tk.StringVar()
        self.filt_invert = tk.BooleanVar(value=False)
        self.tcp_flags = {f: tk.BooleanVar(value=False) for f in ("SYN", "ACK", "FIN", "RST", "PSH", "URG")}
        self.proto_checks = {
            p: tk.BooleanVar(value=False)
            for p in ("DNS", "HTTP", "TLS", "TCP", "UDP", "ICMP", "ARP", "SSH", "DHCP", "QUIC")
        }
        self.ep_search_var = tk.StringVar()

        self._build_entire_ui()
        self.root.after(50, self._poll_live_queue)
        self.root.after(450, self._animate_pulse)
        self._init_interfaces()
        self.root.after(120, self._auto_load_default)
        self.root.after(300, self._init_sash)

    def _toggle_theme(self):
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self.C = THEMES[self.theme_name]
        self.P = PROTO_STYLE_DARK if self.theme_name == "dark" else PROTO_STYLE_LIGHT
        self.root.configure(bg=self.C["BG"])
        _set_windows_titlebar_mode(self.root, self.theme_name == "dark")
        saved_page = self.current_page
        for w in self.root.winfo_children():
            w.destroy()
        self._chip_widgets.clear()
        self._nav_buttons.clear()
        self._pages.clear()
        self._build_entire_ui()
        if self.live_iface_options:
            self.iface_combo.configure(values=self.live_iface_options)
            self.root.after(20, lambda: self.iface_combo.selection_clear())
        if self.report:
            self._populate_packet_table(self.filtered_packets, is_filtered=bool((self.filter_meta or {}).get("filters")))
            self._update_match_banner(self.filtered_packets, len(self.all_packets), self.filter_meta or {})
            self._update_sidebar_summary(self.filtered_packets)
            self._update_dashboard_view(self.report)
            self._update_endpoints_view(self.report)
            self._update_report_preview(self.report)
        self._switch_page(saved_page)
        self.root.after(120, self._init_sash)

    def _build_entire_ui(self):
        self._init_styles()
        self._build_menus()
        self._build_shell()

    # ── Styling ────────────────────────────────────────────────────────

    def _init_styles(self):
        C = self.C
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(".", background=C["BG"], foreground=C["TEXT"], fieldbackground=C["SURFACE"],
                        borderwidth=0, focuscolor=C["BORDER_HI"])
        style.configure("TFrame", background=C["BG"])
        style.configure("TCombobox", fieldbackground=C["SURFACE"], background=C["ELEV"], foreground=C["TEXT"],
                        arrowcolor=C["TEXT_MUTED"], padding=(10, 6), bordercolor=C["BORDER"],
                        lightcolor=C["BORDER"], darkcolor=C["BORDER"], font=(UI_FONT, 9),
                        selectbackground=C["SURFACE"], selectforeground=C["TEXT"])
        style.map("TCombobox",
                  fieldbackground=[("readonly", C["SURFACE"]), ("disabled", C["PANEL_BG"])],
                  foreground=[("readonly", C["TEXT"]), ("disabled", C["TEXT_DIM"])],
                  selectbackground=[("readonly", C["SURFACE"])],
                  selectforeground=[("readonly", C["TEXT"])],
                  background=[("active", C["ELEV_HI"])],
                  bordercolor=[("focus", C["BORDER_HI"])], arrowcolor=[("active", C["TEXT"])])

        self.root.option_add("*TCombobox*Listbox.background", C["CARD_BG"])
        self.root.option_add("*TCombobox*Listbox.foreground", C["TEXT"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", C["PRIMARY"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", C["PRIMARY_FG"])
        self.root.option_add("*TCombobox*Listbox.font", f"{{{UI_FONT}}} 9")

        style.configure("Treeview", background=C["ROW_BASE"], foreground=C["TEXT"], fieldbackground=C["ROW_BASE"],
                        font=(self.mono_font, 9), rowheight=29, borderwidth=0, relief="flat")
        style.configure("Treeview.Heading", background=C["PANEL_BG"], foreground=C["TEXT_MUTED"],
                        font=(UI_FONT, 8, "bold"), borderwidth=0, relief="flat", padding=(8, 8))
        style.map("Treeview",
                  background=[("selected", C["ROW_SEL_BG"])],
                  foreground=[("selected", C["ROW_SEL_FG"])])
        style.map("Treeview.Heading",
                  background=[("active", C["ELEV"])], foreground=[("active", C["TEXT"])])

        style.configure("TPanedwindow", background=C["BG"])
        style.configure("Sash", sashthickness=5, gripcount=0, background=C["BG"])

        for orient in ("Vertical", "Horizontal"):
            style.configure(f"{orient}.TScrollbar", background=C["ELEV"], troughcolor=C["ROW_BASE"],
                            bordercolor=C["ROW_BASE"], arrowcolor=C["TEXT_DIM"], gripcount=0,
                            darkcolor=C["ELEV"], lightcolor=C["ELEV"], relief="flat", width=10)
            style.map(f"{orient}.TScrollbar",
                      background=[("active", C["BORDER_HI"]), ("pressed", C["TEXT_MUTED"])],
                      arrowcolor=[("active", C["TEXT"])])

    # ── Reusable Micro-Components ──────────────────────────────────────

    def _popup_menu(self) -> tk.Menu:
        C = self.C
        return tk.Menu(
            self.root, tearoff=0, bg=C["CARD_BG"], fg=C["TEXT"],
            activebackground=C["PRIMARY"], activeforeground=C["PRIMARY_FG"],
            bd=1, relief="flat", font=(UI_FONT, 9),
        )

    def _mk_button(self, parent, text, command=None, kind="ghost",
                   padx=12, pady=5, font=(UI_FONT, 9, "bold"), width=None):
        C = self.C
        palette = {
            "primary": (C["PRIMARY"], C["PRIMARY_FG"], C["PRIMARY_HOV"], C["PRIMARY_HOV"]),
            "success": (C["EMERALD"], "#ffffff", "#059669", "#059669"),
            "danger":  (C["CRIMSON"], "#ffffff", C["CRIMSON_HOV"], C["CRIMSON_HOV"]),
            "ghost":   (C["ELEV"], C["TEXT"], C["ELEV_HI"], C["ELEV_HI"]),
            "subtle":  (C["PANEL_BG"], C["TEXT_MUTED"], C["ELEV"], C["ELEV"]),
            "chip":    (C["ELEV"], C["TEXT_MUTED"], C["ELEV_HI"], C["ELEV_HI"]),
            "outline": (C["SURFACE"], C["TEXT"], C["ELEV"], C["ELEV"]),
        }
        bg, fg, hover, active = palette.get(kind, palette["ghost"])
        opts: dict[str, Any] = dict(
            text=text, command=command, bg=bg, fg=fg,
            activebackground=active, activeforeground=fg,
            font=font, padx=padx, pady=pady, bd=0, relief="flat",
            cursor="hand2", takefocus=0,
        )
        if width:
            opts["width"] = width
        if kind == "outline":
            opts.update(highlightthickness=1, highlightbackground=C["BORDER_HI"], highlightcolor=C["ACCENT"])
        btn = tk.Button(parent, **opts)
        btn.bind("<Enter>", lambda e, b=btn, h=hover: b.configure(bg=h))
        btn.bind("<Leave>", lambda e, b=btn, c=bg: b.configure(bg=c))
        return btn

    def _mk_entry(self, parent, textvariable, width=None, font=None, bg=None):
        C = self.C
        opts: dict[str, Any] = dict(
            textvariable=textvariable, font=font or (self.mono_font, 9),
            bg=bg or C["SURFACE"], fg=C["TEXT"], insertbackground=C["ACCENT"], relief="flat",
            highlightthickness=1, highlightbackground=C["BORDER"], highlightcolor=C["BORDER_HI"], bd=0,
        )
        if width:
            opts["width"] = width
        return tk.Entry(parent, **opts)

    def _mk_check(self, parent, text, variable, bg=None, font=(UI_FONT, 8)):
        C = self.C
        cbg = bg or C["CARD_BG"]
        return tk.Checkbutton(
            parent, text=text, variable=variable, bg=cbg, fg=C["TEXT_MUTED"],
            activebackground=cbg, activeforeground=C["TEXT"], selectcolor=C["ELEV"],
            font=font, bd=0, highlightthickness=0, cursor="hand2", anchor="w",
        )

    def _card(self, parent, title: str, subtitle: str = "", accent: Optional[str] = None):
        C = self.C
        acc = accent or C["ACCENT"]
        card = tk.Frame(parent, bg=C["CARD_BG"], highlightbackground=C["BORDER"], highlightthickness=1)
        head = tk.Frame(card, bg=C["CARD_BG"])
        head.pack(fill="x", padx=14, pady=(11, 5))
        tk.Frame(head, bg=acc, width=3, height=13).pack(side="left", padx=(0, 8))
        tk.Label(head, text=title, font=(UI_FONT, 8, "bold"), fg=C["TEXT"], bg=C["CARD_BG"]).pack(side="left")
        if subtitle:
            tk.Label(head, text=subtitle, font=(UI_FONT, 8), fg=C["TEXT_DIM"], bg=C["CARD_BG"]).pack(side="right")
        body = tk.Frame(card, bg=C["CARD_BG"])
        body.pack(fill="both", expand=True, padx=14, pady=(2, 12))
        return card, body

    # ── Menus & Shortcuts ──────────────────────────────────────────────

    def _build_menus(self):
        export_m = self._popup_menu()
        export_m.add_command(label="Markdown Report (.md)", command=lambda: self._export("markdown", ".md"))
        export_m.add_command(label="Plain Text Summary (.txt)", command=lambda: self._export("text", ".txt"))
        export_m.add_command(label="Evidence JSON (.json)", command=lambda: self._export("json", ".json"))
        export_m.add_command(label="Tabular CSV (.csv)", command=lambda: self._export("csv", ".csv"))
        export_m.add_separator()
        export_m.add_command(label="Save Captured PCAPNG…", command=self._save_live_pcapng_copy)
        self.export_menu = export_m

        self.root.bind("<Control-o>", lambda e: self._browse_file())
        self.root.bind("<Control-q>", lambda e: self.root.quit())
        self.root.bind("<Control-w>", lambda e: self._open_in_wireshark())
        self.root.bind("<Control-f>", lambda e: (self._switch_page("packets"), self.filter_entry.focus_set()))
        self.root.bind("<F5>", lambda e: self._toggle_live_capture())
        self.root.bind("<Escape>", lambda e: self._clear_all_filters())

    def _open_export_popup(self):
        x = self.export_btn.winfo_rootx()
        y = self.export_btn.winfo_rooty() + self.export_btn.winfo_height() + 2
        try:
            self.export_menu.tk_popup(x, y)
        finally:
            self.export_menu.grab_release()

    # ── Application Shell ──────────────────────────────────────────────

    def _build_shell(self):
        C = self.C
        self._build_bottom_bar()

        body = tk.Frame(self.root, bg=C["BG"])
        body.pack(fill="both", expand=True)

        self._build_sidebar(body)
        tk.Frame(body, bg=C["BORDER"], width=1).pack(side="left", fill="y")

        right = tk.Frame(body, bg=C["BG"])
        right.pack(side="left", fill="both", expand=True)

        self._build_top_header(right)
        self._build_filter_bar(right)
        self._build_advanced_filter_drawer(right)

        self.page_host = tk.Frame(right, bg=C["BG"])
        self.page_host.pack(fill="both", expand=True)

        self._pages["packets"] = self._build_packets_page(self.page_host)
        self._pages["dashboard"] = self._build_dashboard_page(self.page_host)
        self._pages["endpoints"] = self._build_endpoints_page(self.page_host)
        self._pages["reports"] = self._build_reports_page(self.page_host)

        self._switch_page("packets")

    def _apply_window_icon(self, window: tk.Misc):
        """Set custom PacketScope taskbar & titlebar logo on a Tk/Toplevel window."""
        ico = find_asset("packetscope.ico")
        if ico:
            try:
                window.iconbitmap(ico)
            except Exception:
                pass
        if self._app_icon_img is None:
            png = find_asset("packetscope.png")
            if png:
                try:
                    self._app_icon_img = tk.PhotoImage(file=png)
                except Exception:
                    self._app_icon_img = None
        if self._app_icon_img is not None:
            try:
                window.iconphoto(True, self._app_icon_img)
            except Exception:
                pass

    def _draw_logo(self, canvas: tk.Canvas):
        C = self.C
        canvas.delete("all")
        png = find_asset("packetscope.png")
        if png:
            try:
                if self._sidebar_icon_img is None:
                    raw_img = tk.PhotoImage(file=png)
                    self._sidebar_icon_img = raw_img.subsample(2, 2)  # 64px -> crisp 32px
                canvas.create_image(17, 17, image=self._sidebar_icon_img, anchor="center")
                return
            except Exception:
                pass
        canvas.create_oval(2, 2, 32, 32, fill=C["CARD_BG"], outline=C["TEAL"], width=1.5)
        pts = [6, 18, 10, 18, 13, 9, 17, 25, 20, 13, 23, 18, 28, 18]
        canvas.create_line(*pts, fill=C["EMERALD"], width=2, capstyle="round", joinstyle="round")
        canvas.create_oval(23, 5, 29, 11, fill=C["EMERALD"], outline="")

    def _build_sidebar(self, parent):
        C = self.C
        sb = tk.Frame(parent, bg=C["SIDEBAR_BG"], width=212)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        brand = tk.Frame(sb, bg=C["SIDEBAR_BG"], padx=14, pady=15)
        brand.pack(fill="x")
        logo = tk.Canvas(brand, width=34, height=34, bg=C["SIDEBAR_BG"], highlightthickness=0)
        logo.pack(side="left", padx=(0, 10))
        self._draw_logo(logo)

        bt = tk.Frame(brand, bg=C["SIDEBAR_BG"])
        bt.pack(side="left")
        tk.Label(bt, text="PacketScope", font=(UI_FONT, 12, "bold"), fg=C["TEXT"], bg=C["SIDEBAR_BG"]).pack(anchor="w")
        tk.Label(bt, text="Traffic Investigation", font=(UI_FONT, 7), fg=C["TEXT_DIM"], bg=C["SIDEBAR_BG"]).pack(anchor="w")

        tk.Frame(sb, bg=C["BORDER"], height=1).pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(sb, text="WORKSPACE", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["SIDEBAR_BG"], anchor="w").pack(fill="x", padx=16, pady=(2, 6))

        nav_items = [
            ("packets",   "≡", "Packet Stream"),
            ("dashboard", "◫", "Dashboard"),
            ("endpoints", "⇄", "Hosts & Streams"),
            ("reports",   "⎙", "Report & Export"),
        ]
        for key, icon, label in nav_items:
            row = tk.Frame(sb, bg=C["SIDEBAR_BG"], cursor="hand2")
            row.pack(fill="x", padx=10, pady=2)
            bar = tk.Frame(row, bg=C["SIDEBAR_BG"], width=3)
            bar.pack(side="left", fill="y")
            ico = tk.Label(row, text=icon, font=(UI_FONT, 11), fg=C["TEXT_MUTED"], bg=C["SIDEBAR_BG"], width=2, pady=7)
            ico.pack(side="left", padx=(6, 4))
            lbl = tk.Label(row, text=label, font=(UI_FONT, 9, "bold"), fg=C["TEXT_MUTED"], bg=C["SIDEBAR_BG"], anchor="w", pady=7)
            lbl.pack(side="left", fill="x", expand=True)

            for w in (row, bar, ico, lbl):
                w.bind("<Button-1>", lambda e, k=key: self._switch_page(k))
                w.bind("<Enter>", lambda e, k=key: self._nav_hover(k, True))
                w.bind("<Leave>", lambda e, k=key: self._nav_hover(k, False))
            self._nav_buttons[key] = (row, bar, ico, lbl)

        tk.Frame(sb, bg=C["SIDEBAR_BG"]).pack(fill="both", expand=True)

        # Theme Switcher
        theme_label = "☀  Light Theme" if self.theme_name == "dark" else "☾  Graphite Theme"
        self._mk_button(sb, theme_label, self._toggle_theme, kind="outline",
                        padx=10, pady=6, font=(UI_FONT, 8, "bold")).pack(fill="x", padx=12, pady=(0, 10))

        # Active source card
        self.sb_card = tk.Frame(sb, bg=C["CARD_BG"], highlightbackground=C["BORDER"], highlightthickness=1, padx=12, pady=10)
        self.sb_card.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(self.sb_card, text="ACTIVE SOURCE", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["CARD_BG"], anchor="w").pack(fill="x")
        self.sb_file_lbl = tk.Label(self.sb_card, text="No capture loaded", font=(UI_FONT, 8, "bold"),
                                    fg=C["TEXT"], bg=C["CARD_BG"], anchor="w", wraplength=164, justify="left")
        self.sb_file_lbl.pack(fill="x", pady=(3, 4))
        self.sb_meta_lbl = tk.Label(self.sb_card, text="0 packets · 0 B", font=(self.mono_font, 8, "bold"),
                                    fg=C["EMERALD"], bg=C["CARD_BG"], anchor="w")
        self.sb_meta_lbl.pack(fill="x")

        tk.Frame(sb, bg=C["BORDER"], height=1).pack(fill="x", padx=12, pady=(0, 6))
        util = tk.Frame(sb, bg=C["SIDEBAR_BG"], padx=10, pady=4)
        util.pack(fill="x", pady=(0, 8))

        for label, cmd in (
            ("Open PCAP…", self._browse_file),
            ("Open in Wireshark", self._open_in_wireshark),
            ("Save Capture (.pcapng)…", self._save_live_pcapng_copy),
            ("Record 30s PCAPNG…", self._open_record_dialog),
            ("System Diagnostics", self._show_diagnostics),
        ):
            b = tk.Button(
                util, text=label, command=cmd, bg=C["SIDEBAR_BG"], fg=C["TEXT_MUTED"],
                activebackground=C["ELEV"], activeforeground=C["TEXT"], font=(UI_FONT, 8),
                anchor="w", padx=8, pady=4, bd=0, relief="flat", cursor="hand2", takefocus=0,
            )
            b.pack(fill="x", pady=1)
            b.bind("<Enter>", lambda e, btn=b: btn.configure(bg=C["ELEV"], fg=C["TEXT"]))
            b.bind("<Leave>", lambda e, btn=b: btn.configure(bg=C["SIDEBAR_BG"], fg=C["TEXT_MUTED"]))

    def _nav_hover(self, key: str, entering: bool):
        if key == self.current_page:
            return
        C = self.C
        row, bar, ico, lbl = self._nav_buttons[key]
        bg = C["ELEV"] if entering else C["SIDEBAR_BG"]
        fg = C["TEXT"] if entering else C["TEXT_MUTED"]
        row.configure(bg=bg); bar.configure(bg=bg); ico.configure(bg=bg, fg=fg); lbl.configure(bg=bg, fg=fg)

    def _switch_page(self, key: str):
        C = self.C
        self.current_page = key
        for k, frame in self._pages.items():
            if k == key:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for k, (row, bar, ico, lbl) in self._nav_buttons.items():
            active = (k == key)
            bg = C["ACCENT_SOFT"] if active else C["SIDEBAR_BG"]
            row.configure(bg=bg)
            bar.configure(bg=C["ACCENT"] if active else C["SIDEBAR_BG"])
            ico.configure(bg=bg, fg=C["TEXT"] if active else C["TEXT_MUTED"])
            lbl.configure(bg=bg, fg=C["TEXT"] if active else C["TEXT_MUTED"])
        if key == "dashboard" and self.report:
            self.root.after(20, lambda: self._update_dashboard_view(self.report))

    # ── Clean Top Header (NO broken Tools/Help menus, direct Wireshark + Export) ──

    def _build_top_header(self, parent):
        C = self.C
        top = tk.Frame(parent, bg=C["PANEL_BG"])
        top.pack(fill="x")

        bar = tk.Frame(top, bg=C["PANEL_BG"], padx=16, pady=10)
        bar.pack(fill="x")
        bar.grid_columnconfigure(2, weight=1)

        # Col 0: Status Pill
        self.status_pill = tk.Frame(bar, bg=C["EMERALD_BG"], padx=10, pady=5,
                                    highlightbackground=C["BORDER"], highlightthickness=1)
        self.status_pill.grid(row=0, column=0, sticky="w", padx=(0, 12))
        self.pulse_dot = tk.Label(self.status_pill, text="●", font=(UI_FONT, 8), fg=C["EMERALD"], bg=C["EMERALD_BG"])
        self.pulse_dot.pack(side="left", padx=(0, 5))
        self.status_pill_lbl = tk.Label(self.status_pill, text="READY", font=(UI_FONT, 8, "bold"),
                                        fg=C["EMERALD_TXT"], bg=C["EMERALD_BG"])
        self.status_pill_lbl.pack(side="left")

        # Col 1: Adapter label
        tk.Label(bar, text="ADAPTER", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["PANEL_BG"]).grid(row=0, column=1, sticky="w", padx=(0, 8))

        # Col 2: Wide, stretchable adapter combobox
        self.iface_combo = ttk.Combobox(
            bar, textvariable=self.selected_iface_label,
            state="readonly", width=48, font=(UI_FONT, 9),
        )
        self.iface_combo.grid(row=0, column=2, sticky="ew", padx=(0, 10))
        self.iface_combo.bind("<<ComboboxSelected>>", self._on_iface_combo_changed)
        self.iface_combo.bind("<FocusIn>", lambda e: self.root.after(1, lambda: self.iface_combo.selection_clear()))

        # Col 3: Capture & action buttons (clean, working buttons only)
        actions = tk.Frame(bar, bg=C["PANEL_BG"])
        actions.grid(row=0, column=3, sticky="e")

        tk.Label(actions, text="FOR", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["PANEL_BG"]).pack(side="left", padx=(0, 5))
        self.dur_combo = ttk.Combobox(
            actions, textvariable=self.capture_dur_var,
            values=("∞", "5s", "10s", "15s", "30s", "60s"),
            width=6, font=(UI_FONT, 9),
        )
        self.dur_combo.pack(side="left", padx=(0, 8))
        self.dur_combo.bind("<<ComboboxSelected>>", lambda e: self.dur_combo.selection_clear())

        self.live_btn = self._mk_button(actions, "▶  Start Live", self._toggle_live_capture,
                                        kind="primary", padx=14, pady=5)
        self.live_btn.pack(side="left", padx=(0, 6))
        self._mk_button(actions, "⚙", self._open_live_dialog, kind="ghost", padx=9, pady=5).pack(side="left", padx=(0, 10))

        self._mk_button(actions, "Open PCAP", self._browse_file, kind="outline", padx=12, pady=5).pack(side="left", padx=(0, 6))
        self._mk_button(actions, "Wireshark", self._open_in_wireshark, kind="ghost", padx=12, pady=5).pack(side="left", padx=(0, 6))

        self.export_btn = self._mk_button(actions, "Export ▾", self._open_export_popup, kind="primary", padx=13, pady=5)
        self.export_btn.pack(side="left")

        tk.Frame(parent, bg=C["BORDER"], height=1).pack(fill="x")

    # ── Display Filter Bar ─────────────────────────────────────────────

    def _build_filter_bar(self, parent):
        C = self.C
        self.filter_section = tk.Frame(parent, bg=C["SURFACE"])
        self.filter_section.pack(fill="x")

        fbar = tk.Frame(self.filter_section, bg=C["SURFACE"], padx=16, pady=9)
        fbar.pack(fill="x")

        row1 = tk.Frame(fbar, bg=C["SURFACE"])
        row1.pack(fill="x")
        row1.grid_columnconfigure(1, weight=1)

        tk.Label(row1, text="FILTER", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["SURFACE"]).grid(row=0, column=0, sticky="w", padx=(0, 10))

        self.filter_entry = tk.Entry(
            row1, textvariable=self.quick_filter_var, font=(self.mono_font, 10),
            bg=C["BG"], fg=C["TEXT"], insertbackground=C["ACCENT"], relief="flat",
            highlightthickness=1, highlightbackground=C["BORDER"],
            highlightcolor=C["BORDER_HI"], bd=0,
        )
        self.filter_entry.grid(row=0, column=1, sticky="ew", ipady=5)
        self.filter_entry.bind("<Return>", lambda e: self._apply_all_filters())
        self.filter_entry.bind("<KeyRelease>", self._on_filter_key_release)

        self._mk_button(row1, "Apply", self._apply_all_filters, kind="success",
                        padx=14, pady=5).grid(row=0, column=2, padx=(8, 0))
        self._mk_button(row1, "Clear", self._clear_all_filters, kind="ghost",
                        padx=12, pady=5).grid(row=0, column=3, padx=(6, 0))

        self.drawer_toggle_btn = self._mk_button(
            row1, "Builder ▾", self._toggle_filter_drawer, kind="outline", padx=12, pady=5
        )
        self.drawer_toggle_btn.grid(row=0, column=4, padx=(6, 0))

        row2 = tk.Frame(fbar, bg=C["SURFACE"])
        row2.pack(fill="x", pady=(8, 0))

        preset_box = tk.Frame(row2, bg=C["SURFACE"])
        preset_box.pack(side="right")
        tk.Label(preset_box, text="PRESET", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["SURFACE"]).pack(side="left", padx=(0, 6))
        pcombo = ttk.Combobox(preset_box, textvariable=self.preset_var,
                              values=PRESET_LABELS, state="readonly", width=32)
        pcombo.pack(side="left")
        pcombo.bind("<<ComboboxSelected>>", lambda e: (self._on_preset_selected(), pcombo.selection_clear()))

        tk.Label(row2, text="QUICK", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["SURFACE"]).pack(side="left", padx=(0, 8))

        chips = [
            ("All", ""), ("DNS", "dns"), ("HTTP", "http"), ("TLS", "tls"),
            ("TCP", "tcp"), ("UDP", "udp"), ("ICMP", "icmp"), ("ARP", "arp"),
            (":53", "port 53"), (":443", "port 443"), ("SYN", "syn"), ("RST", "rst"),
        ]
        for label, val in chips:
            btn = self._mk_button(row2, label, lambda v=val: self._on_chip_clicked(v),
                                  kind="chip", padx=9, pady=2, font=(UI_FONT, 8, "bold"))
            btn.pack(side="left", padx=2)
            self._chip_widgets[val] = btn
        self._sync_chip_state()

        strip = tk.Frame(self.filter_section, bg=C["BG"], padx=16, pady=5)
        strip.pack(fill="x")
        self.match_count_lbl = tk.Label(strip, text="●  0 packets  ·  0 B",
                                        font=(UI_FONT, 8, "bold"), fg=C["TEXT"], bg=C["BG"])
        self.match_count_lbl.pack(side="left")
        self.filter_audit_lbl = tk.Label(strip, text="No filters · showing all traffic",
                                         font=(UI_FONT, 8), fg=C["TEXT_DIM"], bg=C["BG"])
        self.filter_audit_lbl.pack(side="right")

        tk.Frame(parent, bg=C["BORDER"], height=1).pack(fill="x")

    def _sync_chip_state(self):
        C = self.C
        query = self.quick_filter_var.get().strip().lower()
        for value, btn in self._chip_widgets.items():
            active = (value == query)
            bg = C["PRIMARY"] if active else C["ELEV"]
            fg = C["PRIMARY_FG"] if active else C["TEXT_MUTED"]
            hov = C["PRIMARY_HOV"] if active else C["ELEV_HI"]
            btn.configure(bg=bg, fg=fg, activebackground=hov, activeforeground=fg)
            btn.bind("<Enter>", lambda e, b=btn, h=hov: b.configure(bg=h))
            btn.bind("<Leave>", lambda e, b=btn, c=bg: b.configure(bg=c))

    def _on_filter_key_release(self, event=None):
        C = self.C
        q = self.quick_filter_var.get().strip()
        if not q:
            self.filter_entry.configure(bg=C["BG"], fg=C["TEXT"], highlightbackground=C["BORDER"])
            return
        parsed = parse_filter_query(q)
        if parsed.get("is_valid", True):
            self.filter_entry.configure(bg=C["EMERALD_BG"], fg=C["EMERALD_TXT"], highlightbackground=C["EMERALD"])
        else:
            self.filter_entry.configure(bg=C["CRIMSON_BG"], fg=C["CRIMSON_TXT"], highlightbackground=C["CRIMSON"])

    def _on_chip_clicked(self, val: str):
        self.quick_filter_var.set(val)
        self._on_filter_key_release()
        self._apply_all_filters()

    # ── Visual Filter Builder Drawer ───────────────────────────────────

    def _field_row(self, parent, label, var, width=12):
        C = self.C
        row = tk.Frame(parent, bg=C["CARD_BG"])
        row.pack(fill="x", pady=2)
        tk.Label(row, text=label, width=12, anchor="w", font=(UI_FONT, 8),
                 fg=C["TEXT_MUTED"], bg=C["CARD_BG"]).pack(side="left")
        ent = self._mk_entry(row, var, width=width)
        ent.pack(side="left", fill="x", expand=True, ipady=3)
        ent.bind("<Return>", lambda e: self._apply_all_filters())
        return row

    def _build_advanced_filter_drawer(self, parent):
        C = self.C
        self.drawer_frame = tk.Frame(parent, bg=C["BG"], padx=16, pady=10)
        cards = tk.Frame(self.drawer_frame, bg=C["BG"])
        cards.pack(fill="x")
        for col in range(4):
            cards.grid_columnconfigure(col, weight=1, uniform="drawer")

        c1, b1 = self._card(cards, "ADDRESSES & TIME", "CIDR · sec · HH:MM:SS · ISO", C["TEAL"])
        self._field_row(b1, "Source IP", self.filt_src_ip)
        self._field_row(b1, "Dest IP", self.filt_dst_ip)
        self._field_row(b1, "Either host", self.filt_endpoint)
        self._field_row(b1, "Start time", self.filt_start)
        self._field_row(b1, "End time", self.filt_end)
        tk.Label(b1, text="Time: 1 & 3 (sec from start), 10:15:00, or ISO UTC",
                 font=(UI_FONT, 7), fg=C["TEXT_DIM"], bg=C["CARD_BG"], anchor="w").pack(fill="x", pady=(3, 0))
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 5))

        c2, b2 = self._card(cards, "PORTS", "TCP / UDP", C["VIOLET"])
        self._field_row(b2, "Either port", self.filt_port, width=8)
        self._field_row(b2, "Source port", self.filt_src_port, width=8)
        self._field_row(b2, "Dest port", self.filt_dst_port, width=8)
        rng = tk.Frame(b2, bg=C["CARD_BG"])
        rng.pack(fill="x", pady=2)
        tk.Label(rng, text="Port range", width=12, anchor="w", font=(UI_FONT, 8),
                 fg=C["TEXT_MUTED"], bg=C["CARD_BG"]).pack(side="left")
        pfrom_e = self._mk_entry(rng, self.filt_port_range_from, width=6)
        pfrom_e.pack(side="left", ipady=3)
        pfrom_e.bind("<Return>", lambda e: self._apply_all_filters())
        tk.Label(rng, text="–", fg=C["TEXT_DIM"], bg=C["CARD_BG"]).pack(side="left", padx=4)
        pto_e = self._mk_entry(rng, self.filt_port_range_to, width=6)
        pto_e.pack(side="left", ipady=3)
        pto_e.bind("<Return>", lambda e: self._apply_all_filters())
        c2.grid(row=0, column=1, sticky="nsew", padx=5)

        c3, b3 = self._card(cards, "PROTOCOLS & FLAGS", "Multi-select", C["EMERALD"])
        pgrid = tk.Frame(b3, bg=C["CARD_BG"])
        pgrid.pack(fill="x")
        for i, (proto, var) in enumerate(self.proto_checks.items()):
            self._mk_check(pgrid, proto, var).grid(row=i // 3, column=i % 3, sticky="w", padx=(0, 8), pady=1)
        tk.Frame(b3, bg=C["BORDER"], height=1).pack(fill="x", pady=6)
        frow = tk.Frame(b3, bg=C["CARD_BG"])
        frow.pack(fill="x")
        for flag, var in self.tcp_flags.items():
            self._mk_check(frow, flag, var, font=(UI_FONT, 7, "bold")).pack(side="left", padx=(0, 5))
        c3.grid(row=0, column=2, sticky="nsew", padx=5)

        c4, b4 = self._card(cards, "FRAME SIZE & LOGIC", "Wire bytes", C["AMBER"])
        srow = tk.Frame(b4, bg=C["CARD_BG"])
        srow.pack(fill="x", pady=2)
        tk.Label(srow, text="Wire bytes", width=12, anchor="w", font=(UI_FONT, 8),
                 fg=C["TEXT_MUTED"], bg=C["CARD_BG"]).pack(side="left")
        smin_e = self._mk_entry(srow, self.filt_min_size, width=6)
        smin_e.pack(side="left", ipady=3)
        smin_e.bind("<Return>", lambda e: self._apply_all_filters())
        tk.Label(srow, text="–", fg=C["TEXT_DIM"], bg=C["CARD_BG"]).pack(side="left", padx=4)
        smax_e = self._mk_entry(srow, self.filt_max_size, width=6)
        smax_e.pack(side="left", ipady=3)
        smax_e.bind("<Return>", lambda e: self._apply_all_filters())
        self._mk_check(b4, "Invert match (NOT)", self.filt_invert, font=(UI_FONT, 8, "bold")).pack(anchor="w", pady=(10, 4))
        self._mk_button(b4, "Apply Builder Filters", self._apply_all_filters, kind="primary",
                        padx=12, pady=5).pack(anchor="w", pady=(6, 0))
        c4.grid(row=0, column=3, sticky="nsew", padx=(5, 0))

    def _toggle_filter_drawer(self):
        if self.filter_drawer_open:
            self.drawer_frame.pack_forget()
            self.drawer_toggle_btn.configure(text="Builder ▾")
            self.filter_drawer_open = False
        else:
            self.drawer_frame.pack(fill="x", after=self.filter_section)
            self.drawer_toggle_btn.configure(text="Builder ▴")
            self.filter_drawer_open = True

    # ── Page 1: Packet Stream + Inspector ──────────────────────────────

    def _build_packets_page(self, parent) -> tk.Frame:
        C = self.C
        page = tk.Frame(parent, bg=C["BG"], padx=14, pady=10)

        paned = ttk.PanedWindow(page, orient="vertical")
        paned.pack(fill="both", expand=True)
        self.main_paned = paned

        table_card = tk.Frame(paned, bg=C["ROW_BASE"], highlightbackground=C["BORDER"], highlightthickness=1)
        paned.add(table_card, weight=3)

        cols = ("index", "status", "time", "source", "destination", "protocol", "length", "info")
        self.pkt_tree = ttk.Treeview(table_card, columns=cols, show="headings", selectmode="browse", height=13)
        sy = ttk.Scrollbar(table_card, orient="vertical", command=self.pkt_tree.yview)
        sx = ttk.Scrollbar(table_card, orient="horizontal", command=self.pkt_tree.xview)
        self.pkt_tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)

        headings = [
            ("index", "#", 52, "e", False),
            ("status", "State", 68, "center", False),
            ("time", "Time (UTC)", 116, "w", False),
            ("source", "Source", 168, "w", False),
            ("destination", "Destination", 168, "w", False),
            ("protocol", "Protocol", 90, "w", False),
            ("length", "Length", 72, "e", False),
            ("info", "Info", 420, "w", True),
        ]
        for col, text, width, anchor, stretch in headings:
            self.pkt_tree.heading(col, text=text, anchor=anchor,
                                  command=lambda c=col: self._sort_table(self.pkt_tree, c))
            self.pkt_tree.column(col, width=width, minwidth=46, anchor=anchor, stretch=stretch)

        for tag_name, style_dict in self.P.items():
            self.pkt_tree.tag_configure(tag_name, background=style_dict["bg"], foreground=style_dict["fg"])
        self.pkt_tree.tag_configure("default", background=C["ROW_BASE"], foreground=C["TEXT"])
        self.pkt_tree.tag_configure("default_alt", background=C["ROW_ALT"], foreground=C["TEXT"])

        sy.pack(side="right", fill="y")
        sx.pack(side="bottom", fill="x")
        self.pkt_tree.pack(fill="both", expand=True)
        self.pkt_tree.bind("<<TreeviewSelect>>", self._on_packet_clicked)

        self.ctx_menu = self._popup_menu()
        self.ctx_menu.add_command(label="Copy source address", command=lambda: self._copy_col(3))
        self.ctx_menu.add_command(label="Copy destination address", command=lambda: self._copy_col(4))
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Filter by this protocol", command=lambda: self._apply_ctx_filter("protocol"))
        self.ctx_menu.add_command(label="Filter by this source", command=lambda: self._apply_ctx_filter("source"))
        self.ctx_menu.add_command(label="Filter by this destination", command=lambda: self._apply_ctx_filter("dest"))
        self.ctx_menu.add_command(label="Follow stream / conversation", command=self._follow_stream)
        self.pkt_tree.bind("<Button-3>", self._show_ctx_menu)

        insp_container = tk.Frame(paned, bg=C["BG"])
        paned.add(insp_container, weight=2)

        insp_paned = ttk.PanedWindow(insp_container, orient="horizontal")
        insp_paned.pack(fill="both", expand=True, pady=(6, 0))

        left_card, left_body = self._card(insp_paned, "DECODED LAYERS", "Frame · Network · Transport · Application", C["TEAL"])
        insp_paned.add(left_card, weight=1)

        lwrap = tk.Frame(left_body, bg=C["ROW_BASE"])
        lwrap.pack(fill="both", expand=True)
        lscroll = ttk.Scrollbar(lwrap, orient="vertical")
        self.layer_text = tk.Text(
            lwrap, bg=C["ROW_BASE"], fg=C["TEXT"], font=(self.mono_font, 9), relief="flat",
            padx=12, pady=10, wrap="none", bd=0, highlightthickness=0, height=9,
            selectbackground=C["ROW_SEL_BG"], selectforeground=C["ROW_SEL_FG"],
            spacing1=1, spacing3=2, yscrollcommand=lscroll.set,
        )
        lscroll.config(command=self.layer_text.yview)
        lscroll.pack(side="right", fill="y")
        self.layer_text.pack(fill="both", expand=True)
        self.layer_text.tag_configure("h", foreground=C["TEXT"], font=(UI_FONT, 9, "bold"))
        self.layer_text.tag_configure("k", foreground=C["TEXT_DIM"])
        self.layer_text.tag_configure("v", foreground=C["TEXT"])
        self.layer_text.tag_configure("badge", foreground=C["EMERALD"], font=(self.mono_font, 9, "bold"))
        self.layer_text.tag_configure("rule", foreground=C["BORDER_HI"])
        self.layer_text.tag_configure("note", foreground=C["TEXT_DIM"], font=(UI_FONT, 8, "italic"))
        self.layer_text.insert("1.0", "Select a packet above to inspect its decoded protocol layers.", "note")
        self.layer_text.configure(state="disabled")

        right_card, right_body = self._card(insp_paned, "RAW BYTES", "Hex + ASCII · first 512 bytes", C["VIOLET"])
        insp_paned.add(right_card, weight=1)

        hwrap = tk.Frame(right_body, bg=C["ROW_BASE"])
        hwrap.pack(fill="both", expand=True)
        hscroll = ttk.Scrollbar(hwrap, orient="vertical")
        self.hex_text = tk.Text(
            hwrap, bg=C["ROW_BASE"], fg=C["TEXT"], font=(self.mono_font, 9), relief="flat",
            padx=12, pady=10, wrap="none", bd=0, highlightthickness=0, height=9,
            selectbackground=C["ROW_SEL_BG"], selectforeground=C["ROW_SEL_FG"],
            yscrollcommand=hscroll.set,
        )
        hscroll.config(command=self.hex_text.yview)
        hscroll.pack(side="right", fill="y")
        self.hex_text.pack(fill="both", expand=True)
        self.hex_text.tag_configure("off", foreground=C["TEXT_DIM"])
        self.hex_text.tag_configure("hex", foreground=C["TEXT"])
        self.hex_text.tag_configure("asc", foreground=C["EMERALD"])
        self.hex_text.tag_configure("h", foreground=C["TEXT"], font=(UI_FONT, 9, "bold"))
        self.hex_text.tag_configure("note", foreground=C["TEXT_DIM"], font=(UI_FONT, 8, "italic"))
        self.hex_text.insert("1.0", "Select a packet to view its raw hex and ASCII payload.", "note")
        self.hex_text.configure(state="disabled")

        return page

    # ── Page 2: Visual Investigation Dashboard ─────────────────────────

    def _build_dashboard_page(self, parent) -> tk.Frame:
        C = self.C
        page = tk.Frame(parent, bg=C["BG"])
        self.dash_canvas = tk.Canvas(page, bg=C["BG"], highlightthickness=0, bd=0)
        dscroll = ttk.Scrollbar(page, orient="vertical", command=self.dash_canvas.yview)
        self.dash_canvas.configure(yscrollcommand=dscroll.set)
        dscroll.pack(side="right", fill="y")
        self.dash_canvas.pack(side="left", fill="both", expand=True)

        self.dash_inner = tk.Frame(self.dash_canvas, bg=C["BG"])
        self._dash_window = self.dash_canvas.create_window((0, 0), window=self.dash_inner, anchor="nw")
        self.dash_inner.bind("<Configure>", lambda e: self.dash_canvas.configure(scrollregion=self.dash_canvas.bbox("all")))
        self.dash_canvas.bind("<Configure>", lambda e: self.dash_canvas.itemconfigure(self._dash_window, width=e.width))

        def _wheel(e):
            delta = -1 * int(e.delta / 120) if e.delta else (-1 if e.num == 4 else 1)
            self.dash_canvas.yview_scroll(delta, "units")

        self.dash_canvas.bind("<Enter>", lambda e: (
            self.dash_canvas.bind_all("<MouseWheel>", _wheel),
            self.dash_canvas.bind_all("<Button-4>", _wheel),
            self.dash_canvas.bind_all("<Button-5>", _wheel),
        ))
        self.dash_canvas.bind("<Leave>", lambda e: (
            self.dash_canvas.unbind_all("<MouseWheel>"),
            self.dash_canvas.unbind_all("<Button-4>"),
            self.dash_canvas.unbind_all("<Button-5>"),
        ))
        return page

    # ── Page 3: Hosts & Conversations ──────────────────────────────────

    def _build_endpoints_page(self, parent) -> tk.Frame:
        C = self.C
        page = tk.Frame(parent, bg=C["BG"], padx=16, pady=12)

        top = tk.Frame(page, bg=C["BG"])
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="Hosts & Bidirectional Conversations", font=(UI_FONT, 12, "bold"),
                 fg=C["TEXT"], bg=C["BG"]).pack(side="left")

        sbox = tk.Frame(top, bg=C["BG"])
        sbox.pack(side="right")
        tk.Label(sbox, text="SEARCH HOST", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["BG"]).pack(side="left", padx=(0, 6))
        se = self._mk_entry(sbox, self.ep_search_var, width=28, bg=C["PANEL_BG"])
        se.pack(side="left", ipady=4)
        se.bind("<KeyRelease>", lambda e: self._update_endpoints_view(self.report) if self.report else None)

        split = ttk.PanedWindow(page, orient="vertical")
        split.pack(fill="both", expand=True)

        ep_card, ep_body = self._card(split, "ENDPOINTS", "Double-click a host to filter", C["TEAL"])
        split.add(ep_card, weight=1)

        ep_cols = ("endpoint", "packets", "bytes", "share", "sent", "received")
        self.ep_tree = ttk.Treeview(ep_body, columns=ep_cols, show="headings", height=7)
        ep_sy = ttk.Scrollbar(ep_body, orient="vertical", command=self.ep_tree.yview)
        self.ep_tree.configure(yscrollcommand=ep_sy.set)
        for c, t, w, a in (
            ("endpoint", "Host / IP", 210, "w"),
            ("packets", "Packets", 88, "e"),
            ("bytes", "Total Size", 108, "e"),
            ("share", "Share %", 78, "e"),
            ("sent", "Sent (pkts / size)", 170, "e"),
            ("received", "Received (pkts / size)", 170, "e"),
        ):
            self.ep_tree.heading(c, text=t, anchor=a, command=lambda col=c: self._sort_table(self.ep_tree, col))
            self.ep_tree.column(c, width=w, minwidth=65, anchor=a, stretch=(c == "endpoint"))
        ep_sy.pack(side="right", fill="y")
        self.ep_tree.pack(fill="both", expand=True)
        self.ep_tree.bind("<Double-1>", self._filter_from_endpoint_row)

        cv_card, cv_body = self._card(split, "CONVERSATIONS (SIZE, SHARE, AVG PACKET, DIRECTION & DURATION)", "Double-click a stream to filter", C["VIOLET"])
        split.add(cv_card, weight=1)

        cv_cols = ("a", "b", "transport", "packets", "bytes", "share", "avg", "dir", "dur")
        self.cv_tree = ttk.Treeview(cv_body, columns=cv_cols, show="headings", height=8)
        cv_sy = ttk.Scrollbar(cv_body, orient="vertical", command=self.cv_tree.yview)
        self.cv_tree.configure(yscrollcommand=cv_sy.set)
        for c, t, w, a in (
            ("a", "Endpoint A", 175, "w"),
            ("b", "Endpoint B", 175, "w"),
            ("transport", "Proto", 68, "center"),
            ("packets", "Pkts", 65, "e"),
            ("bytes", "Convo Size", 102, "e"),
            ("share", "Share", 66, "e"),
            ("avg", "Avg Pkt", 78, "e"),
            ("dir", "A->B / B->A", 148, "e"),
            ("dur", "Duration", 84, "e"),
        ):
            self.cv_tree.heading(c, text=t, anchor=a, command=lambda col=c: self._sort_table(self.cv_tree, col))
            self.cv_tree.column(c, width=w, minwidth=58, anchor=a, stretch=(c in ("a", "b")))
        cv_sy.pack(side="right", fill="y")
        self.cv_tree.pack(fill="both", expand=True)
        self.cv_tree.bind("<Double-1>", self._filter_from_conv_row)

        return page

    def _filter_from_endpoint_row(self, event=None):
        sel = self.ep_tree.selection()
        if not sel:
            return
        ip = self.ep_tree.item(sel[0], "values")[0]
        self.quick_filter_var.set(str(ip))
        self._on_filter_key_release()
        self._apply_all_filters()
        self._switch_page("packets")

    def _filter_from_conv_row(self, event=None):
        sel = self.cv_tree.selection()
        if not sel:
            return
        vals = self.cv_tree.item(sel[0], "values")
        ip_a = str(vals[0]).split(":")[0]
        self.quick_filter_var.set(ip_a)
        self._on_filter_key_release()
        self._apply_all_filters()
        self._switch_page("packets")

    # ── Page 4: Report & Export Studio ─────────────────────────────────

    def _build_reports_page(self, parent) -> tk.Frame:
        C = self.C
        page = tk.Frame(parent, bg=C["BG"], padx=16, pady=12)

        top = tk.Frame(page, bg=C["BG"])
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="Forensic Report Studio", font=(UI_FONT, 12, "bold"),
                 fg=C["TEXT"], bg=C["BG"]).pack(side="left")

        btns = tk.Frame(top, bg=C["BG"])
        btns.pack(side="right")
        self._mk_button(btns, "Open in Wireshark", self._open_in_wireshark,
                        kind="ghost", padx=12, pady=5).pack(side="left", padx=(0, 6))
        self._mk_button(btns, "Copy to Clipboard", self._copy_report_clipboard,
                        kind="ghost", padx=12, pady=5).pack(side="left", padx=(0, 6))
        self._mk_button(btns, "Save Report…", self._save_current_report,
                        kind="primary", padx=14, pady=5).pack(side="left")

        fmt_bar = tk.Frame(page, bg=C["BG"])
        fmt_bar.pack(fill="x", pady=(0, 10))
        tk.Label(fmt_bar, text="PREVIEW FORMAT", font=(UI_FONT, 7, "bold"),
                 fg=C["TEXT_DIM"], bg=C["BG"]).pack(side="left", padx=(0, 10))

        self._fmt_buttons: dict[str, tk.Button] = {}
        for fmt, label in (("markdown", "Markdown (.md)"), ("text", "Plain Text (.txt)"),
                           ("json", "JSON (.json)"), ("csv", "CSV (.csv)")):
            b = self._mk_button(fmt_bar, label, lambda f=fmt: self._set_report_format(f),
                                kind="chip", padx=12, pady=4, font=(UI_FONT, 8, "bold"))
            b.pack(side="left", padx=(0, 6))
            self._fmt_buttons[fmt] = b
        self._sync_fmt_buttons()

        card, body = self._card(
            page,
            "GENERATED EVIDENCE REPORT",
            "Aligned tables · SHA-256 · packet sizes · throughput · conversation sizes & direction · ports & flags",
            C["EMERALD"],
        )
        card.pack(fill="both", expand=True)

        wrap = tk.Frame(body, bg=C["ROW_BASE"])
        wrap.pack(fill="both", expand=True)
        ry = ttk.Scrollbar(wrap, orient="vertical")
        rx = ttk.Scrollbar(wrap, orient="horizontal")
        self.report_preview_text = tk.Text(
            wrap, bg=C["ROW_BASE"], fg=C["TEXT"], font=(self.mono_font, 9), relief="flat",
            padx=14, pady=12, wrap="none", bd=0, highlightthickness=0,
            selectbackground=C["ROW_SEL_BG"], selectforeground=C["ROW_SEL_FG"],
            yscrollcommand=ry.set, xscrollcommand=rx.set,
        )
        ry.config(command=self.report_preview_text.yview)
        rx.config(command=self.report_preview_text.xview)
        ry.pack(side="right", fill="y")
        rx.pack(side="bottom", fill="x")
        self.report_preview_text.pack(fill="both", expand=True)

        return page

    def _sync_fmt_buttons(self):
        C = self.C
        cur = self.report_fmt_var.get()
        for fmt, btn in self._fmt_buttons.items():
            active = (fmt == cur)
            bg = C["PRIMARY"] if active else C["ELEV"]
            fg = C["PRIMARY_FG"] if active else C["TEXT_MUTED"]
            hov = C["PRIMARY_HOV"] if active else C["ELEV_HI"]
            btn.configure(bg=bg, fg=fg, activebackground=hov, activeforeground=fg)
            btn.bind("<Enter>", lambda e, b=btn, h=hov: b.configure(bg=h))
            btn.bind("<Leave>", lambda e, b=btn, c=bg: b.configure(bg=c))

    def _set_report_format(self, fmt: str):
        self.report_fmt_var.set(fmt)
        self._sync_fmt_buttons()
        if self.report:
            self._update_report_preview(self.report)

    def _copy_report_clipboard(self):
        if not self.report:
            return
        rendered = render_report(self.report, self.report_fmt_var.get())
        self.root.clipboard_clear()
        self.root.clipboard_append(rendered)
        self.bot_status.configure(text=f"Copied {self.report_fmt_var.get().upper()} report to clipboard.")

    def _save_current_report(self):
        fmt = self.report_fmt_var.get()
        ext = {"markdown": ".md", "text": ".txt", "json": ".json", "csv": ".csv"}[fmt]
        self._export(fmt, ext)

    # ── Bottom Status Bar ──────────────────────────────────────────────

    def _build_bottom_bar(self):
        C = self.C
        tk.Frame(self.root, bg=C["BORDER"], height=1).pack(fill="x", side="bottom")
        bot = tk.Frame(self.root, bg=C["PANEL_BG"], height=28)
        bot.pack(fill="x", side="bottom")
        bot.pack_propagate(False)

        self.bot_status = tk.Label(bot, text="Ready", font=(UI_FONT, 8),
                                   fg=C["TEXT_MUTED"], bg=C["PANEL_BG"])
        self.bot_status.pack(side="left", padx=14)

        eng_box = tk.Frame(bot, bg=C["PANEL_BG"])
        eng_box.pack(side="right", padx=14)
        tk.Label(eng_box, text=AUTHOR_LINE, font=(UI_FONT, 8),
                 fg=C["TEXT_DIM"], bg=C["PANEL_BG"]).pack(side="right")

        if scapy_available():
            tk.Label(eng_box, text="  |  ", font=(UI_FONT, 8), fg=C["BORDER_HI"], bg=C["PANEL_BG"]).pack(side="right")
            eng_lbl = tk.Label(eng_box, text="Engine: Built-in", font=(UI_FONT, 8, "bold"),
                               fg=C["TEXT"], bg=C["PANEL_BG"], cursor="hand2")
            eng_lbl.pack(side="right")
            self._eng_lbl = eng_lbl
            eng_lbl.bind("<Button-1>", self._toggle_engine)

    def _toggle_engine(self, event=None):
        new_eng = "scapy" if self.engine.get() == "builtin" else "builtin"
        self.engine.set(new_eng)
        self._eng_lbl.configure(text=f"Engine: {'Scapy' if new_eng == 'scapy' else 'Built-in'}")
        if self.capture_path and Path(self.capture_path).is_file():
            self._load_file(self.capture_path)

    def _init_sash(self):
        try:
            height = self.main_paned.winfo_height()
            if height > 320:
                self.main_paned.sashpos(0, int(height * 0.56))
        except Exception:
            pass

    def _animate_pulse(self):
        if self.is_live:
            self._pulse_phase = (self._pulse_phase + 1) % 2
            self.pulse_dot.configure(fg=self.C["CRIMSON"] if self._pulse_phase else self.C["CRIMSON_BG"])
        self.root.after(450, self._animate_pulse)

    # ════════════════════════════════════════════════════════════════════
    # INTERFACES & FILE LOADING
    # ════════════════════════════════════════════════════════════════════

    def _init_interfaces(self):
        if not HAS_INTEGRATIONS:
            self.selected_iface_label.set("TShark not detected (offline PCAP mode)")
            return

        def task():
            try:
                tshark = find_tshark()
                ifaces = list_interfaces(tshark)
                self.live_interfaces_cache = ifaces
                best_idx = detect_best_interface(ifaces)

                def update_ui():
                    options = [
                        format_interface_label(num, name, is_best=(idx == best_idx))
                        for idx, (num, name) in enumerate(ifaces)
                    ]
                    self.live_iface_options = options
                    self.iface_combo.configure(values=options)
                    if options:
                        self.selected_iface_label.set(options[best_idx])
                        self.selected_iface_num.set(ifaces[best_idx][0])
                        self.iface_combo.selection_clear()
                        self.bot_status.configure(text=f"Active adapter: {options[best_idx]}")

                self.root.after(0, update_ui)
            except Exception:
                self.root.after(0, lambda: self.selected_iface_label.set("No live adapters detected"))

        threading.Thread(target=task, daemon=True).start()

    def _on_iface_combo_changed(self, event=None):
        val = self.selected_iface_label.get().strip()
        num = extract_iface_num(val)
        self.iface_combo.selection_clear()
        if num:
            self.selected_iface_num.set(num)
            self.bot_status.configure(text=f"Selected adapter: {val}")

    def _auto_load_default(self):
        sample = find_sample_pcap()
        if sample and Path(sample).is_file():
            self._load_file(sample)
        else:
            self.bot_status.configure(text="Ready. Open a PCAP/PCAPNG file or start live capture.")

    def _browse_file(self):
        p = filedialog.askopenfilename(
            title="Open Capture File",
            filetypes=[("Network Captures (*.pcap, *.pcapng)", "*.pcap *.pcapng"), ("All Files", "*.*")],
        )
        if p:
            self._load_file(p)

    def _load_file(self, path: str):
        if self.is_live:
            self._stop_live_capture()
        C = self.C
        self.capture_path = path
        self.live_saved_pcapng = None
        self.bot_status.configure(text=f"Loading {Path(path).name}…")
        self.root.update_idletasks()
        try:
            reader = iter_capture if self.engine.get() == "builtin" else iter_capture_scapy
            packets = [decode_packet(raw, idx) for idx, raw in enumerate(reader(path), start=1)]
            self.all_packets = packets
            self.filtered_packets = list(packets)
            self._set_pill_state("OFFLINE", C["EMERALD"], C["EMERALD_BG"], C["EMERALD_TXT"])
            self._apply_all_filters()
            self.bot_status.configure(text=f"Loaded {len(packets):,} packets from {Path(path).name}.")
        except Exception as exc:
            messagebox.showerror("Capture Read Error", f"Could not read {Path(path).name}:\n{exc}")
            self.bot_status.configure(text=f"Error reading {Path(path).name}")

    def _set_pill_state(self, label: str, dot_color: str, bg: str, fg: str):
        self.status_pill.configure(bg=bg)
        self.pulse_dot.configure(fg=dot_color, bg=bg)
        self.status_pill_lbl.configure(text=label, fg=fg, bg=bg)

    # ════════════════════════════════════════════════════════════════════
    # FILTERING ENGINE
    # ════════════════════════════════════════════════════════════════════

    def _resolve_filter_time(self, raw_value: str) -> Optional[float]:
        """Parse capture-relative seconds (e.g. '1', '3.5s'), 'HH:MM:SS', Unix epoch, or ISO UTC."""
        text = (raw_value or "").strip()
        if not text:
            return None

        times = [p.timestamp for p in self.all_packets if p.timestamp is not None]
        t_min = min(times) if times else None
        t_max = max(times) if times else None

        # 1. Relative offset in seconds from capture start (e.g. '1', '3', '5s', '+2.5s')
        m_rel = re.fullmatch(r"(\+)?\s*(\d+(?:\.\d+)?)\s*(s|sec|secs|seconds?)?", text, flags=re.IGNORECASE)
        if m_rel:
            has_plus, num_str, has_unit = m_rel.group(1), m_rel.group(2), m_rel.group(3)
            val = float(num_str)
            if t_min is not None and (has_plus or has_unit or (t_min >= 1_000_000_000 and val < 1_000_000_000)):
                return t_min + val
            if has_plus or has_unit:
                return val

        # 2. Clock time matching the table's 'Time (UTC)' column (e.g. '10:00:05' or '10:00:05.250')
        m_clk = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?Z?", text, flags=re.IGNORECASE)
        if m_clk and t_min is not None:
            hh, mm = int(m_clk.group(1)), int(m_clk.group(2))
            ss = int(m_clk.group(3)) if m_clk.group(3) is not None else 0
            frac = m_clk.group(4) or "0"
            micro = int((frac + "000000")[:6])
            if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
                raise ValueError(f"Invalid clock time {raw_value!r}.")
            base_date = datetime.fromtimestamp(t_min, timezone.utc).date()
            dt_val = datetime(base_date.year, base_date.month, base_date.day, hh, mm, ss, micro, tzinfo=timezone.utc)
            ts = dt_val.timestamp()
            if t_max is not None and ts < t_min - 43200 and (t_max - t_min) < 86400:
                ts += 86400
            return ts

        # 3. Full ISO-8601 UTC or Unix epoch timestamp
        return parse_time(text)

    def _apply_all_filters(self):
        if not self.all_packets:
            return
        q = self.quick_filter_var.get().strip()
        parsed = parse_filter_query(q)

        protocol_filter = parsed["protocol"] or (self.filt_protocol.get().strip() or None)
        endpoint_filter = parsed["endpoint"] or (self.filt_endpoint.get().strip() or None)
        port_filter = parsed["port"] or (int(self.filt_port.get().strip()) if self.filt_port.get().strip().isdigit() else None)
        source_filter = parsed["source"] or (self.filt_src_ip.get().strip() or None)
        dest_filter = parsed["destination"] or (self.filt_dst_ip.get().strip() or None)

        try:
            start = self._resolve_filter_time(self.filt_start.get())
            end = self._resolve_filter_time(self.filt_end.get())
            if start is not None and end is not None and start > end:
                raise ValueError("Start time must be earlier than or equal to End time.")
        except ValueError as exc:
            self.bot_status.configure(text=f"Filter time error: {exc}")
            self.filter_audit_lbl.configure(text=f"Time error: {exc}", fg=self.C["CRIMSON_TXT"])
            return

        matched, meta = filter_packets(
            iter(self.all_packets),
            start=start, end=end,
            endpoint=endpoint_filter,
            protocol=protocol_filter,
            port=port_filter,
            source=source_filter,
            destination=dest_filter,
        )

        if self.filt_src_port.get().strip().isdigit():
            sp = int(self.filt_src_port.get().strip())
            matched = [p for p in matched if p.src_port == sp]
            meta["filters"]["source_port"] = sp
        if self.filt_dst_port.get().strip().isdigit():
            dp = int(self.filt_dst_port.get().strip())
            matched = [p for p in matched if p.dst_port == dp]
            meta["filters"]["dest_port"] = dp

        low_t, hi_t = self.filt_port_range_from.get().strip(), self.filt_port_range_to.get().strip()
        if low_t.isdigit() or hi_t.isdigit():
            low = int(low_t) if low_t.isdigit() else 0
            hi = int(hi_t) if hi_t.isdigit() else 65535
            matched = [p for p in matched if (p.src_port is not None and low <= p.src_port <= hi) or (p.dst_port is not None and low <= p.dst_port <= hi)]
            meta["filters"]["port_range"] = f"{low}-{hi}"

        sel_protos = [p for p, v in self.proto_checks.items() if v.get()]
        if sel_protos:
            matched = [p for p in matched if any(sp.casefold() in p.dominant_protocol.casefold() or any(sp.casefold() in ly.casefold() for ly in p.layers) for sp in sel_protos)]
            meta["filters"]["protocols"] = sel_protos

        active_flags = set(parsed["flags"]) | {f for f, v in self.tcp_flags.items() if v.get()}
        if active_flags:
            matched = [p for p in matched if p.tcp_flags and active_flags.issubset(set(p.tcp_flags.split(",")))]
            meta["filters"]["tcp_flags"] = sorted(active_flags)

        if self.filt_min_size.get().strip().isdigit():
            ms = int(self.filt_min_size.get().strip())
            matched = [p for p in matched if p.wire_length >= ms]
            meta["filters"]["min_wire_bytes"] = ms
        if self.filt_max_size.get().strip().isdigit():
            ms = int(self.filt_max_size.get().strip())
            matched = [p for p in matched if p.wire_length <= ms]
            meta["filters"]["max_wire_bytes"] = ms

        if self.filt_invert.get():
            matched_ids = {p.index for p in matched}
            matched = [p for p in self.all_packets if p.index not in matched_ids]
            meta["filters"]["inverted"] = True

        meta["matched_packets"] = len(matched)
        self.filtered_packets = matched
        self.filter_meta = meta

        source_for_report = self.live_saved_pcapng or self.capture_path or "capture"
        report = summarize(matched, source_for_report, meta)
        report["tool"] = {"name": APP_NAME, "authors": list(AUTHORS)}
        report["analysis_engine"] = (
            "Built-in Python parser" if self.engine.get() == "builtin"
            else f"Scapy {scapy_version() or 'reader'}"
        )
        self.report = report

        self._populate_packet_table(matched, is_filtered=bool(meta.get("filters")))
        self._update_match_banner(matched, len(self.all_packets), meta)
        self._update_sidebar_summary(matched)
        self._update_dashboard_view(report)
        self._update_endpoints_view(report)
        self._update_report_preview(report)
        self._sync_chip_state()

    def _clear_all_filters(self):
        self.quick_filter_var.set("")
        self._on_filter_key_release()
        self.preset_var.set(PRESET_LABELS[0])
        for var in (
            self.filt_start, self.filt_end, self.filt_src_ip, self.filt_dst_ip,
            self.filt_endpoint, self.filt_protocol, self.filt_port,
            self.filt_src_port, self.filt_dst_port,
            self.filt_port_range_from, self.filt_port_range_to,
            self.filt_min_size, self.filt_max_size,
        ):
            var.set("")
        self.filt_invert.set(False)
        for var in self.tcp_flags.values():
            var.set(False)
        for var in self.proto_checks.values():
            var.set(False)
        self._apply_all_filters()

    def _on_preset_selected(self, event=None):
        choice = self.preset_var.get()
        spec = dict(next((s for label, s in PRESET_SPECS if label == choice), {}))
        self._clear_all_filters()
        self.preset_var.set(choice)
        if spec.get("quick"):
            self.quick_filter_var.set(spec["quick"])
        if spec.get("protocol"):
            self.filt_protocol.set(spec["protocol"])
        if spec.get("port"):
            self.filt_port.set(spec["port"])
        if spec.get("endpoint"):
            self.filt_endpoint.set(spec["endpoint"])
        if spec.get("port_from"):
            self.filt_port_range_from.set(spec["port_from"])
        if spec.get("port_to"):
            self.filt_port_range_to.set(spec["port_to"])
        if spec.get("flag"):
            self.tcp_flags[spec["flag"]].set(True)
        if spec.get("min_size"):
            self.filt_min_size.set(spec["min_size"])
        if spec.get("max_size"):
            self.filt_max_size.set(spec["max_size"])
        self._on_filter_key_release()
        self._apply_all_filters()

    # ════════════════════════════════════════════════════════════════════
    # RENDERING (ALIGNED GRAPHICS, BARS & TABLES)
    # ════════════════════════════════════════════════════════════════════

    def _update_sidebar_summary(self, matched: list[Packet]):
        src = self.live_saved_pcapng or self.capture_path
        name = Path(src).name if src and Path(src).exists() else (src or "No capture loaded")
        tot_b = sum(p.wire_length for p in matched)
        self.sb_file_lbl.configure(text=name)
        self.sb_meta_lbl.configure(text=f"{len(matched):,} pkts · {_human_bytes(tot_b)}")

    def _update_match_banner(self, matched: list[Packet], total: int, meta: dict[str, Any]):
        C = self.C
        cnt = len(matched)
        pct = (cnt / total * 100) if total else 0
        tot_bytes = sum(p.wire_length for p in matched)

        if self.is_live:
            elapsed = time.monotonic() - self.live_start_time
            self.match_count_lbl.configure(
                text=f"●  Live · {cnt:,} packets · {elapsed:.0f}s · {_human_bytes(tot_bytes)}",
                fg=C["CRIMSON"],
            )
            self.filter_audit_lbl.configure(text=f"Streaming from {self.capture_path}", fg=C["CRIMSON_TXT"])
            return

        f_used = meta.get("filters", {})
        if f_used:
            parts = []
            for k, v in f_used.items():
                if k in ("start", "end") and isinstance(v, (int, float)):
                    parts.append(f"{k}={_table_time(v)} UTC")
                else:
                    parts.append(f"{k}={v}")
            f_str = " · ".join(parts)
            self.match_count_lbl.configure(
                text=f"●  {cnt:,} of {total:,} packets ({pct:.1f}%) · {_human_bytes(tot_bytes)}",
                fg=C["AMBER"],
            )
            self.filter_audit_lbl.configure(text=f"Active: {f_str}", fg=C["TEXT_MUTED"])
        else:
            self.match_count_lbl.configure(
                text=f"●  {cnt:,} packets · {_human_bytes(tot_bytes)}",
                fg=C["EMERALD"],
            )
            self.filter_audit_lbl.configure(text="No filters · showing all traffic", fg=C["TEXT_DIM"])

    def _packet_row_values(self, pkt: Packet, status: str) -> tuple[tuple[Any, ...], str]:
        proto = pkt.dominant_protocol
        tag = proto if proto in self.P else ("default_alt" if pkt.index % 2 else "default")
        if proto == "TCP" and pkt.tcp_flags:
            if "RST" in pkt.tcp_flags:
                tag = "TCP_RST"
            elif "SYN" in pkt.tcp_flags and "ACK" not in pkt.tcp_flags:
                tag = "TCP_SYN"
        info = pkt.detail or pkt.application or pkt.transport or ""
        if pkt.tcp_flags and pkt.tcp_flags != "none":
            info = f"[{pkt.tcp_flags}] {info}"
        return (
            pkt.index, status, _table_time(pkt.timestamp),
            pkt.src or "—", pkt.dst or "—", proto, pkt.wire_length, info,
        ), tag

    def _populate_packet_table(self, packets: list[Packet], is_filtered: bool = False):
        tree = self.pkt_tree
        tree.delete(*tree.get_children())
        status = "MATCH" if is_filtered else "ALL"
        for pkt in packets:
            vals, tag = self._packet_row_values(pkt, status)
            tree.insert("", "end", iid=str(pkt.index), values=vals, tags=(tag,))
        if packets and not self.is_live:
            first_iid = str(packets[0].index)
            tree.selection_set(first_iid)
            tree.see(first_iid)
            self._display_packet_inspector(packets[0])
        elif not packets:
            self._clear_inspector()

    def _on_packet_clicked(self, event=None):
        sel = self.pkt_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        pkt = next((p for p in self.all_packets if p.index == idx), None)
        if pkt:
            self._display_packet_inspector(pkt)

    def _display_packet_inspector(self, pkt: Packet):
        text = self.layer_text
        text.configure(state="normal")
        text.delete("1.0", "end")

        def add(line: str = "", tag: Optional[str] = None):
            text.insert("end", line + "\n", tag or ())

        def field(label: str, value: Any, vtag: str = "v"):
            text.insert("end", f"  {label:<15}", "k")
            text.insert("end", f"{value}\n", vtag)

        def section(title: str, right: str = ""):
            add()
            text.insert("end", f"▸ {title}", "h")
            if right:
                text.insert("end", f"   {right}", "note")
            text.insert("end", "\n")
            add("  " + "─" * 44, "rule")

        text.insert("end", f"FRAME #{pkt.index}   ", "h")
        text.insert("end", f"[{pkt.dominant_protocol}]\n", "badge")
        field("Wire length", f"{pkt.wire_length} bytes ({pkt.wire_length * 8} bits)")
        field("Captured", f"{pkt.captured_length} bytes")
        field("Arrival UTC", _iso(pkt.timestamp))

        section("NETWORK", pkt.network or "not decoded")
        field("Source IP", pkt.src or "—")
        field("Dest IP", pkt.dst or "—")

        section("TRANSPORT", pkt.transport or "not decoded")
        field("Source port", pkt.src_port if pkt.src_port is not None else "—")
        field("Dest port", pkt.dst_port if pkt.dst_port is not None else "—")
        field("TCP flags", pkt.tcp_flags or "—")

        section("APPLICATION", pkt.dominant_protocol)
        field("Protocol", pkt.application or "header / signature not matched")
        field("Details", pkt.detail or "—")
        field("Layer stack", " → ".join(pkt.layers) if pkt.layers else pkt.dominant_protocol)
        text.configure(state="disabled")

        raw_bytes = getattr(pkt, "raw_data", None)
        hex_text = self.hex_text
        hex_text.configure(state="normal")
        hex_text.delete("1.0", "end")
        if raw_bytes:
            for line in _format_hexdump(raw_bytes).splitlines():
                if line.startswith("...") or line.startswith("(no "):
                    hex_text.insert("end", line + "\n", "note")
                    continue
                offset, rest = line[:4], line[4:]
                bar = rest.find("|")
                if bar >= 0:
                    hex_text.insert("end", offset, "off")
                    hex_text.insert("end", rest[:bar], "hex")
                    hex_text.insert("end", rest[bar:] + "\n", "asc")
                else:
                    hex_text.insert("end", line + "\n", "hex")
        else:
            hex_text.insert("end", f"LIVE FRAME #{pkt.index}\n", "h")
            hex_text.insert(
                "end",
                f"{pkt.dominant_protocol} · {pkt.wire_length} B · {pkt.transport}\n"
                f"{pkt.src}:{pkt.src_port or ''} → {pkt.dst}:{pkt.dst_port or ''}\n"
                f"flags: {pkt.tcp_flags or 'none'}\n\n", "hex",
            )
            hex_text.insert(
                "end",
                "Click 'Wireshark' in the top bar after stopping capture to inspect full raw packet bytes.",
                "note",
            )
        hex_text.configure(state="disabled")

    def _clear_inspector(self):
        self.layer_text.configure(state="normal")
        self.layer_text.delete("1.0", "end")
        self.layer_text.insert("1.0", "No matching packets to inspect.\n", "h")
        self.layer_text.insert("end", "Adjust or clear the filters above.", "note")
        self.layer_text.configure(state="disabled")

        self.hex_text.configure(state="normal")
        self.hex_text.delete("1.0", "end")
        self.hex_text.insert("1.0", "No raw bytes available.", "note")
        self.hex_text.configure(state="disabled")

    # ── Dashboard Rendering (Pixel-Aligned Graphics & Bars) ────────────

    def _kpi_card(self, parent, label: str, value: str, sub: str, color: str):
        C = self.C
        card = tk.Frame(parent, bg=C["CARD_BG"], highlightbackground=C["BORDER"], highlightthickness=1)
        tk.Frame(card, bg=color, height=3).pack(fill="x")
        inner = tk.Frame(card, bg=C["CARD_BG"], padx=14, pady=10)
        inner.pack(fill="both", expand=True)
        tk.Label(inner, text=label, font=(UI_FONT, 7, "bold"), fg=C["TEXT_DIM"], bg=C["CARD_BG"], anchor="w").pack(fill="x")
        tk.Label(inner, text=value, font=(UI_FONT, 17, "bold"), fg=C["TEXT"], bg=C["CARD_BG"], anchor="w").pack(fill="x", pady=(2, 1))
        tk.Label(inner, text=sub, font=(UI_FONT, 8), fg=C["TEXT_MUTED"], bg=C["CARD_BG"], anchor="w").pack(fill="x")
        return card

    def _draw_sparkline(self, canvas: tk.Canvas, packets: list[Packet]):
        C = self.C
        canvas.delete("all")
        w = max(260, canvas.winfo_width())
        h = max(92, canvas.winfo_height())

        times = [p.timestamp for p in packets if p.timestamp is not None]
        if len(times) < 2:
            canvas.create_text(w // 2, h // 2, text="Not enough timestamped packets for timeline",
                               fill=C["TEXT_DIM"], font=(UI_FONT, 8))
            return

        t_min, t_max = min(times), max(times)
        span = max(t_max - t_min, 0.001)
        buckets = 40
        counts = [0] * buckets
        for t in times:
            counts[min(buckets - 1, int((t - t_min) / span * buckets))] += 1

        max_c = max(counts) or 1
        pad_left, pad_right, pad_top, pad_bot = 42, 14, 14, 22
        plot_w = max(40, w - pad_left - pad_right)
        plot_h = max(30, h - pad_top - pad_bot)

        # Horizontal grid + Y-axis labels
        for frac, val_lbl in ((0.0, "0"), (0.5, str(max_c // 2)), (1.0, str(max_c))):
            y = pad_top + plot_h * (1.0 - frac)
            canvas.create_line(pad_left, y, w - pad_right, y, fill=C["BORDER"], dash=(2, 4))
            canvas.create_text(pad_left - 6, y, text=val_lbl, anchor="e", fill=C["TEXT_DIM"], font=(self.mono_font, 7))

        # Crisp vertical bars + smooth trend line
        bar_w = max(2, (plot_w / buckets) - 2)
        pts = []
        for i, c in enumerate(counts):
            cx = pad_left + (i + 0.5) * (plot_w / buckets)
            cy = pad_top + plot_h * (1.0 - c / max_c)
            pts.append((cx, cy))
            if c > 0:
                canvas.create_rectangle(
                    cx - bar_w / 2, cy, cx + bar_w / 2, pad_top + plot_h,
                    fill=C["SPARK_FILL"], outline="",
                )

        if len(pts) >= 2:
            canvas.create_line(*[x for p in pts for x in p], fill=C["SPARK_LINE"], width=2)

        px, py = pts[counts.index(max_c)]
        canvas.create_oval(px - 3.5, py - 3.5, px + 3.5, py + 3.5, fill=C["EMERALD"], outline=C["CARD_BG"], width=1)

        # Clean X-axis labels
        canvas.create_text(pad_left, h - 7, text=_table_time(t_min), anchor="w", fill=C["TEXT_DIM"], font=(self.mono_font, 7))
        canvas.create_text(w - pad_right, h - 7, text=f"Peak {max_c} pkts/bin  ·  {_table_time(t_max)}",
                           anchor="e", fill=C["TEXT_DIM"], font=(self.mono_font, 7))

    def _bar_row(self, parent, row: int, label: str, value_text: str, fraction: float, color: str, label_color=None,
                 label_w: int = 18, val_w: int = 24):
        """Render a strictly aligned label | progress bar | right-aligned value row."""
        C = self.C
        lbl_str = label if len(label) <= label_w else label[:label_w - 1] + "…"
        tk.Label(
            parent, text=lbl_str, font=(self.mono_font, 8, "bold"),
            fg=label_color or C["TEXT"], bg=C["CARD_BG"], anchor="w", width=label_w,
        ).grid(row=row, column=0, sticky="w", pady=4)

        track = tk.Frame(parent, bg=C["ELEV"], height=9)
        track.grid(row=row, column=1, sticky="ew", padx=12, pady=4)
        track.grid_propagate(False)
        tk.Frame(track, bg=color).place(x=0, y=0, relwidth=max(0.015, min(1.0, fraction)), relheight=1)

        tk.Label(
            parent, text=value_text, font=(self.mono_font, 8),
            fg=C["TEXT_MUTED"], bg=C["CARD_BG"], anchor="e", width=val_w,
        ).grid(row=row, column=2, sticky="e", pady=4)

    def _update_dashboard_view(self, report: dict[str, Any]):
        C = self.C
        inner = self.dash_inner
        for child in inner.winfo_children():
            child.destroy()

        cap = report.get("capture", {})
        pstats = report.get("packet_stats") or {}
        content = tk.Frame(inner, bg=C["BG"], padx=16, pady=12)
        content.pack(fill="both", expand=True)

        head = tk.Frame(content, bg=C["BG"])
        head.pack(fill="x", pady=(0, 12))
        tk.Label(head, text="Investigation Dashboard", font=(UI_FONT, 13, "bold"), fg=C["TEXT"], bg=C["BG"]).pack(side="left")
        tk.Label(head, text=f"   {cap.get('file', 'capture')}  ·  {report.get('analysis_engine', 'Built-in')}",
                 font=(UI_FONT, 8), fg=C["TEXT_DIM"], bg=C["BG"]).pack(side="left", pady=(3, 0))

        # 5 KPI Cards
        stats = tk.Frame(content, bg=C["BG"])
        stats.pack(fill="x")
        for col in range(5):
            stats.grid_columnconfigure(col, weight=1, uniform="kpi")

        avg_b = pstats.get("avg_bytes", 0)
        kbps = pstats.get("kbps")
        rate_sub = f"{kbps} kbps · avg {avg_b} B/pkt" if kbps is not None else f"avg {avg_b} B/pkt"
        dur = cap.get("duration_seconds")
        kpis = [
            ("PACKETS", f"{cap.get('packets_analyzed', 0):,}", "matched by filters", C["TEXT"]),
            ("WIRE VOLUME", _human_bytes(cap.get("wire_bytes", 0)), rate_sub, C["TEAL"]),
            ("CONVERSATIONS", f"{report.get('conversation_count', 0):,}", "bidirectional streams", C["EMERALD"]),
            ("ENDPOINTS", f"{len(report.get('endpoints', [])):,}", "unique hosts", C["VIOLET"]),
            ("TIME SPAN", f"{dur:.2f}s" if dur is not None else "—", "capture duration", C["AMBER"]),
        ]
        for col, (lbl, val, sub, color) in enumerate(kpis):
            self._kpi_card(stats, lbl, val, sub, color).grid(
                row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 5, 0 if col == 4 else 5)
            )

        if not cap.get("packets_analyzed"):
            empty, ebody = self._card(content, "NO MATCHING PACKETS", "", C["AMBER"])
            empty.pack(fill="x", pady=(12, 0))
            tk.Label(ebody, text="No packets match your current filter criteria.",
                     font=(UI_FONT, 9), fg=C["TEXT_MUTED"], bg=C["CARD_BG"], anchor="w").pack(fill="x")
            return

        # Timeline Sparkline
        tl_card, tl_body = self._card(content, "TRAFFIC ACTIVITY TIMELINE", "Packet bursts across capture window", C["TEXT"])
        tl_card.pack(fill="x", pady=(12, 0))
        spark = tk.Canvas(tl_body, bg=C["CARD_BG"], height=102, highlightthickness=0)
        spark.pack(fill="x", expand=True)
        pkts_snap = list(self.filtered_packets)
        spark.bind("<Configure>", lambda e, c=spark, ps=pkts_snap: self._draw_sparkline(c, ps))
        self.root.after(40, lambda c=spark, ps=pkts_snap: self._draw_sparkline(c, ps) if c.winfo_exists() else None)

        # Protocol Distribution
        protos = report.get("protocol_counts", [])
        total_pkts = max(1, cap.get("packets_analyzed", 1))
        p_card, p_body = self._card(content, "PROTOCOL DISTRIBUTION", f"{len(protos)} detected protocols", C["VIOLET"])
        p_card.pack(fill="x", pady=(12, 0))

        stack = tk.Frame(p_body, bg=C["ELEV"], height=10)
        stack.pack(fill="x", pady=(2, 10))
        stack.pack_propagate(False)
        x_pos = 0.0
        for p in protos[:8]:
            frac = p["packets"] / total_pkts
            color = self.P.get(p["protocol"], {}).get("dot", C["TEXT_MUTED"])
            tk.Frame(stack, bg=color).place(relx=x_pos, rely=0, relwidth=max(0.008, frac), relheight=1)
            x_pos += frac

        bars_frame = tk.Frame(p_body, bg=C["CARD_BG"])
        bars_frame.pack(fill="x")
        bars_frame.grid_columnconfigure(1, weight=1)
        max_c = max((p["packets"] for p in protos), default=1) or 1
        for row, p in enumerate(protos[:8]):
            color = self.P.get(p["protocol"], {}).get("dot", C["TEXT_MUTED"])
            pct = p["packets"] / total_pkts * 100
            vol = f" · {_human_bytes(p['bytes'])}" if "bytes" in p else ""
            self._bar_row(
                bars_frame, row, p["protocol"],
                f"{p['packets']:,} ({pct:4.1f}%){vol}",
                p["packets"] / max_c, color,
                label_color=self.P.get(p["protocol"], {}).get("fg", C["TEXT"]),
                label_w=16, val_w=26,
            )

        # Two-column: Top Conversations & Top Endpoints (both cleanly aligned)
        lower = tk.Frame(content, bg=C["BG"])
        lower.pack(fill="x", pady=(12, 0))
        lower.grid_columnconfigure(0, weight=1, uniform="low")
        lower.grid_columnconfigure(1, weight=1, uniform="low")

        cv_card, cv_body = self._card(lower, "TOP CONVERSATIONS (BY SIZE)", f"{report.get('conversation_count', 0):,} streams", C["EMERALD"])
        cv_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        convs = report.get("conversations", [])
        if convs:
            for c in convs[:6]:
                r = tk.Frame(cv_body, bg=C["SURFACE"], padx=10, pady=6, highlightbackground=C["BORDER"], highlightthickness=1)
                r.pack(fill="x", pady=3)
                tk.Label(r, text=f"{c['endpoint_a']}  ↔  {c['endpoint_b']}",
                         font=(self.mono_font, 8, "bold"), fg=C["TEXT"], bg=C["SURFACE"], anchor="w").pack(fill="x")
                dur_s = f" · {c['duration_seconds']:.2f}s" if c.get("duration_seconds") is not None else ""
                sh_s = f" ({c['share_percent']:.1f}%)" if c.get("share_percent") is not None else ""
                tk.Label(r, text=f"{c['transport']} · {_human_bytes(c['bytes'])}{sh_s} · {c['packets']:,} pkts{dur_s}",
                         font=(UI_FONT, 7), fg=C["TEXT_MUTED"], bg=C["SURFACE"], anchor="w").pack(fill="x")
        else:
            tk.Label(cv_body, text="No IP conversations in the filtered set.",
                     font=(UI_FONT, 8), fg=C["TEXT_DIM"], bg=C["CARD_BG"], anchor="w").pack(fill="x")

        ep_card, ep_body = self._card(lower, "TOP ENDPOINTS", f"{len(report.get('endpoints', [])):,} hosts", C["TEAL"])
        ep_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        endpoints = report.get("endpoints", [])
        if endpoints:
            max_b = max(ep["bytes"] for ep in endpoints) or 1
            ep_body.grid_columnconfigure(1, weight=1)
            for i, ep in enumerate(endpoints[:6]):
                sh = f" ({ep.get('share_percent', 0):.1f}%)"
                self._bar_row(ep_body, i, ep["endpoint"], _human_bytes(ep["bytes"]) + sh,
                              ep["bytes"] / max_b, C["TEAL"], label_w=18, val_w=18)
        else:
            tk.Label(ep_body, text="No IP endpoints found.", font=(UI_FONT, 8),
                     fg=C["TEXT_DIM"], bg=C["CARD_BG"], anchor="w").pack(fill="x")

        # Review Cues
        cue_card, cue_body = self._card(content, "REVIEW CUES", "Investigative prompts — not verdicts", C["AMBER"])
        cue_card.pack(fill="x", pady=(12, 0))
        for cue in report.get("review_cues", []):
            box = tk.Frame(cue_body, bg=C["AMBER_BG"], padx=12, pady=8, highlightbackground=C["AMBER"], highlightthickness=1)
            box.pack(fill="x", pady=3)
            tk.Label(box, text="▲  " + cue.get("observation", ""), font=(UI_FONT, 8, "bold"),
                     fg=C["AMBER_TXT"], bg=C["AMBER_BG"], anchor="w", justify="left", wraplength=880).pack(fill="x")
            tk.Label(box, text="Follow-up: " + cue.get("follow_up", ""), font=(UI_FONT, 8),
                     fg=C["TEXT_MUTED"], bg=C["AMBER_BG"], anchor="w", justify="left", wraplength=880).pack(fill="x", pady=(2, 0))

        tk.Label(
            content,
            text="Visible-header analysis only · TLS, QUIC & SSH payloads remain encrypted · Capture only authorized traffic (IT Act 2000, s.43 & s.66).",
            font=(UI_FONT, 7), fg=C["TEXT_DIM"], bg=C["BG"], anchor="w",
        ).pack(fill="x", pady=(12, 4))

    def _update_endpoints_view(self, report: dict[str, Any]):
        q = self.ep_search_var.get().strip().lower()
        self.ep_tree.delete(*self.ep_tree.get_children())
        for ep in report.get("endpoints", []):
            if q and q not in ep["endpoint"].lower():
                continue
            self.ep_tree.insert(
                "", "end",
                values=(
                    ep["endpoint"], f"{ep['packets']:,}", _human_bytes(ep["bytes"]),
                    f"{ep.get('share_percent', 0):.1f}%",
                    f"{ep['packets_sent']:,} / {_human_bytes(ep['bytes_sent'])}",
                    f"{ep['packets_received']:,} / {_human_bytes(ep['bytes_received'])}",
                ),
            )

        self.cv_tree.delete(*self.cv_tree.get_children())
        for c in report.get("conversations", []):
            if q and q not in c["endpoint_a"].lower() and q not in c["endpoint_b"].lower():
                continue
            dur = f"{c['duration_seconds']:.3f}s" if c.get("duration_seconds") is not None else "—"
            dir_s = f"{_human_bytes(c.get('bytes_a_to_b', 0))} / {_human_bytes(c.get('bytes_b_to_a', 0))}"
            self.cv_tree.insert(
                "", "end",
                values=(
                    c["endpoint_a"], c["endpoint_b"], c["transport"],
                    f"{c['packets']:,}", _human_bytes(c["bytes"]),
                    f"{c.get('share_percent', 0):.1f}%",
                    f"{c.get('avg_packet_bytes', 0)} B",
                    dir_s, dur,
                ),
            )

    def _update_report_preview(self, report: dict[str, Any]):
        try:
            rendered = render_report(report, self.report_fmt_var.get())
            self.report_preview_text.configure(state="normal")
            self.report_preview_text.delete("1.0", "end")
            self.report_preview_text.insert("1.0", rendered)
            self.report_preview_text.configure(state="disabled")
        except Exception:
            pass

    # ════════════════════════════════════════════════════════════════════
    # LIVE CAPTURE (STREAMS + RECORDS PCAPNG FOR WIRESHARK!)
    # ════════════════════════════════════════════════════════════════════

    @staticmethod
    def _parse_duration_text(raw: str) -> Optional[float]:
        """Parse capture duration like '5', '5s', '30 sec', or '∞' -> float seconds or None."""
        text = (raw or "").strip().lower()
        if not text or text in ("∞", "inf", "unlimited", "none", "manual"):
            return None
        text = re.sub(r"\s*(?:sec|secs|seconds?|s)\s*$", "", text).strip()
        val = float(text)
        if val <= 0:
            return None
        return val

    def _toggle_live_capture(self):
        if self.is_live:
            self._stop_live_capture()
        else:
            iface = self.selected_iface_num.get().strip() or extract_iface_num(self.selected_iface_label.get())
            if not iface:
                self._open_live_dialog()
                return
            try:
                dur = self._parse_duration_text(self.capture_dur_var.get())
            except ValueError:
                messagebox.showerror("Invalid Duration", f"Enter capture duration in seconds (e.g. 5 or 5s) or ∞ for manual stop.")
                return
            self._start_live_capture(iface, bpf_filter=None, duration=dur, promisc=False)

    def _open_live_dialog(self):
        C = self.C
        if not HAS_INTEGRATIONS:
            messagebox.showerror("TShark Not Found", "Live capture requires Wireshark / TShark with Npcap.")
            return
        if not self.live_interfaces_cache:
            try:
                self.live_interfaces_cache = list_interfaces(find_tshark())
            except Exception as exc:
                messagebox.showerror("Interface Error", f"Could not list capture interfaces:\n{exc}")
                return

        dlg = tk.Toplevel(self.root)
        dlg.title("Live Capture Settings")
        dlg.geometry("720x400")
        dlg.minsize(640, 360)
        dlg.configure(bg=C["BG"])
        dlg.transient(self.root)
        dlg.grab_set()
        self._apply_window_icon(dlg)
        _set_windows_titlebar_mode(dlg, self.theme_name == "dark")

        header = tk.Frame(dlg, bg=C["PANEL_BG"], padx=20, pady=14)
        header.pack(fill="x")
        tk.Label(header, text="Configure Live TShark Capture", font=(UI_FONT, 12, "bold"),
                 fg=C["TEXT"], bg=C["PANEL_BG"]).pack(anchor="w")
        tk.Label(header, text="Streams live packets and automatically records a PCAPNG so you can open it in Wireshark.",
                 font=(UI_FONT, 8), fg=C["TEXT_MUTED"], bg=C["PANEL_BG"]).pack(anchor="w", pady=(2, 0))
        tk.Frame(dlg, bg=C["BORDER"], height=1).pack(fill="x")

        body = tk.Frame(dlg, bg=C["BG"], padx=20, pady=16)
        body.pack(fill="both", expand=True)

        def row(lbl: str):
            r = tk.Frame(body, bg=C["BG"])
            r.pack(fill="x", pady=6)
            tk.Label(r, text=lbl, width=15, anchor="w", font=(UI_FONT, 8, "bold"),
                     fg=C["TEXT_MUTED"], bg=C["BG"]).pack(side="left")
            return r

        dlg_iface = tk.StringVar(value=self.selected_iface_label.get())
        cb = ttk.Combobox(row("Adapter"), textvariable=dlg_iface, values=self.iface_combo["values"],
                          state="readonly", width=56)
        cb.pack(side="left", fill="x", expand=True)
        cb.bind("<<ComboboxSelected>>", lambda e: cb.selection_clear())

        bpf_var = tk.StringVar()
        r2 = row("Capture Filter")
        self._mk_entry(r2, bpf_var, width=32).pack(side="left", ipady=4)
        tk.Label(r2, text="BPF optional · e.g. port 53", font=(UI_FONT, 7),
                 fg=C["TEXT_DIM"], bg=C["BG"]).pack(side="left", padx=8)

        try:
            cur_dur = self._parse_duration_text(self.capture_dur_var.get())
            init_dur = f"{cur_dur:g}" if cur_dur is not None else ""
        except ValueError:
            init_dur = ""
        dur_var = tk.StringVar(value=init_dur)
        r3 = row("Duration (sec)")
        self._mk_entry(r3, dur_var, width=10).pack(side="left", ipady=4)
        tk.Label(r3, text="blank runs until stopped (e.g. 5 for 5 seconds)", font=(UI_FONT, 7),
                 fg=C["TEXT_DIM"], bg=C["BG"]).pack(side="left", padx=8)

        promisc_var = tk.BooleanVar(value=False)
        self._mk_check(body, "Promiscuous mode — include other visible LAN frames where supported",
                       promisc_var, bg=C["BG"], font=(UI_FONT, 8)).pack(anchor="w", pady=(10, 0))
        tk.Label(body, text="▲ Only capture interfaces you are explicitly authorized to inspect.",
                 font=(UI_FONT, 8, "italic"), fg=C["AMBER"], bg=C["BG"]).pack(anchor="w", pady=(12, 0))

        tk.Frame(dlg, bg=C["BORDER"], height=1).pack(fill="x", side="bottom")
        foot = tk.Frame(dlg, bg=C["PANEL_BG"], padx=20, pady=12)
        foot.pack(fill="x", side="bottom")

        def on_start():
            selected = dlg_iface.get().strip()
            num = extract_iface_num(selected)
            if not num:
                return
            bpf = bpf_var.get().strip() or None
            try:
                dur = self._parse_duration_text(dur_var.get())
            except ValueError:
                messagebox.showerror("Invalid Duration", "Duration must be a positive number of seconds (e.g. 5) or blank.")
                return
            self.capture_dur_var.set(f"{dur:g}s" if dur is not None else "∞")
            self.selected_iface_label.set(selected)
            self.selected_iface_num.set(num)
            dlg.destroy()
            self._start_live_capture(num, bpf, dur, promisc_var.get())

        self._mk_button(foot, "▶  Start Streaming", on_start, kind="primary", padx=16, pady=6).pack(side="left")
        self._mk_button(foot, "Cancel", dlg.destroy, kind="ghost", padx=14, pady=6).pack(side="left", padx=8)

    def _start_live_capture(self, iface_num: str, bpf_filter: Optional[str], duration: Optional[float], promisc: bool):
        if self.is_live:
            return
        C = self.C
        self._switch_page("packets")
        self.is_live = True
        self.live_start_time = time.monotonic()
        self.live_duration_limit = duration
        self.all_packets = []
        self.filtered_packets = []
        self.capture_path = f"Live TShark Stream (Adapter {iface_num})"

        # Prepare a real PCAPNG file for this live capture so Wireshark can open it!
        cap_dir = Path(tempfile.gettempdir()) / "PacketScope_Captures"
        cap_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.live_saved_pcapng = str(cap_dir / f"packetscope-live-{ts}.pcapng")

        while not self.live_queue.empty():
            try:
                self.live_queue.get_nowait()
            except queue.Empty:
                break

        self.pkt_tree.delete(*self.pkt_tree.get_children())
        self._clear_inspector()
        self._set_pill_state("LIVE", C["CRIMSON"], C["CRIMSON_BG"], C["CRIMSON_TXT"])

        self.live_btn.configure(text="■  Stop Capture", bg=C["CRIMSON"], fg="#ffffff", activebackground=C["CRIMSON_HOV"])
        self.live_btn.bind("<Enter>", lambda e: self.live_btn.configure(bg=C["CRIMSON_HOV"]))
        self.live_btn.bind("<Leave>", lambda e: self.live_btn.configure(bg=C["CRIMSON"]))
        dur_note = f" for {duration:g}s" if duration is not None else ""
        self.bot_status.configure(text=f"Live streaming{dur_note} on adapter {iface_num} (recording PCAPNG for Wireshark)…")

        def runner():
            config_dir = tempfile.TemporaryDirectory(prefix="packetscope-tshark-")
            try:
                tshark = find_tshark()

                # Start companion dumpcap recorder so the live capture can be opened in Wireshark
                try:
                    dumpcap = find_dumpcap(tshark)
                    dc_cmd = [dumpcap, "-q", "-i", str(iface_num), "-w", self.live_saved_pcapng]
                    if duration is not None:
                        dc_cmd.extend(("-a", f"duration:{duration:g}"))
                    if not promisc:
                        dc_cmd.append("-p")
                    if bpf_filter:
                        dc_cmd.extend(("-f", bpf_filter))
                    self.dumpcap_process = subprocess.Popen(
                        dc_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW,
                    )
                except Exception:
                    self.dumpcap_process = None

                cmd = [tshark, "-n", "-l"]
                if duration is not None:
                    cmd.extend(("-a", f"duration:{duration:g}"))
                if not promisc:
                    cmd.append("-p")
                cmd.extend(("-i", str(iface_num), "-T", "fields", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"))
                if bpf_filter:
                    cmd.extend(("-f", bpf_filter))
                for f_name in FIELDS:
                    cmd.extend(("-e", f_name))

                self.live_process = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                    bufsize=1, env=_tshark_env(config_dir.name), creationflags=_NO_WINDOW,
                )

                def drain_stderr():
                    if self.live_process and self.live_process.stderr:
                        for _ in self.live_process.stderr:
                            if not self.is_live:
                                break
                threading.Thread(target=drain_stderr, daemon=True).start()

                idx = 0
                for row in csv.reader(self.live_process.stdout):
                    if not self.is_live:
                        break
                    idx += 1
                    pkt = packet_from_tshark_row(row, idx)
                    if pkt:
                        try:
                            self.live_queue.put_nowait(pkt)
                        except queue.Full:
                            pass
                    if duration and (time.monotonic() - self.live_start_time) >= duration:
                        break
            except Exception as exc:
                self.root.after(0, lambda e=exc: messagebox.showerror("Live Stream Error", str(e)))
            finally:
                self.root.after(0, self._stop_live_capture)
                config_dir.cleanup()

        self.live_thread = threading.Thread(target=runner, daemon=True)
        self.live_thread.start()

    def _poll_live_queue(self):
        if self.is_live:
            batch: list[Packet] = []
            for _ in range(75):
                try:
                    batch.append(self.live_queue.get_nowait())
                except queue.Empty:
                    break
            if batch:
                for pkt in batch:
                    self.all_packets.append(pkt)
                    vals, tag = self._packet_row_values(pkt, "LIVE")
                    self.pkt_tree.insert("", "end", iid=str(pkt.index), values=vals, tags=(tag,))
                self.pkt_tree.see(str(batch[-1].index))

            elapsed = time.monotonic() - self.live_start_time
            tot_b = sum(p.wire_length for p in self.all_packets)
            if self.live_duration_limit is not None:
                rem = max(0.0, self.live_duration_limit - elapsed)
                dur_txt = f"{elapsed:.1f}s / {self.live_duration_limit:g}s"
                self.live_btn.configure(text=f"■  Stop ({rem:.1f}s)")
            else:
                dur_txt = f"{elapsed:.0f}s"
                self.live_btn.configure(text=f"■  Stop ({len(self.all_packets):,})")
            self.match_count_lbl.configure(
                text=f"●  Live · {len(self.all_packets):,} packets · {dur_txt} · {_human_bytes(tot_b)}",
                fg=self.C["CRIMSON"],
            )
            self.sb_file_lbl.configure(text="Live TShark Stream")
            self.sb_meta_lbl.configure(text=f"{len(self.all_packets):,} pkts · {_human_bytes(tot_b)}")

            if self.live_duration_limit is not None and elapsed >= self.live_duration_limit:
                self._stop_live_capture()

        self.root.after(50, self._poll_live_queue)

    def _stop_live_capture(self):
        if not self.is_live:
            return
        C = self.C
        self.is_live = False
        self.live_duration_limit = None

        for proc in (self.live_process, self.dumpcap_process):
            if proc:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        self.live_process = None
        self.dumpcap_process = None

        while not self.live_queue.empty():
            try:
                self.all_packets.append(self.live_queue.get_nowait())
            except queue.Empty:
                break

        self._set_pill_state("CAPTURED", C["EMERALD"], C["EMERALD_BG"], C["EMERALD_TXT"])
        self.live_btn.configure(text="▶  Start Live", bg=C["PRIMARY"], fg=C["PRIMARY_FG"], activebackground=C["PRIMARY_HOV"])
        self.live_btn.bind("<Enter>", lambda e: self.live_btn.configure(bg=C["PRIMARY_HOV"]))
        self.live_btn.bind("<Leave>", lambda e: self.live_btn.configure(bg=C["PRIMARY"]))

        if self.live_saved_pcapng and Path(self.live_saved_pcapng).is_file():
            self.bot_status.configure(
                text=f"Captured {len(self.all_packets):,} packets · Click 'Wireshark' to inspect full capture."
            )
        else:
            self.bot_status.configure(text=f"Live capture stopped · {len(self.all_packets):,} packets captured.")

        self._apply_all_filters()

    def _save_live_pcapng_copy(self):
        src = self.live_saved_pcapng if (self.live_saved_pcapng and Path(self.live_saved_pcapng).is_file()) else (
            self.capture_path if (self.capture_path and Path(self.capture_path).is_file()) else None
        )
        if not src:
            messagebox.showinfo("No Capture File", "Start and stop a live capture or open a PCAP/PCAPNG file first.")
            return
        ext = Path(src).suffix or ".pcapng"
        dest = filedialog.asksaveasfilename(
            title="Save Capture File", defaultextension=ext,
            filetypes=[("Capture Files (*.pcapng, *.pcap)", "*.pcapng *.pcap")],
            initialfile=Path(src).name,
        )
        if dest:
            try:
                shutil.copy2(src, dest)
                self.bot_status.configure(text=f"Saved capture to {Path(dest).name}")
                messagebox.showinfo("Capture Saved", f"Capture file saved to:\n{dest}")
            except Exception as exc:
                messagebox.showerror("Save Failed", str(exc))

    def _open_record_dialog(self):
        if not HAS_INTEGRATIONS:
            messagebox.showerror("Dumpcap Not Found", "Dumpcap (Wireshark) is required to record PCAPNG files.")
            return
        def_file = f"packetscope-capture-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcapng"
        out_path = filedialog.asksaveasfilename(
            title="Record Raw PCAPNG (Dumpcap)", defaultextension=".pcapng",
            filetypes=[("PCAPNG Files (*.pcapng)", "*.pcapng")], initialfile=def_file,
        )
        if not out_path:
            return
        iface_num = self.selected_iface_num.get().strip() or "1"

        def record_thread():
            try:
                record_pcapng(interface=iface_num, duration=30.0, output=out_path, yes=True, force=True)
                self.root.after(0, lambda: self._on_record_finished(out_path))
            except Exception as exc:
                self.root.after(0, lambda e=exc: messagebox.showerror("Recording Error", str(e)))

        self.bot_status.configure(text=f"Recording 30s to {Path(out_path).name} via Dumpcap…")
        threading.Thread(target=record_thread, daemon=True).start()

    def _on_record_finished(self, path: str):
        self.bot_status.configure(text=f"Saved PCAPNG: {Path(path).name}")
        if messagebox.askyesno("Capture Recorded", f"Capture saved:\n{path}\n\nLoad it in PacketScope now?"):
            self._load_file(path)

    # ── Context Menu & Sorting ─────────────────────────────────────────

    def _show_ctx_menu(self, event):
        iid = self.pkt_tree.identify_row(event.y)
        if iid:
            self.pkt_tree.selection_set(iid)
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_col(self, col_idx: int):
        sel = self.pkt_tree.selection()
        if sel:
            val = self.pkt_tree.item(sel[0], "values")[col_idx]
            self.root.clipboard_clear()
            self.root.clipboard_append(str(val))
            self.bot_status.configure(text=f"Copied: {val}")

    def _apply_ctx_filter(self, mode: str):
        sel = self.pkt_tree.selection()
        if not sel:
            return
        vals = self.pkt_tree.item(sel[0], "values")
        self.quick_filter_var.set({"protocol": str(vals[5]), "source": f"src:{vals[3]}", "dest": f"dst:{vals[4]}"}[mode])
        self._on_filter_key_release()
        self._apply_all_filters()

    def _follow_stream(self):
        sel = self.pkt_tree.selection()
        if not sel:
            return
        vals = self.pkt_tree.item(sel[0], "values")
        self.quick_filter_var.set(f"src:{vals[3]} dst:{vals[4]}")
        self._on_filter_key_release()
        self._apply_all_filters()

    def _sort_table(self, tree: ttk.Treeview, col: str):
        items = [(tree.set(iid, col), iid) for iid in tree.get_children()]
        try:
            items.sort(key=lambda t: float(t[0].replace(",", "").replace("%", "").replace("s", "").split()[0]))
        except (ValueError, TypeError, IndexError):
            items.sort(key=lambda t: t[0])
        for idx, (_, iid) in enumerate(items):
            tree.move(iid, "", idx)

    # ── Export & Wireshark ─────────────────────────────────────────────

    def _export(self, fmt: str, ext: str):
        if not self.report:
            messagebox.showinfo("No Capture Data", "Load or capture traffic before exporting.")
            return
        def_name = f"packetscope-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}{ext}"
        path = filedialog.asksaveasfilename(
            title=f"Export {fmt.upper()} Report", defaultextension=ext,
            filetypes=[(f"{fmt.upper()} Document (*{ext})", f"*{ext}")], initialfile=def_name,
        )
        if path:
            try:
                Path(path).write_text(render_report(self.report, fmt), encoding="utf-8", newline="\n")
                self.bot_status.configure(text=f"Report saved: {Path(path).name}")
                messagebox.showinfo("Report Exported", f"Forensic report saved:\n{path}")
            except Exception as exc:
                messagebox.showerror("Export Failed", f"Could not save report:\n{exc}")

    def _open_in_wireshark(self):
        if self.is_live:
            messagebox.showinfo("Live Capture Running", "Stop the live capture first so the PCAPNG file can finish writing, then click Wireshark.")
            return
        target = None
        if self.live_saved_pcapng and Path(self.live_saved_pcapng).is_file():
            target = self.live_saved_pcapng
        elif self.capture_path and Path(self.capture_path).is_file():
            target = self.capture_path

        if not target:
            messagebox.showinfo("No Capture File", "Open a PCAP/PCAPNG file or run a live capture first.")
            return
        if not HAS_INTEGRATIONS:
            messagebox.showinfo("Not Installed", "Wireshark GUI integration is unavailable on this system.")
            return
        try:
            open_capture_in_wireshark(target, None)
            self.bot_status.configure(text=f"Opened in Wireshark: {Path(target).name}")
        except Exception as exc:
            messagebox.showerror("Wireshark Error", str(exc))

    def _show_diagnostics(self):
        lines = [
            "PACKETSCOPE — SYSTEM DIAGNOSTICS",
            "=" * 46,
            f"Python: {sys.version.split()[0]} ({sys.executable})",
        ]
        if HAS_INTEGRATIONS:
            try:
                lines.extend(f"• {row}" for row in integration_status())
            except Exception as exc:
                lines.append(f"Diagnostics: {exc}")
        sv = scapy_version()
        lines.append(f"• Scapy: {('Version ' + sv) if sv else 'Not installed (optional)'}")
        messagebox.showinfo("System Diagnostics", "\n".join(lines))


def launch_gui():
    """Launch the PacketScope Investigation Console."""
    root = tk.Tk()
    PacketScopeApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
