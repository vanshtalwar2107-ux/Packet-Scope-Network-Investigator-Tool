"""Optional streaming PCAP/PCAPNG reader backed by Scapy.

Scapy is loaded lazily so the built-in analyzer remains dependency-free.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from packetscope_core import CaptureError, RawPacket


def scapy_available() -> bool:
    try:
        import scapy  # noqa: F401
    except ImportError:
        return False
    return True


def scapy_version() -> str | None:
    try:
        import scapy
    except ImportError:
        return None
    return str(getattr(scapy, "__version__", "installed"))


def iter_capture_scapy(path: str) -> Iterator[RawPacket]:
    """Yield raw packet records from Scapy's PCAP/PCAPNG streaming reader."""
    try:
        from scapy.config import conf
        from scapy.utils import PcapReader
    except ImportError as exc:
        raise CaptureError(
            "Scapy analysis was selected, but Scapy is not installed. "
            "Install it with: python -m pip install -r requirements-scapy.txt"
        ) from exc

    capture_path = Path(path).expanduser()
    if not capture_path.is_file():
        raise CaptureError(f"Capture file not found: {capture_path}")
    try:
        reader = PcapReader(str(capture_path))
    except Exception as exc:
        raise CaptureError(f"Scapy could not open this PCAP/PCAPNG file: {exc}") from exc

    default_linktype = getattr(reader, "linktype", None)
    try:
        with reader:
            for packet in reader:
                try:
                    data = bytes(packet)
                    packet_time = getattr(packet, "time", None)
                    timestamp = float(packet_time) if packet_time is not None else None
                except (TypeError, ValueError, OverflowError) as exc:
                    raise CaptureError(f"Scapy could not normalize a packet: {exc}") from exc

                # Scapy's packet class follows the capture link type. Looking it
                # up per packet also handles PCAPNG files with multiple interfaces.
                linktype = None
                try:
                    linktype = conf.l2types.layer2num.get(packet.__class__)
                except (AttributeError, TypeError):
                    pass
                if linktype is None:
                    linktype = default_linktype
                try:
                    linktype = int(linktype) if linktype is not None else -1
                except (TypeError, ValueError):
                    linktype = -1

                captured_length = len(data)
                try:
                    wire_length = int(getattr(packet, "wirelen", captured_length) or captured_length)
                except (TypeError, ValueError):
                    wire_length = captured_length
                yield RawPacket(timestamp, captured_length, max(captured_length, wire_length), linktype, data)
    except CaptureError:
        raise
    except Exception as exc:
        raise CaptureError(f"Scapy stopped while reading the capture: {exc}") from exc
