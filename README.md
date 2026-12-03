# PacketScope

## Network Traffic Investigation Toolkit

**Made by Vansh Talwar and Aditi Ranjan**

PacketScope summarizes an authorized packet capture by protocol, conversations, endpoints, packet counts, and traffic volume. It offers an interactive terminal dashboard and command-line workflows for saved PCAP/PCAPNG files, authorized live capture, filtering, and report export.

PacketScope is intended for reproducible investigation and learning. It does not send packets, scan hosts, decrypt encrypted payloads, or claim that a review cue proves malicious activity.

## What is included

| Tool or feature | How PacketScope uses it |
|---|---|
| Interactive Board (GUI) | Comprehensive graphical dashboard with dedicated tabs for PCAP analysis, visual filter builder, live protocol charts, Wireshark-style packet layer breakdown, hex/ASCII raw bytes viewer, endpoint/conversation tracking, live TShark streaming, and report exports. |
| Python | Runs the interactive dashboard, filters, summaries, and exports. Offline analysis works with the Python standard library. |
| Built-in reader | Dependency-free PCAP/PCAPNG reader and visible-header decoder; the default offline analysis engine. |
| Scapy (optional) | Alternate streaming PCAP/PCAPNG reader for offline analysis. PacketScope normalizes its output through the same summary logic so reports stay comparable. |
| TShark | Lists live interfaces and streams decoded packet metadata into the live dashboard. |
| Dumpcap | Records raw authorized traffic to a replayable PCAPNG file. |
| Wireshark | Opens the capture for packet-level inspection; TShark provides a protocol-hierarchy fallback if the GUI is unavailable. |

## Requirements

- Python 3.10 or newer for the dashboard and offline analysis.
- Wireshark command-line tools (tshark and dumpcap) for live capture and recording. Install Wireshark from the [official download page](https://www.wireshark.org/download.html). On Windows, live capture requires Npcap, which is included with the Wireshark installer.
- Scapy is optional. Only install it if you want to choose the Scapy offline reader.

Saved-capture analysis does not need administrator/root access. Live capture depends on the selected adapter, capture driver, and operating-system permissions. Availability can vary by computer and network location.

For Kali live capture, install the Wireshark command-line tools with:

    sudo apt update
    sudo apt install wireshark tshark

Then run PacketScope with Python 3. If capture permissions prevent access to an interface, follow Kali/Wireshark's local capture-permission setup for your system.

## Quick start

Extract the ZIP, open a terminal in the PacketScope folder, then run one of these:

**Windows Command Prompt or PowerShell**

    py -3 packetscope.py interactive

If the Python launcher is unavailable:

    python packetscope.py interactive

**Kali Linux**

    python3 packetscope.py interactive

You can also start the guided workflow with run_windows.bat or sh run_kali.sh.

### Windows standalone executable

The Windows release can be distributed as `PacketScope.exe`; end users do not need Python. The executable includes the built-in PCAP/PCAPNG reader and the synthetic demo captures. Scapy remains an optional reader in the source project and is not embedded in this executable. Wireshark, TShark, Dumpcap, and Npcap are operating-system integrations and must be installed separately for live capture, PCAPNG recording, or GUI inspection. This executable is for 64-bit Windows; Kali/Linux users should use the Python source launcher.

To rebuild the executable on Windows, install Python 3.10 or newer, then run `build_windows.ps1` from PowerShell in the project folder. The script installs the pinned PyInstaller build dependency and writes `dist/PacketScope.exe`.

## Optional Scapy setup

**Windows**

    py -3 -m pip install -r requirements-scapy.txt

**Kali Linux**

    sudo apt update
    sudo apt install python3-scapy

Alternatively, install the optional requirement with pip in a virtual environment. Then select Scapy in the saved-capture workflow, or pass --engine scapy. To check installed integrations, choose Check tools and interfaces in the dashboard.

Scapy's PcapReader supports PCAP and PCAPNG input. See the [Scapy reader documentation](https://scapy.readthedocs.io/en/stable/api/scapy.utils.html) for details.

## Interactive Board (GUI) & Terminal Workflows

Double-clicking `PacketScope.exe` or running `python packetscope.py` launches the Interactive Board GUI. It provides:

1. **📦 Analyze PCAP Tab:** Select PCAP/PCAPNG files, choose built-in or Scapy engine, and review file metadata.
2. **🔍 Interactive Filter Board:**
   - **Time Filters:** UTC window with ISO 8601 / Unix seconds, and presets (Last 1m, 5m, 15m, 1h, 24h, Entire capture).
   - **IP & Subnet Filters:** Exact IP matching OR CIDR subnet matching (e.g., `192.168.1.0/24`, `10.0.0.0/8`) for Source, Destination, or Either Endpoint.
   - **Port Filters:** Match source port, destination port, or either port; port ranges; well-known port presets dropdown (HTTP 80, HTTPS 443, DNS 53, SSH 22, FTP 21, Telnet 23, SMTP 25, DHCP 67-68, NTP 123, SMB 445, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379, etc.).
   - **Protocol Filters:** Substring search + quick checkboxes for 23 protocols (TCP, UDP, ICMP, ICMPv6, DNS, HTTP, TLS, SSH, DHCP, NTP, QUIC, ARP, etc.).
   - **TCP Flag Filters:** Checkboxes for SYN, ACK, FIN, RST, PSH, URG with forensic presets (SYN Scan, SYN+ACK, FIN, RST, NULL Scan, XMAS Scan).
   - **Packet Size Filters:** Min size, Max size, and presets (<100B, 100-1500B, >1500B).
   - **Detail / Keyword Search:** Substring search across packet payloads and flags.
   - **Invert Filter (NOT):** Display packets that do not match the selected criteria.
   - **Filter Presets:** Save/Load presets as `.json` files, plus 10 built-in forensic presets.
3. **📊 Forensic Dashboard:** Key metric cards, visual protocol distribution chart, top endpoints/conversations, and automated review cues.
4. **📋 Packet List & Inspector:** Color-coded packet table, detailed layer breakdown (Frame -> Network -> Transport -> Application), and Wireshark-style Hex/ASCII dump viewer.
5. **🌐 Endpoints & 💬 Conversations:** Traffic volume tables, sortable by volume, packets, or hosts.
6. **🔴 Live Capture & Recording:** Live streaming table using TShark and raw PCAPNG recording using Dumpcap.
7. **⚙️ Tools & Forensics Guide:** Tool status checks, Wireshark launch, and Digital Forensics / Cyber Law reference.

For terminal-only workflows, pass `--cli` or use the subcommands (`analyze`, `live`, `record`, `interfaces`, `open`, `interactive`).

## Command-line examples

The offline reader uses the built-in Python implementation by default:

    python3 packetscope.py analyze examples/sample.pcap

Choose Scapy explicitly:

    python3 packetscope.py analyze examples/sample.pcap --engine scapy

Apply three filters together. PacketScope combines filters with AND, so each included packet must match the time window, endpoint, and protocol:

    python3 packetscope.py analyze examples/sample.pcap --start 2025-02-20T10:00:00Z --end 2025-02-20T10:00:10Z --endpoint 192.0.2.10 --protocol DNS --format markdown --output reports/dns-window.md

Other filters include --port 443, --source 192.0.2.10, and --destination 203.0.113.80. Filter time accepts ISO 8601 (timezone-free values are treated as UTC) or Unix seconds. IPv6 with a port uses the form [2001:db8::1]:443.

Export as text, Markdown, JSON, or CSV:

    python3 packetscope.py analyze classroom.pcapng --format json --output reports/summary.json
    python3 packetscope.py analyze classroom.pcapng --format csv --output reports/summary.csv

Replace python3 with py -3 on Windows. Quote paths or filter expressions that include spaces.

## Live capture and Wireshark workflows

List the interfaces TShark can use:

    python3 packetscope.py interfaces

Capture for one minute on listed interface 1, with a TShark/libpcap capture filter:

    python3 packetscope.py live --interface 1 --duration 60 --capture-filter "port 53"

Capture filters run before packets reach PacketScope. Common examples are port 53, tcp port 443, and port 53 or port 443. Saved-file filters such as --protocol DNS are PacketScope options, not TShark display-filter syntax.

Record a replayable PCAPNG, inspect it in Wireshark, and produce a report:

    python3 packetscope.py record --interface 1 --duration 60 --output captures/lab-session.pcapng
    python3 packetscope.py open captures/lab-session.pcapng
    python3 packetscope.py analyze captures/lab-session.pcapng --format markdown --output reports/lab-session.md

The interface number must be present in the local TShark or Dumpcap interface list. If TShark is not on PATH, pass --tshark PATH to the live, record, open, or interfaces command. Live capture asks for authorization in the interactive workflow; command-line live capture and recording require explicit --yes confirmation.

A normal laptop adapter only sees traffic delivered to that adapter and visible broadcast/multicast frames. Promiscuous mode does not make a switched network fully visible. Broader monitoring needs an authorized mirror/SPAN port, network TAP, or another approved capture point.

## Evidence and interpretation

- **Protocol counts** assign one primary label to each packet, so the primary counts add to the analyzed packet total. Layer counts may overlap.
- **Conversations** group both directions between IP:port endpoints and transport protocol.
- **Endpoint volume** attributes each packet's bytes to its source and destination. Endpoint totals overlap; they should not be added together to infer capture size.
- **Filters** and match counts appear in reports. Apply at least three relevant filters for the class exercise and record why each one was chosen.
- **Review cues** identify patterns such as repeated unusual ports or concentrated volume. Each cue includes a follow-up question and is an investigation prompt, not a verdict.
- **Verification**: reopen the same capture in Wireshark or compare it with TShark protocol/conversation statistics. Record the versions, exact filters, packet counts, and representative packets in reports/REPORT_TEMPLATE.md.

The included examples/sample.pcap and examples/sample.pcapng are eight-packet synthetic teaching fixtures using documentation-only IP addresses. They contain the same packets in both supported file formats and are not real network observations. reports/DEMO_INTERPRETATION.md shows example observations and commands to reproduce three filter types; reports/THREE_FILTERS_EXAMPLE.md is a generated DNS report with three filters applied together.

## Limits

PacketScope reports evidence visible in the supplied capture. It does not decrypt TLS, QUIC, VPN, or other encrypted payloads; establish a person's identity or intent; or determine that a system is compromised. Protocol recognition uses lightweight visible-header parsing and signatures, not full protocol dissection. It does not reassemble TCP streams, decode DNS names, or follow IP fragments. Truncation, packet loss, time settings, capture filters, unsupported link types, and capture-point visibility can affect results. Confirm important findings against packet-level evidence in Wireshark/TShark.

Live capture is local to the chosen interface. The software works across supported computers and networks for offline files, but it cannot show traffic that the computer's capture point cannot observe. A capture from Uganda or any other location can be analyzed if it is supplied as a supported PCAP/PCAPNG file; live interface names and permissions depend on that computer.

## Project files

    packetscope.py                   Interactive and command-line entry point
    packetscope_core.py              Built-in reader, decoder, filters, reports
    packetscope_scapy.py             Optional Scapy-backed capture reader
    packetscope_live.py              TShark live summary and interface listing
    packetscope_integrations.py      Dumpcap recording and Wireshark launch
    packetscope_ui.py                Colorized terminal dashboard
    packetscope_meta.py              Shared name, version, and author information
    examples/sample.pcap             Synthetic classic-PCAP demonstration
    examples/sample.pcapng           Same sample in PCAPNG format
    tools/make_sample_capture.py     Reproducible source for the sample PCAP
    reports/REPORT_TEMPLATE.md       Evidence-based investigation template
    reports/DEMO_INTERPRETATION.md   Example interpretation and filter commands
    reports/SAMPLE_SUMMARY.md        Generated summary for the synthetic sample
    reports/THREE_FILTERS_EXAMPLE.md Generated report with three filters applied
    requirements-scapy.txt           Optional Scapy dependency
    CHANGELOG.md                     Version history
    .gitignore                       Python cache and local capture exclusions
    run_kali.sh                      Kali/Linux launcher
    run_windows.bat                  Windows launcher
    LICENSE                          MIT license

## Authors and license

**Vansh Talwar and Aditi Ranjan**  
MIT License; see LICENSE.
