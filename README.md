# DPI Engine — Deep Packet Inspection System (Python)

A pure-Python port (zero external dependencies, Python 3.10+ standard library only) of the C++ Packet Analyzer & Multi-threaded Deep Packet Inspection (DPI) Engine.

It reads raw `.pcap` network captures, parses Ethernet / IPv4 / TCP / UDP headers, inspects packet payloads (TLS Client Hello **SNI**, HTTP **`Host`**, and **DNS** queries) to classify applications, applies configurable blocking rules (IP, App, Domain with wildcards, and Port), writes allowed packets to an output `.pcap`, and prints detailed traffic and classification reports.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [Architecture & Journey of a Packet](#5-architecture--journey-of-a-packet)
6. [Component Reference](#6-component-reference)
7. [How SNI Extraction Works](#7-how-sni-extraction-works)
8. [How Blocking Works](#8-how-blocking-works)
9. [Installation & Usage](#9-installation--usage)
10. [Sample Output](#10-sample-output)
11. [Running Tests](#11-running-tests)
12. [Porting Status & Caveats](#12-porting-status--caveats)
13. [Ideas for Extending the Project](#13-ideas-for-extending-the-project)
14. [Attribution](#14-attribution)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** examines not only packet headers (IP addresses and ports), but also the **application payload** inside packets to identify what protocol or service a flow belongs to.

### Real-World Uses
- **ISPs & Enterprise Firewalls**: Enforce application-level policies and filter unwanted traffic.
- **Parental Controls**: Block specific platforms (e.g., TikTok, YouTube, Facebook) by domain/app.
- **Network Analytics**: Measure application breakdown across a capture file.
- **Intrusion Detection**: Inspect traffic metadata for suspicious hosts or ports.

### What This Engine Does
```
Input PCAP (captured traffic)
       │
       ▼
  [ DPI Engine ]  ──► Identifies apps (YouTube, Google, GitHub, DNS, ...)
       │          ──► Applies rules (block IP, App, Domain, Port)
       ▼
Output PCAP (allowed packets) + Traffic & Classification Reports
```

---

## 2. Networking Background

### Layered Packet Structure
```
┌──────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                               │
│   Dest MAC (6B) | Src MAC (6B) | EtherType (2B: 0x0800)  │
├──────────────────────────────────────────────────────────┤
│ IPv4 Header (20–60 bytes)                                │
│   Version/IHL | TTL | Protocol (6=TCP, 17=UDP) | IPs     │
├──────────────────────────────────────────────────────────┤
│ TCP Header (20–60 bytes)  OR  UDP Header (8 bytes)       │
│   Src Port | Dst Port | Seq/Ack | Flags (SYN/ACK/FIN/RST)│
├──────────────────────────────────────────────────────────┤
│ Payload                                                  │
│   TLS Client Hello (SNI) / HTTP Request (Host) / DNS     │
└──────────────────────────────────────────────────────────┘
```

### The Five-Tuple
Every network flow is uniquely identified by a **five-tuple**:

```python
FiveTuple(src_ip, dst_ip, src_port, dst_port, protocol)
```

All packets belonging to the same five-tuple are routed consistently to the same Fast Path processor thread so flow state, TCP handshake tracking, classification, and blocking remain accurate.

### What is SNI (Server Name Indication)?
Even though HTTPS traffic is encrypted with TLS, the very first **TLS Client Hello** handshake packet includes the target hostname (e.g., `www.youtube.com`) in plaintext inside the **SNI extension (`0x0000`)**. DPI reads that hostname to classify the flow without decrypting the encrypted traffic that follows.

---

## 3. Project Overview

This repository provides **five CLI tools** mirroring every executable from the original C++ codebase:

| Script | Mode | Description |
|---|---|---|
| `main.py` | Single-threaded | Basic PCAP reader and Ethernet/IPv4/TCP/UDP packet dumper |
| `main_simple.py` | Single-threaded | Minimal packet lister with TLS SNI extraction |
| `main_working.py` | Single-threaded | Simplified end-to-end DPI engine with blocking & reports |
| `main_dpi.py` | Multi-threaded | Full modular DPI Engine v1.0 (`dpi/` package, rule files, wildcards, ports) |
| `dpi_mt.py` | Multi-threaded | Standalone multi-threaded DPI Engine v2.0 |

### Supported Applications
`Google`, `YouTube`, `Facebook`, `Instagram`, `Twitter/X`, `Netflix`, `Amazon`, `Microsoft`, `Apple`, `WhatsApp`, `Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`

(Unrecognized TLS hostnames are classified as `HTTPS`, unencrypted HTTP as `HTTP`, port 53 queries as `DNS`, and anything else as `Unknown`.)

---

## 4. File Structure

```
.
├── dpi/                        # Core Python DPI package
│   ├── __init__.py             # Public exports
│   ├── types.py                # FiveTuple, deterministic hash, AppType, SNI classifier, DPIStats
│   ├── pcap_reader.py          # Binary PCAP reader (LE/BE byte-order support) & writer
│   ├── packet_parser.py        # Ethernet, IPv4, TCP, and UDP parser
│   ├── sni_extractor.py        # TLS SNI, QUIC Initial SNI, HTTP Host, and DNS extractors
│   ├── thread_safe_queue.py    # Bounded thread-safe FIFO queue with timeout & shutdown
│   ├── rule_manager.py         # Thread-safe IP, App, Domain (wildcard), Port rules + persistence
│   ├── connection_tracker.py   # Per-FP flow table (LRU eviction, stale cleanup) & global table
│   ├── load_balancer.py        # Consistent five-tuple hash LoadBalancer & LBManager
│   ├── fast_path.py            # FastPathProcessor threads, DPI, TCP state, FPManager
│   └── dpi_engine.py           # Full DPIEngine orchestrator and statistics reports
├── main.py                     # Basic packet analyzer CLI
├── main_simple.py              # Simple SNI extractor CLI
├── main_working.py             # Single-threaded DPI engine CLI
├── main_dpi.py                 # Full multi-threaded DPI engine v1.0 CLI
├── dpi_mt.py                   # Standalone multi-threaded DPI engine v2.0 CLI
├── generate_test_pcap.py       # Synthetic test PCAP generator (TLS, HTTP, DNS, blocked IP)
├── tests/
│   └── test_dpi.py             # Unit & end-to-end integration test suite (10 tests)
├── pyproject.toml              # Package metadata & console script entrypoints
├── .gitignore                  # Ignores __pycache__, venvs, and generated .pcap outputs
└── README.md                   # This file
```

### C++ → Python Module Mapping

| Python File | C++ Counterpart |
|---|---|
| `dpi/types.py` | `include/types.h`, `src/types.cpp` |
| `dpi/pcap_reader.py` | `include/pcap_reader.h`, `src/pcap_reader.cpp` |
| `dpi/packet_parser.py` | `include/packet_parser.h`, `src/packet_parser.cpp` |
| `dpi/sni_extractor.py` | `include/sni_extractor.h`, `src/sni_extractor.cpp` |
| `dpi/thread_safe_queue.py` | `include/thread_safe_queue.h` |
| `dpi/rule_manager.py` | `include/rule_manager.h`, `src/rule_manager.cpp` |
| `dpi/connection_tracker.py` | `include/connection_tracker.h`, `src/connection_tracker.cpp` |
| `dpi/load_balancer.py` | `include/load_balancer.h`, `src/load_balancer.cpp` |
| `dpi/fast_path.py` | `include/fast_path.h`, `src/fast_path.cpp` |
| `dpi/dpi_engine.py` | `include/dpi_engine.h`, `src/dpi_engine.cpp` |
| `main.py` | `src/main.cpp` |
| `main_simple.py` | `src/main_simple.cpp` |
| `main_working.py` | `src/main_working.cpp` |
| `main_dpi.py` | `src/main_dpi.cpp` |
| `dpi_mt.py` | `src/dpi_mt.cpp` |
| `pyproject.toml` | `CMakeLists.txt` |

---

## 5. Architecture & Journey of a Packet

```
┌─────────────┐
│ PCAP Reader │  Reads raw packets, parses headers, builds PacketJob
└──────┬──────┘
       │  five_tuple_hash(tuple) % num_lbs
       ▼
┌─────────────────────┐
│   Load Balancers    │  LB0, LB1, ... (default: 2)
│    LB0   │   LB1    │
└──┬───────┴───────┬──┘
   │               │  mixed hash % fps_per_lb
   ▼               ▼
┌──────┐       ┌──────┐
│FP0-1 │       │FP2-3 │  Fast Path workers (default: 4 total)
└──┬───┘       └──┬───┘    • Track flow state (ConnectionTracker)
   │              │        • Inspect payload (SNI / HTTP Host / DNS)
   │              │        • Check RuleManager (IP / Port / App / Domain)
   ▼              ▼
┌─────────────────────┐
│    Output Queue     │  Receives allowed (FORWARD) packets only
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│    Output Writer    │  Writes filtered packets to output.pcap
└─────────────────────┘
```

### Step-by-Step Packet Flow
1. **Read**: `PcapReader` opens the `.pcap` file, detects little-endian (`0xa1b2c3d4`) or big-endian (`0xd4c3b2a1`) byte order, and reads each 16-byte packet header + raw frame bytes.
2. **Parse**: `PacketParser.parse()` extracts Ethernet, IPv4, and TCP/UDP fields and computes `payload_offset` and `payload_length`.
3. **Dispatch**: The Reader builds a self-contained `PacketJob` with its `FiveTuple`, hashes it with `five_tuple_hash()`, and pushes it to the selected Load Balancer's `ThreadSafeQueue`.
4. **Balance**: Each `LoadBalancer` thread mixes the hash and forwards the packet to one of its assigned Fast Path processor queues.
5. **Track & Classify**: The `FastPathProcessor` thread updates per-flow counters and TCP flags (`SYN`, `SYN-ACK`, `ACK`, `FIN`, `RST`), then inspects payloads via:
   - `SNIExtractor` (TLS Client Hello on port 443 or payloads ≥ 50 bytes)
   - `HTTPHostExtractor` (HTTP `Host:` header on port 80)
   - `DNSExtractor` (DNS query name on port 53)
   - Port fallback (`80 → HTTP`, `443 → HTTPS`)
6. **Filter**: `RuleManager.should_block()` evaluates rules in order: **IP → Port → App → Domain**. Matched connections transition to `ConnectionState.BLOCKED` so subsequent packets are dropped immediately.
7. **Write & Report**: Allowed packets flow through the output queue to `PcapWriter`. When all pipeline queues drain, summary and application-classification reports are printed.

---

## 6. Component Reference

- **`PcapReader` / `PcapWriter`** (`dpi/pcap_reader.py`): Pure `struct`-based binary PCAP I/O supporting context managers (`with PcapReader() as reader:`) and both endiannesses.
- **`PacketParser`** (`dpi/packet_parser.py`): Parses Ethernet (14 B), IPv4 (20–60 B with IHL), TCP (20–60 B with data offset & flags), and UDP (8 B).
- **`SNIExtractor` / `HTTPHostExtractor` / `DNSExtractor` / `QUICSNIExtractor`** (`dpi/sni_extractor.py`): Payload inspection helpers; `SNIExtractor.extract_extensions()` returns all TLS extensions as `(ext_type, hex_value)` pairs.
- **`RuleManager`** (`dpi/rule_manager.py`): Thread-safe rule sets using `threading.RLock`, supporting exact domains, wildcard patterns (`*.example.com`, matching both subdomains and the bare domain), and INI-style rule file persistence:
  ```ini
  [BLOCKED_IPS]
  192.168.1.50

  [BLOCKED_APPS]
  YouTube

  [BLOCKED_DOMAINS]
  *.tiktok.com

  [BLOCKED_PORTS]
  23
  ```
- **`ConnectionTracker` / `GlobalConnectionTable`** (`dpi/connection_tracker.py`): Per-FP flow tables (no lock contention on the hot path) with LRU eviction, stale-connection cleanup, bidirectional reverse-tuple lookup, and aggregated top-domain reporting.
- **`ThreadSafeQueue`** (`dpi/thread_safe_queue.py`): Bounded `deque` + `threading.Condition` queue supporting `push`, `try_push`, `pop`, `pop_with_timeout`, and `shutdown`.

---

## 7. How SNI Extraction Works

`SNIExtractor.extract()` walks a TLS Client Hello packet:

1. **TLS Record Header** (5 bytes): verify content type `0x16` (Handshake), version `0x0300`–`0x0304`, and valid record length.
2. **Handshake Header** (4 bytes): verify handshake type `0x01` (Client Hello).
3. **Skip fixed/variable fields**: Client Version (2 B), Random (32 B), Session ID, Cipher Suites, and Compression Methods.
4. **Scan Extensions**: iterate `(type, length, value)` tuples until finding extension `0x0000` (SNI).
5. **Extract Hostname**: verify SNI entry type `0x00` (DNS hostname) and decode the hostname bytes as ASCII.

---

## 8. How Blocking Works

Rules are checked in priority order:

1. **Source IP** (`--block-ip 192.168.1.50`)
2. **Destination Port** (`RuleManager.block_port(23)`)
3. **Classified App** (`--block-app YouTube`)
4. **Domain / Wildcard** (`--block-domain *.tiktok.com`)

Once a flow matches a rule, its `Connection.state` is set to `BLOCKED`, dropping the triggering packet and any future packets in the same flow.

---

## 9. Installation & Usage

No third-party packages are required — just **Python 3.10+**.

### Optional: Editable Install
```bash
pip install -e .
```
This exposes console commands: `packet-analyzer`, `dpi-engine`, `dpi-mt`, `dpi-working`, and `dpi-simple`.

### Generate Test Data
```bash
python generate_test_pcap.py
```
Creates `test_dpi.pcap` containing **77 packets**:
- 16 TLS connections with SNI (`google`, `youtube`, `facebook`, `instagram`, `twitter`, `amazon`, `netflix`, `github`, `discord`, `zoom`, `telegram`, `tiktok`, `spotify`, `cloudflare`, `microsoft`, `apple`)
- 2 HTTP connections (`example.com`, `httpbin.org`)
- 4 DNS queries
- 5 TCP packets from `192.168.1.50`

### CLI Examples

#### 1. Basic Packet Analyzer
```bash
python main.py test_dpi.pcap 5
```

#### 2. Simple SNI Extractor
```bash
python main_simple.py test_dpi.pcap
```

#### 3. Single-threaded DPI Engine
```bash
python main_working.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
```

#### 4. Full Multi-threaded DPI Engine (v1.0)
```bash
python main_dpi.py test_dpi.pcap output.pcap \
  --block-app YouTube \
  --block-ip 192.168.1.50 \
  --block-domain *.tiktok.com \
  --lbs 2 --fps 2
```
All options for `main_dpi.py`:
- `--block-ip <ip>` — Block packets from source IP
- `--block-app <app>` — Block application (case-insensitive fallback supported)
- `--block-domain <dom>` — Block exact domain or wildcard (`*.facebook.com`)
- `--rules <file>` — Load blocking rules from file
- `--lbs <n>` — Number of Load Balancer threads (default: `2`)
- `--fps <n>` — Fast Path threads per Load Balancer (default: `2`)
- `--verbose` — Enable verbose flag on `DPIEngineConfig`

#### 5. Standalone Multi-threaded DPI Engine (v2.0)
```bash
python dpi_mt.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --lbs 2 --fps 2
```

---

## 10. Sample Output

Running `python main_dpi.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain *.tiktok.com`:

```text
[FP0] Stopped (processed 19 packets)
[FP1] Stopped (processed 34 packets)
[FP2] Stopped (processed 11 packets)
[FP3] Stopped (processed 13 packets)
[DPIEngine] All threads stopped

╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE STATISTICS                      ║
╠══════════════════════════════════════════════════════════════╣
║ PACKET STATISTICS                                             ║
║   Total Packets:                77                        ║
║   Total Bytes:                5738                        ║
║   TCP Packets:                  73                        ║
║   UDP Packets:                   4                        ║
╠══════════════════════════════════════════════════════════════╣
║ FILTERING STATISTICS                                          ║
║   Forwarded:                    70                        ║
║   Dropped/Blocked:               7                        ║
║   Drop Rate:                 9.09%                        ║
╠══════════════════════════════════════════════════════════════╣
║ LOAD BALANCER STATISTICS                                      ║
║   LB Received:                  77                        ║
║   LB Dispatched:                77                        ║
╠══════════════════════════════════════════════════════════════╣
║ FAST PATH STATISTICS                                          ║
║   FP Processed:                 77                        ║
║   FP Forwarded:                 70                        ║
║   FP Dropped:                    7                        ║
║   Active Connections:           43                        ║
╠══════════════════════════════════════════════════════════════╣
║ BLOCKING RULES                                                ║
║   Blocked IPs:                   1                        ║
║   Blocked Apps:                  1                        ║
║   Blocked Domains:               1                        ║
║   Blocked Ports:                 0                        ║
╚══════════════════════════════════════════════════════════════╝
```

---

## 11. Running Tests

```bash
python -m unittest discover -s tests -v
```

Covers IP/tuple/hash helpers, SNI classification, little-endian and big-endian PCAP I/O, Ethernet/IPv4/TCP/UDP parsing, TLS SNI + extension extraction, HTTP `Host`, DNS queries, `RuleManager` wildcard & file persistence, `ConnectionTracker` LRU eviction, `ThreadSafeQueue` shutdown, and all 5 CLI/engine modes end-to-end (**10/10 passing**).

---

## 12. Porting Status & Caveats

All C++ library modules and all 5 CLI entrypoints from the original repository are ported to pure Python.

### Improvements over the C++ Original
- **Balanced LB → FP hashing**: Mixes the five-tuple hash before the second-level modulo in `LoadBalancer._select_fp` (and `dpi_mt.py`) so traffic spreads across all FP threads instead of leaving `FP1`/`FP2` idle when `num_lbs == fps_per_lb == 2`.
- **Boundary-checked domain classification**: Matches short domains (`x.com`, `t.co`, `fb.com`, `meta.com`, `wa.me`) on domain boundaries so `www.netflix.com` classifies as `Netflix` and `www.microsoft.com` classifies as `Microsoft` rather than `Twitter/X`.
- **Implemented `SNIExtractor.extract_extensions()`**: Parses all TLS Client Hello extensions instead of returning an empty list.
- **Safer QUIC slicing & deterministic shutdown**: Guards the `QUICSNIExtractor` slice index against underflow and drains pipeline queues before stopping workers.
- **Windows UTF-8 console support**: Reconfigures stdout to UTF-8 on CLI entrypoints so box-drawing reports render cleanly.

### Intentional Omissions & Notes
- `include/platform.h` is not needed in Python because `struct` handles byte order natively.
- `WINDOWS_SETUP.md` (C++/CMake setup guide) and compiled binaries/generated `.pcap` artifacts are excluded.
- **Same unused pieces as C++**: `QUICSNIExtractor` is implemented in `dpi/sni_extractor.py` but not wired into `FastPathProcessor`, and `--verbose` is accepted/stored on `DPIEngineConfig` without emitting extra log output.
- **Threading / GIL**: The pipeline mirrors the C++ multi-threaded architecture using Python's `threading` module, so on standard CPython CPU-bound packet inspection runs concurrently rather than in true multi-core parallel.

---

## 13. Ideas for Extending the Project

- **Wire in `QUICSNIExtractor`** inside `FastPathProcessor._inspect_payload()` for HTTP/3 / QUIC traffic.
- **Add IPv6 support** in `PacketParser`.
- **Add JSON / CSV report export** alongside terminal box reports.
- **Live packet capture** using `scapy` or `libpcap` bindings as an optional input source.
- **Multiprocessing / free-threaded Python** backend for higher multi-core throughput.

---

## 14. Attribution

Pure-Python port of [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer).
