# Packet Analyzer & Multi-threaded DPI Engine (Python)

A pure-Python port (zero external dependencies, Python 3.10+ stdlib only) of the C++ Packet Analyzer & Deep Packet Inspection (DPI) Engine.

## Architecture

```
PCAP Reader
   │  hash(5-tuple) % num_lbs
   ▼
Load Balancer Threads (LB0, LB1, ...)
   │  hash(5-tuple) % fps_per_lb
   ▼
Fast Path Processor Threads (FP0, FP1, FP2, FP3, ...)
   │  Connection tracking · TLS SNI · HTTP Host · DNS · Rule matching
   ▼
Output Writer Thread -> filtered.pcap
```

## Project Layout

| Module / Script | C++ Counterpart | Purpose |
|---|---|---|
| `dpi/types.py` | `types.h` / `types.cpp` | `FiveTuple`, deterministic hash, `AppType`, SNI classifier, `Connection`, `PacketJob`, `DPIStats` |
| `dpi/pcap_reader.py` | `pcap_reader.h` / `pcap_reader.cpp` | Binary PCAP reader (LE/BE byte-order support) and writer |
| `dpi/packet_parser.py` | `packet_parser.h` / `packet_parser.cpp` | Ethernet, IPv4, TCP, and UDP parser |
| `dpi/sni_extractor.py` | `sni_extractor.h` / `sni_extractor.cpp` | TLS Client Hello SNI, QUIC Initial SNI, HTTP `Host`, and DNS query extractors |
| `dpi/thread_safe_queue.py` | `thread_safe_queue.h` | Bounded thread-safe FIFO queue with timeout and shutdown |
| `dpi/rule_manager.py` | `rule_manager.h` / `rule_manager.cpp` | Thread-safe IP, App, Domain (with `*.` wildcards), and Port blocking + save/load |
| `dpi/connection_tracker.py` | `connection_tracker.h` / `connection_tracker.cpp` | Per-FP flow table (LRU eviction, stale cleanup) and `GlobalConnectionTable` |
| `dpi/load_balancer.py` | `load_balancer.h` / `load_balancer.cpp` | Consistent five-tuple hash load balancers and `LBManager` |
| `dpi/fast_path.py` | `fast_path.h` / `fast_path.cpp` | Fast Path worker threads, DPI inspection, TCP state tracking, and `FPManager` |
| `dpi/dpi_engine.py` | `dpi_engine.h` / `dpi_engine.cpp` | Multi-threaded `DPIEngine` orchestrator and reports |
| `main.py` | `src/main.cpp` | Basic packet analyzer CLI |
| `main_simple.py` | `src/main_simple.cpp` | Simple single-threaded TLS SNI extractor CLI |
| `main_working.py` | `src/main_working.cpp` | Single-threaded DPI engine CLI |
| `main_dpi.py` | `src/main_dpi.cpp` | Full multi-threaded DPI engine v1.0 CLI |
| `dpi_mt.py` | `src/dpi_mt.cpp` | Standalone multi-threaded DPI engine v2.0 CLI |
| `generate_test_pcap.py` | `generate_test_pcap.py` | Generates `test_dpi.pcap` with TLS, HTTP, DNS, and blocked-IP traffic |
| `tests/test_dpi.py` | — | End-to-end `unittest` suite |

## Usage

Generate a sample PCAP file first:

```bash
python generate_test_pcap.py
```

### 1. Basic Packet Analyzer
```bash
python main.py test_dpi.pcap 5
```

### 2. Simple SNI Extractor
```bash
python main_simple.py test_dpi.pcap
```

### 3. Single-threaded DPI Engine
```bash
python main_working.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
```

### 4. Full Multi-threaded DPI Engine (v1.0)
```bash
python main_dpi.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain *.tiktok.com --lbs 2 --fps 2
```

### 5. Standalone Multi-threaded DPI Engine (v2.0)
```bash
python dpi_mt.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --lbs 2 --fps 2
```

## Supported Applications

`Google`, `YouTube`, `Facebook`, `Instagram`, `Twitter/X`, `Netflix`, `Amazon`, `Microsoft`, `Apple`, `WhatsApp`, `Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Attribution

Python port of [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer).
