#!/usr/bin/env python3
"""DPI Engine v1.0 CLI (full multi-threaded Reader -> LB -> FP -> Output architecture)."""

from __future__ import annotations

import sys

from dpi.dpi_engine import DPIEngine, DPIEngineConfig


def _configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def print_usage(program: str) -> None:
    print(
        f"""
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: {program} <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic to internet)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Examples:
  {program} capture.pcap filtered.pcap
  {program} capture.pcap filtered.pcap --block-app YouTube
  {program} capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
  {program} capture.pcap filtered.pcap --rules blocking_rules.txt

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord,
  GitHub, Cloudflare

Architecture:
  ┌─────────────┐
  │ PCAP Reader │  Reads packets from input file
  └──────┬──────┘
         │ hash(5-tuple) % num_lbs
         ▼
  ┌───────────────┐
  │ Load Balancer │  2 LB threads distribute to FPs
  │   LB0 │ LB1   │
  └──┬─────────┬──┘
     │         │  hash(5-tuple) % fps_per_lb
     ▼         ▼
  ┌──┴──┐   ┌──┴──┐
  │FP0-1│   │FP2-3│  4 FP threads: DPI, classification, blocking
  └──┬──┘   └──┬──┘
     │         │
     ▼         ▼
  ┌───────────────┐
  │ Output Writer │  Writes forwarded packets to output
  └───────────────┘
"""
    )


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    args = sys.argv if argv is None else argv

    if len(args) >= 2 and args[1] in ("--help", "-h"):
        print_usage(args[0])
        return 0

    if len(args) < 3:
        print_usage(args[0])
        return 1

    input_file = args[1]
    output_file = args[2]

    config = DPIEngineConfig(num_load_balancers=2, fps_per_lb=2)
    block_ips: list[str] = []
    block_apps: list[str] = []
    block_domains: list[str] = []
    rules_file = ""

    i = 3
    while i < len(args):
        arg = args[i]
        if arg == "--block-ip" and i + 1 < len(args):
            i += 1
            block_ips.append(args[i])
        elif arg == "--block-app" and i + 1 < len(args):
            i += 1
            block_apps.append(args[i])
        elif arg == "--block-domain" and i + 1 < len(args):
            i += 1
            block_domains.append(args[i])
        elif arg == "--rules" and i + 1 < len(args):
            i += 1
            rules_file = args[i]
        elif arg == "--lbs" and i + 1 < len(args):
            i += 1
            config.num_load_balancers = int(args[i])
        elif arg == "--fps" and i + 1 < len(args):
            i += 1
            config.fps_per_lb = int(args[i])
        elif arg == "--verbose":
            config.verbose = True
        elif arg in ("--help", "-h"):
            print_usage(args[0])
            return 0
        i += 1

    engine = DPIEngine(config)
    if not engine.initialize():
        print("Failed to initialize DPI engine", file=sys.stderr)
        return 1

    if rules_file:
        engine.load_rules(rules_file)

    for ip in block_ips:
        engine.block_ip(ip)
    for app in block_apps:
        engine.block_app(app)
    for domain in block_domains:
        engine.block_domain(domain)

    if not engine.process_file(input_file, output_file):
        print("Failed to process file", file=sys.stderr)
        return 1

    print("\nProcessing complete!")
    print(f"Output written to: {output_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
