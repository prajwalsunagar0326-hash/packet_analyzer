"""Unit and integration tests for the Python Packet Analyzer & DPI Engine."""

from __future__ import annotations

import os
import tempfile
import unittest

from dpi import (
    AppType,
    ConnectionState,
    ConnectionTracker,
    DNSExtractor,
    DPIEngine,
    EtherType,
    FiveTuple,
    HTTPHostExtractor,
    PacketParser,
    PcapGlobalHeader,
    PcapPacketHeader,
    PcapReader,
    PcapWriter,
    Protocol,
    RuleManager,
    SNIExtractor,
    TCPFlags,
    ThreadSafeQueue,
    app_type_to_string,
    five_tuple_hash,
    ip_to_string,
    parse_ip,
    sni_to_app_type,
)
from dpi.dpi_engine import DPIEngineConfig
import dpi_mt
import generate_test_pcap as gen
import main
import main_simple
import main_working


def _build_tls_packet(src_ip: str, dst_ip: str, src_port: int, sni: str) -> bytes:
    eth = gen.create_ethernet_header("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
    tls = gen.create_tls_client_hello(sni)
    tcp = gen.create_tcp_header(src_port, 443, 1000, 1001, 0x18, len(tls))
    ip = gen.create_ip_header(src_ip, dst_ip, Protocol.TCP, len(tcp) + len(tls))
    return eth + ip + tcp + tls


class TestTypesAndHelpers(unittest.TestCase):
    def test_ip_roundtrip(self) -> None:
        self.assertEqual(ip_to_string(parse_ip("192.168.1.50")), "192.168.1.50")
        self.assertEqual(ip_to_string(parse_ip("8.8.8.8")), "8.8.8.8")

    def test_five_tuple_hash_and_reverse(self) -> None:
        t = FiveTuple(parse_ip("10.0.0.1"), parse_ip("10.0.0.2"), 12345, 443, Protocol.TCP)
        self.assertEqual(five_tuple_hash(t), five_tuple_hash(t))
        rev = t.reverse()
        self.assertEqual(rev.reverse(), t)
        self.assertNotEqual(five_tuple_hash(t), five_tuple_hash(rev))

    def test_sni_to_app_type(self) -> None:
        self.assertEqual(sni_to_app_type("www.youtube.com"), AppType.YOUTUBE)
        self.assertEqual(sni_to_app_type("www.facebook.com"), AppType.FACEBOOK)
        self.assertEqual(sni_to_app_type("www.netflix.com"), AppType.NETFLIX)
        self.assertEqual(sni_to_app_type("www.microsoft.com"), AppType.MICROSOFT)
        self.assertEqual(sni_to_app_type("twitter.com"), AppType.TWITTER)
        self.assertEqual(sni_to_app_type("x.com"), AppType.TWITTER)
        self.assertEqual(sni_to_app_type("github.com"), AppType.GITHUB)
        self.assertEqual(sni_to_app_type("unknown-site.example"), AppType.HTTPS)
        self.assertEqual(sni_to_app_type(""), AppType.UNKNOWN)
        self.assertEqual(app_type_to_string(AppType.TWITTER), "Twitter/X")


class TestPcapAndParser(unittest.TestCase):
    def test_pcap_read_write_little_endian(self) -> None:
        pkt = _build_tls_packet("192.168.1.10", "142.250.185.110", 51234, "www.youtube.com")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sample.pcap")
            with PcapWriter(path) as writer:
                writer.write_global_header()
                writer.write_packet(pkt, ts_sec=1700000000, ts_usec=42)

            with PcapReader() as reader:
                self.assertTrue(reader.open(path, verbose=False))
                self.assertFalse(reader.needs_byte_swap)
                raw = reader.read_next_packet()
                self.assertIsNotNone(raw)
                self.assertEqual(raw.data, pkt)
                self.assertEqual(raw.header.ts_usec, 42)
                self.assertIsNone(reader.read_next_packet())

    def test_pcap_read_big_endian_swapped(self) -> None:
        pkt = _build_tls_packet("192.168.1.10", "142.250.185.206", 51235, "www.google.com")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "be.pcap")
            with open(path, "wb") as f:
                f.write(PcapGlobalHeader(magic_number=0xA1B2C3D4).pack(endian=">"))
                f.write(
                    PcapPacketHeader(
                        ts_sec=1700000123,
                        ts_usec=999,
                        incl_len=len(pkt),
                        orig_len=len(pkt),
                    ).pack(endian=">")
                )
                f.write(pkt)

            with PcapReader() as reader:
                self.assertTrue(reader.open(path, verbose=False))
                self.assertTrue(reader.needs_byte_swap)
                raw = reader.read_next_packet()
                self.assertIsNotNone(raw)
                self.assertEqual(raw.header.ts_sec, 1700000123)
                self.assertEqual(raw.header.ts_usec, 999)
                self.assertEqual(raw.data, pkt)

    def test_packet_parser_and_extractors(self) -> None:
        tls_raw = _build_tls_packet("192.168.1.100", "142.250.185.110", 50000, "www.youtube.com")
        parsed = PacketParser.parse(
            type("Raw", (), {"header": PcapPacketHeader(0, 0, len(tls_raw), len(tls_raw)), "data": tls_raw})()
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.ether_type, EtherType.IPv4)
        self.assertTrue(parsed.has_ip)
        self.assertTrue(parsed.has_tcp)
        self.assertEqual(parsed.src_ip, "192.168.1.100")
        self.assertEqual(parsed.dest_port, 443)
        self.assertEqual(parsed.tcp_flags, TCPFlags.PSH | TCPFlags.ACK)
        self.assertEqual(SNIExtractor.extract(parsed.payload_data), "www.youtube.com")
        exts = SNIExtractor.extract_extensions(parsed.payload_data)
        self.assertIn(0x0000, [e[0] for e in exts])

        http_payload = gen.create_http_request("example.com")
        self.assertEqual(HTTPHostExtractor.extract(http_payload), "example.com")

        dns_payload = gen.create_dns_query("api.twitter.com")
        self.assertEqual(DNSExtractor.extract_query(dns_payload), "api.twitter.com")


class TestRuleManagerAndTracker(unittest.TestCase):
    def test_rules_wildcard_and_persistence(self) -> None:
        rm = RuleManager()
        rm.block_ip("192.168.1.50")
        rm.block_app(AppType.YOUTUBE)
        rm.block_domain("*.tiktok.com")
        rm.block_port(23)

        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.50"), 443, AppType.GOOGLE, "www.google.com"))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.10"), 23, AppType.UNKNOWN, ""))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.10"), 443, AppType.YOUTUBE, "www.youtube.com"))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.10"), 443, AppType.HTTPS, "v16.tiktok.com"))
        self.assertIsNone(rm.should_block(parse_ip("192.168.1.10"), 443, AppType.GITHUB, "github.com"))

        with tempfile.TemporaryDirectory() as tmp:
            rules_path = os.path.join(tmp, "rules.txt")
            self.assertTrue(rm.save_rules(rules_path))

            rm2 = RuleManager()
            self.assertTrue(rm2.load_rules(rules_path))
            self.assertTrue(rm2.is_ip_blocked(parse_ip("192.168.1.50")))
            self.assertTrue(rm2.is_app_blocked(AppType.YOUTUBE))
            self.assertTrue(rm2.is_domain_blocked("www.tiktok.com"))
            self.assertTrue(rm2.is_port_blocked(23))

    def test_connection_tracker_and_eviction(self) -> None:
        tracker = ConnectionTracker(fp_id=0, max_connections=2)
        t1 = FiveTuple(1, 2, 1000, 443, Protocol.TCP)
        t2 = FiveTuple(1, 3, 1001, 443, Protocol.TCP)
        t3 = FiveTuple(1, 4, 1002, 443, Protocol.TCP)

        c1 = tracker.get_or_create_connection(t1)
        tracker.classify_connection(c1, AppType.GOOGLE, "www.google.com")
        self.assertEqual(c1.state, ConnectionState.CLASSIFIED)
        self.assertIs(tracker.get_connection(t1.reverse()), c1)

        tracker.get_or_create_connection(t2)
        tracker.get_or_create_connection(t3)
        self.assertEqual(tracker.get_active_count(), 2)

    def test_thread_safe_queue_shutdown(self) -> None:
        q: ThreadSafeQueue[int] = ThreadSafeQueue(max_size=2)
        self.assertTrue(q.try_push(1))
        self.assertTrue(q.try_push(2))
        self.assertFalse(q.try_push(3))
        self.assertEqual(q.pop(), 1)
        q.shutdown()
        self.assertEqual(q.pop(), 2)
        self.assertIsNone(q.pop())


class TestEndToEndEngines(unittest.TestCase):
    def _create_test_pcap(self, path: str) -> None:
        orig_cwd = os.getcwd()
        os.chdir(os.path.dirname(path))
        try:
            gen.main()
        finally:
            os.chdir(orig_cwd)

    def test_dpi_engine_v1_and_v2_and_clis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_pcap = os.path.join(tmp, "test_dpi.pcap")
            out_v1 = os.path.join(tmp, "out_v1.pcap")
            out_v2 = os.path.join(tmp, "out_v2.pcap")
            out_working = os.path.join(tmp, "out_working.pcap")
            self._create_test_pcap(input_pcap)

            # DPIEngine v1 (main_dpi backend)
            engine = DPIEngine(DPIEngineConfig(num_load_balancers=2, fps_per_lb=2))
            self.assertTrue(engine.initialize())
            engine.block_ip("192.168.1.50")
            engine.block_app("YouTube")
            engine.block_domain("*.tiktok.com")
            self.assertTrue(engine.process_file(input_pcap, out_v1))

            snap = engine.stats.snapshot()
            self.assertEqual(snap["total_packets"], 77)
            self.assertEqual(snap["forwarded_packets"] + snap["dropped_packets"], 77)
            # 5 packets from 192.168.1.50 + 1 YouTube ClientHello + 1 TikTok ClientHello = 7
            self.assertEqual(snap["dropped_packets"], 7)

            with PcapReader() as reader:
                self.assertTrue(reader.open(out_v1, verbose=False))
                written = list(reader)
            self.assertEqual(len(written), 70)

            # DPIEngine v2 (dpi_mt CLI)
            rc = dpi_mt.main(
                ["dpi_mt.py", input_pcap, out_v2, "--block-ip", "192.168.1.50", "--block-app", "YouTube"]
            )
            self.assertEqual(rc, 0)
            with PcapReader() as reader:
                self.assertTrue(reader.open(out_v2, verbose=False))
                self.assertEqual(len(list(reader)), 71)

            # Single-threaded CLI
            rc = main_working.main(
                ["main_working.py", input_pcap, out_working, "--block-ip", "192.168.1.50", "--block-app", "YouTube"]
            )
            self.assertEqual(rc, 0)
            with PcapReader() as reader:
                self.assertTrue(reader.open(out_working, verbose=False))
                self.assertEqual(len(list(reader)), 71)

            # Basic analyzer & simple SNI CLIs
            self.assertEqual(main.main(["main.py", input_pcap, "2"]), 0)
            self.assertEqual(main_simple.main(["main_simple.py", input_pcap]), 0)


if __name__ == "__main__":
    unittest.main()
