#!/usr/bin/env python3
"""
BLACKICE-NETWATCH // Passive Network Telemetry, JA3 Fingerprinting & C2 Beacon Hunter.

Implements offline PCAP binary parsing (Ethernet/IPv4/TCP/UDP/DNS/TLS ClientHello),
Shannon entropy DNS tunneling & DGA scoring, inter-arrival periodicity C2 beacon
detection, port-scan heuristics, MITRE ATT&CK mapping, and a Matrix phosphor TUI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import statistics
import struct
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data Models & MITRE ATT&CK Taxonomy
# ---------------------------------------------------------------------------

KNOWN_JA3_SIGNATURES: Dict[str, Tuple[str, str]] = {
    "e7d705a3286e19ea42f587b344ee6865": ("Tor Browser / anomalous TLS stack", "HIGH"),
    "a0e9f5d64349fb13191bc781f81f42e1": ("CobaltStrike-like default TLS profile (lab sim)", "CRITICAL"),
    "72a589da586844d7f0818ce684948eea": ("Automated Python/Go C2 client profile", "MEDIUM"),
    "cd08e31494f9531f560d64c695473da9": ("Standard Chromium/macOS TLS 1.3", "BENIGN"),
}


@dataclass
class FlowPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    dns_query: Optional[str] = None
    ja3_string: Optional[str] = None
    ja3_hash: Optional[str] = None
    tcp_flags: int = 0


@dataclass
class DetectionAlert:
    alert_id: str
    timestamp: float
    severity: str
    category: str
    mitre_tactic: str
    mitre_technique: str
    src_ip: str
    dst_ip: str
    summary: str
    indicators: Dict[str, object] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Mathematical & Protocol Analysis Primitives
# ---------------------------------------------------------------------------

def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy H(X) in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_dns_qname(payload: bytes) -> Optional[str]:
    """Parse RFC 1035 DNS question name from a raw UDP/53 payload."""
    if len(payload) < 13:
        return None
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if qdcount < 1:
        return None
    labels: List[str] = []
    idx = 12
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:  # Compression pointer
            break
        idx += 1
        if idx + length > len(payload):
            return None
        labels.append(payload[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    return ".".join(labels) if labels else None


def compute_ja3_from_client_hello(payload: bytes) -> Optional[Tuple[str, str]]:
    """
    Extract JA3 string and MD5 fingerprint from a TLS ClientHello record:
    SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    """
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        grease = {
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
            0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
        }
        client_version = struct.unpack("!H", payload[9:11])[0]
        pos = 43
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return None
        cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        ciphers = []
        for i in range(0, cs_len, 2):
            val = struct.unpack("!H", payload[pos + i : pos + i + 2])[0]
            if val not in grease:
                ciphers.append(str(val))
        pos += cs_len
        comp_len = payload[pos]
        pos += 1 + comp_len

        exts: List[str] = []
        curves: List[str] = []
        ec_formats: List[str] = []

        if pos + 2 <= len(payload):
            ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
            pos += 2
            end_ext = min(len(payload), pos + ext_total)
            while pos + 4 <= end_ext:
                etype, elen = struct.unpack("!HH", payload[pos : pos + 4])
                pos += 4
                if etype not in grease:
                    exts.append(str(etype))
                edata = payload[pos : pos + elen]
                if etype == 10 and len(edata) >= 2:  # supported_groups
                    glen = struct.unpack("!H", edata[0:2])[0]
                    for j in range(2, min(len(edata), 2 + glen), 2):
                        gval = struct.unpack("!H", edata[j : j + 2])[0]
                        if gval not in grease:
                            curves.append(str(gval))
                elif etype == 11 and len(edata) >= 1:  # ec_point_formats
                    flen = edata[0]
                    for b in edata[1 : 1 + flen]:
                        ec_formats.append(str(b))
                pos += elen

        ja3_str = ",".join([
            str(client_version),
            "-".join(ciphers),
            "-".join(exts),
            "-".join(curves),
            "-".join(ec_formats),
        ])
        ja3_md5 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        return ja3_str, ja3_md5
    except Exception:
        return None


def parse_pcap_file(path: str) -> List[FlowPacket]:
    """Pure-Python libpcap (24-byte global header + packet records) parser."""
    packets: List[FlowPacket] = []
    with open(path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return packets
        magic = ghdr[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        else:
            raise ValueError(f"Unsupported PCAP magic bytes: {magic.hex()}")

        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            raw = f.read(incl_len)
            if len(raw) < 34:
                continue
            eth_type = struct.unpack("!H", raw[12:14])[0]
            if eth_type != 0x0800:  # IPv4 only
                continue
            ihl = (raw[14] & 0x0F) * 4
            proto_num = raw[23]
            src_ip = ".".join(str(b) for b in raw[26:30])
            dst_ip = ".".join(str(b) for b in raw[30:34])
            l4_start = 14 + ihl
            ts = ts_sec + ts_usec / 1_000_000.0

            if proto_num == 6 and len(raw) >= l4_start + 20:  # TCP
                sport, dport = struct.unpack("!HH", raw[l4_start : l4_start + 4])
                tcp_off = ((raw[l4_start + 12] >> 4) & 0x0F) * 4
                flags = raw[l4_start + 13]
                payload = raw[l4_start + tcp_off :]
                ja3_res = compute_ja3_from_client_hello(payload)
                packets.append(FlowPacket(
                    timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport, protocol="TCP",
                    length=orig_len, tcp_flags=flags,
                    ja3_string=ja3_res[0] if ja3_res else None,
                    ja3_hash=ja3_res[1] if ja3_res else None,
                ))
            elif proto_num == 17 and len(raw) >= l4_start + 8:  # UDP
                sport, dport = struct.unpack("!HH", raw[l4_start : l4_start + 4])
                payload = raw[l4_start + 8 :]
                qname = extract_dns_qname(payload) if (dport == 53 or sport == 53) else None
                packets.append(FlowPacket(
                    timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport, protocol="UDP",
                    length=orig_len, dns_query=qname,
                ))
    return packets


# ---------------------------------------------------------------------------
# Threat Detection & Behavioral Correlation Engine
# ---------------------------------------------------------------------------

class BlackIceDetector:
    """Multi-vector passive network anomaly & C2 telemetry analyzer."""

    def __init__(self) -> None:
        self.alerts: List[DetectionAlert] = []
        self._counter = 0

    def _emit(
        self,
        timestamp: float,
        severity: str,
        category: str,
        tactic: str,
        technique: str,
        src_ip: str,
        dst_ip: str,
        summary: str,
        indicators: Dict[str, object],
    ) -> None:
        self._counter += 1
        self.alerts.append(DetectionAlert(
            alert_id=f"BI-{self._counter:04d}",
            timestamp=timestamp,
            severity=severity,
            category=category,
            mitre_tactic=tactic,
            mitre_technique=technique,
            src_ip=src_ip,
            dst_ip=dst_ip,
            summary=summary,
            indicators=indicators,
        ))

    def analyze(self, packets: List[FlowPacket]) -> List[DetectionAlert]:
        self.alerts.clear()
        self._counter = 0

        flow_times: Dict[Tuple[str, str, int], List[float]] = defaultdict(list)
        syn_targets: Dict[Tuple[str, str], set] = defaultdict(set)
        dns_seen = set()

        for pkt in packets:
            # 1. DNS Tunneling / DGA Shannon Entropy Heuristic
            if pkt.dns_query:
                q = pkt.dns_query.lower().strip(".")
                labels = q.split(".")
                subdomain = ".".join(labels[:-2]) if len(labels) > 2 else labels[0]
                ent = shannon_entropy(subdomain)
                if (ent >= 3.75 and len(subdomain) >= 16) or len(q) >= 58:
                    key = (pkt.src_ip, q)
                    if key not in dns_seen:
                        dns_seen.add(key)
                        self._emit(
                            pkt.timestamp,
                            "HIGH" if ent >= 4.0 else "MEDIUM",
                            "DNS_TUNNEL_DGA",
                            "Exfiltration / Command and Control",
                            "T1071.004",
                            pkt.src_ip,
                            pkt.dst_ip,
                            f"High-entropy DNS query ({ent:.2f} bits/char, len={len(q)}): {q[:44]}",
                            {"qname": q, "entropy": round(ent, 3), "subdomain_len": len(subdomain)},
                        )

            # 2. JA3 TLS ClientHello Fingerprint Analysis
            if pkt.ja3_hash:
                sig = KNOWN_JA3_SIGNATURES.get(pkt.ja3_hash)
                if sig and sig[1] != "BENIGN":
                    self._emit(
                        pkt.timestamp,
                        sig[1],
                        "JA3_THREAT_MATCH",
                        "Command and Control",
                        "T1573.002",
                        pkt.src_ip,
                        pkt.dst_ip,
                        f"Matched suspicious JA3 {pkt.ja3_hash[:12]}… ({sig[0]})",
                        {"ja3_hash": pkt.ja3_hash, "ja3_string": pkt.ja3_string, "signature": sig[0]},
                    )

            # 3. Track TCP SYN horizontal/vertical recon
            if pkt.protocol == "TCP" and (pkt.tcp_flags & 0x02) and not (pkt.tcp_flags & 0x10):
                syn_targets[(pkt.src_ip, pkt.dst_ip)].add(pkt.dst_port)

            # 4. Collect flow inter-arrival timestamps for beacon analysis
            if pkt.protocol == "TCP" and pkt.dst_port in (80, 443, 8080, 8443, 4444):
                flow_times[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)].append(pkt.timestamp)

        # 5. Evaluate SYN port-scan sweeps
        for (src, dst), ports in syn_targets.items():
            if len(ports) >= 12:
                self._emit(
                    packets[-1].timestamp if packets else time.time(),
                    "HIGH",
                    "TCP_SYN_RECON",
                    "Discovery",
                    "T1046",
                    src,
                    dst,
                    f"Vertical TCP SYN sweep across {len(ports)} distinct ports",
                    {"port_count": len(ports), "sample_ports": sorted(ports)[:10]},
                )

        # 6. Evaluate C2 Beacon Periodicity via inter-arrival coefficient of variation
        for (src, dst, dport), times in flow_times.items():
            if len(times) < 6:
                continue
            times_sorted = sorted(times)
            deltas = [b - a for a, b in zip(times_sorted, times_sorted[1:]) if (b - a) > 0.5]
            if len(deltas) < 5:
                continue
            mean_dt = statistics.mean(deltas)
            stdev_dt = statistics.pstdev(deltas)
            cv = stdev_dt / mean_dt if mean_dt > 0 else 1.0
            if mean_dt >= 5.0 and cv <= 0.18:
                self._emit(
                    times_sorted[-1],
                    "CRITICAL" if cv <= 0.08 else "HIGH",
                    "C2_BEACON_PERIODICITY",
                    "Command and Control",
                    "T1071.001",
                    src,
                    dst,
                    f"Periodic beacon on :{dport} (interval={mean_dt:.1f}s, jitter_cv={cv:.3f}, hits={len(times)})",
                    {"dst_port": dport, "mean_interval_s": round(mean_dt, 2), "jitter_cv": round(cv, 4), "count": len(times)},
                )

        return self.alerts


# ---------------------------------------------------------------------------
# Synthetic Purple-Team Telemetry Generator (Safe Lab Simulation)
# ---------------------------------------------------------------------------

def generate_simulated_telemetry(seed: int = 1337) -> List[FlowPacket]:
    """Generate realistic benign + purple-team simulated traffic for testing & demos."""
    rng = random.Random(seed)
    base_ts = time.time() - 600.0
    pkts: List[FlowPacket] = []

    # Benign web & DNS background traffic
    benign_domains = ["api.github.com", "cdn.cloudflare.net", "updates.apple.com", "pypi.org"]
    for i in range(40):
        ts = base_ts + rng.uniform(0, 580)
        pkts.append(FlowPacket(
            timestamp=ts, src_ip="10.42.0.18", dst_ip="1.1.1.1",
            src_port=rng.randint(40000, 60000), dst_port=53, protocol="UDP",
            length=76, dns_query=rng.choice(benign_domains),
        ))
        pkts.append(FlowPacket(
            timestamp=ts + 0.1, src_ip="10.42.0.18", dst_ip="140.82.114.4",
            src_port=rng.randint(40000, 60000), dst_port=443, protocol="TCP",
            length=rng.randint(240, 1480),
            ja3_hash="cd08e31494f9531f560d64c695473da9",
            ja3_string="771,4865-4866-4867,0-23-65281-10-11,29-23-24,0",
        ))

    # Simulated periodic C2 beacon (30s +/- 4% jitter) + anomalous JA3
    t = base_ts + 15.0
    for _ in range(14):
        pkts.append(FlowPacket(
            timestamp=t, src_ip="10.42.0.91", dst_ip="198.51.100.77",
            src_port=rng.randint(49152, 65000), dst_port=443, protocol="TCP",
            length=312,
            ja3_hash="a0e9f5d64349fb13191bc781f81f42e1",
            ja3_string="771,49195-49199-52393,0-10-11-13,23-24,0",
        ))
        t += 30.0 + rng.uniform(-1.1, 1.1)

    # Simulated high-entropy DNS exfiltration / DGA queries
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(4):
        label = "".join(rng.choice(alphabet) for _ in range(36))
        pkts.append(FlowPacket(
            timestamp=base_ts + 210 + i * 11.4,
            src_ip="10.42.0.91", dst_ip="10.42.0.1",
            src_port=rng.randint(40000, 60000), dst_port=53, protocol="UDP",
            length=132, dns_query=f"{label}.c2-telemetry.example",
        ))

    # Simulated internal vertical SYN scan
    for idx, port in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 9200]):
        pkts.append(FlowPacket(
            timestamp=base_ts + 420 + idx * 0.04,
            src_ip="10.42.0.104", dst_ip="10.42.0.5",
            src_port=51200 + idx, dst_port=port, protocol="TCP",
            length=60, tcp_flags=0x02,
        ))

    pkts.sort(key=lambda p: p.timestamp)
    return pkts


# ---------------------------------------------------------------------------
# Matrix Phosphor ANSI Terminal HUD
# ---------------------------------------------------------------------------

G_BRIGHT = "\033[38;2;0;255;120m"
G_MID = "\033[38;2;0;185;90m"
G_DIM = "\033[38;2;12;90;48m"
CYAN = "\033[38;2;0;240;255m"
RED = "\033[38;2;255;64;102m"
AMBER = "\033[38;2;255;196;0m"
RESET = "\033[0m"
BOLD = "\033[1m"


def render_matrix_hud(packets: List[FlowPacket], alerts: List[DetectionAlert], animate: bool = True) -> None:
    banner = [
        "██████╗ ██╗      █████╗  ██████╗██╗  ██╗██╗ ██████╗███████╗",
        "██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██║██╔════╝██╔════╝",
        "██████╔╝██║     ███████║██║     █████╔╝ ██║██║     █████╗  ",
        "██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ██║██║     ██╔══╝  ",
        "██████╔╝███████╗██║  ██║╚██████╗██║  ██╗██║╚██████╗███████╗",
        "╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝ ╚═════╝╚══════╝",
    ]
    if animate and sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
    for line in banner:
        print(f"{G_BRIGHT}{line}{RESET}")
    print(f"{CYAN}{BOLD}NETWATCH v2.4 // PASSIVE IDS · JA3 FINGERPRINTER · C2 BEACON HUNTER{RESET}")
    print(f"{G_DIM}{'═' * 78}{RESET}")

    proto_counts = Counter(p.protocol for p in packets)
    sev_counts = Counter(a.severity for a in alerts)
    print(
        f"{G_MID}PACKETS:{RESET} {G_BRIGHT}{len(packets)}{RESET}   "
        f"{G_MID}TCP:{RESET} {CYAN}{proto_counts['TCP']}{RESET}   "
        f"{G_MID}UDP:{RESET} {CYAN}{proto_counts['UDP']}{RESET}   "
        f"{G_MID}ALERTS:{RESET} {RED}{sev_counts['CRITICAL']} CRIT{RESET} / "
        f"{AMBER}{sev_counts['HIGH']} HIGH{RESET} / {CYAN}{sev_counts['MEDIUM']} MED{RESET}"
    )
    print(f"{G_DIM}{'─' * 78}{RESET}")
    print(f"{G_BRIGHT}{BOLD}ACTIVE THREAT DETECTIONS (MITRE ATT&CK MAPPED){RESET}")
    print(f"{G_DIM}{'─' * 78}{RESET}")

    sev_color = {"CRITICAL": RED, "HIGH": AMBER, "MEDIUM": CYAN, "LOW": G_MID}
    for alert in alerts:
        c = sev_color.get(alert.severity, G_MID)
        print(
            f"{c}{BOLD}[{alert.alert_id} · {alert.severity:8s}]{RESET} "
            f"{G_BRIGHT}{alert.category:22s}{RESET} "
            f"{CYAN}({alert.mitre_technique}){RESET}"
        )
        print(f"  {G_DIM}FLOW:{RESET} {G_MID}{alert.src_ip} -> {alert.dst_ip}{RESET}  {G_DIM}TACTIC:{RESET} {alert.mitre_tactic}")
        print(f"  {G_DIM}DESC:{RESET} {alert.summary}")
        if animate and sys.stdout.isatty():
            time.sleep(0.05)

    print(f"{G_DIM}{'═' * 78}{RESET}")
    print(f"{G_MID}[MATRIX TELEMETRY LOCKED // PASSIVE MODE — ZERO PACKETS TRANSMITTED]{RESET}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="BlackIce NetWatch — Passive IDS, JA3 & C2 Beacon Analyzer")
    parser.add_argument("--pcap", help="Analyze an offline .pcap capture file")
    parser.add_argument("--demo", action="store_true", help="Run purple-team synthetic telemetry simulation")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON alerts for SIEM ingestion")
    parser.add_argument("--no-anim", action="store_true", help="Disable terminal animation delays")
    args = parser.parse_args(argv)

    if args.pcap:
        packets = parse_pcap_file(args.pcap)
    else:
        packets = generate_simulated_telemetry()

    detector = BlackIceDetector()
    alerts = detector.analyze(packets)

    if args.json:
        print(json.dumps([asdict(a) for a in alerts], indent=2))
    else:
        render_matrix_hud(packets, alerts, animate=not args.no_anim)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
