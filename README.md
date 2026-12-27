# BLACKICE-NETWATCH

> **Passive Network Telemetry, JA3 TLS Fingerprinter, DNS Entropy/DGA Analyzer & C2 Beacon Hunter** — wrapped in a zero-dependency Matrix phosphor terminal HUD.

```mermaid
flowchart LR
    PCAP["Offline PCAP / Lab Telemetry"] --> Parser["L2-L7 Binary Decoder (Ethernet/IPv4/TCP/UDP/DNS/TLS)"]
    Parser --> JA3["JA3 ClientHello MD5 Engine"]
    Parser --> DNS["Shannon Entropy & DGA Scorer"]
    Parser --> Beacon["Inter-Arrival Jitter / CV Analyzer"]
    Parser --> Recon["TCP SYN Sweep Correlator"]
    JA3 & DNS & Beacon & Recon --> MITRE["MITRE ATT&CK Tagger + Matrix HUD / SIEM JSON"]
```

## Capabilities

- **Pure-Python Binary PCAP Parser**: Decodes libpcap global/packet headers, Ethernet frames, IPv4, TCP flags, UDP, RFC 1035 DNS queries, and TLS `ClientHello` handshakes without root privileges or external C libraries.
- **JA3 TLS Fingerprinting**: Strips GREASE values per RFC 8701, extracts `(SSLVersion, Ciphers, Extensions, EllipticCurves, PointFormats)`, computes MD5 fingerprints, and flags suspicious profiles (`T1573.002`).
- **DNS Tunneling & DGA Entropy Engine**: Calculates per-label Shannon entropy $H(X) = -\sum p(x)\log_2 p(x)$ to surface high-entropy exfiltration subdomains (`T1071.004`).
- **C2 Beacon Periodicity Detection**: Computes inter-arrival mean and coefficient of variation ($\text{CV} = \sigma / \mu$) across long-lived HTTPS/TCP flows to detect low-jitter automated callbacks (`T1071.001`).
- **TCP SYN Recon Detection**: Flags horizontal/vertical port-sweep bursts (`T1046`).
- **SIEM-Ready Output**: Switch between the Matrix phosphor ANSI HUD and structured `--json` alert streams.

## Quick Start

```bash
# Run the built-in purple-team lab simulation in the Matrix HUD
python3 blackice.py --demo

# Analyze an offline capture file
python3 blackice.py --pcap capture.pcap

# Export MITRE ATT&CK-mapped alerts as JSON for SIEM ingestion
python3 blackice.py --demo --json

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.4.0`** | `2026-03` | Refined C2 beacon jitter-coefficient scoring, expanded MITRE ATT&CK v15 alert mappings, and hardened zero-dependency PCAPv2 edge-case parsing. |
| **`v2.1.0`** | `2025-05` | Added `--json` SIEM-ready alert stream export and automated DGA subdomain Shannon entropy threshold calibration. |
| **`v1.8.0`** | `2024-04` | Added RFC 8701 GREASE-filtered JA3 MD5 TLS ClientHello fingerprinting and synthetic offline attack-capture lab (`--demo`). |
| **`v1.4.0`** | `2023-02` | Implemented DNS tunneling payload-length anomaly detector and horizontal/vertical SYN port-sweep correlator. |
| **`v1.0.0`** | `2022-01` | First stable release: pure-Python binary libpcap decoder (Ethernet/IPv4/TCP/UDP) with real-time Matrix ANSI terminal HUD. |
| **`v0.5.0`** | `2021-03` | Added offline packet reassembly and flow-interval periodicity statistics for long-dwell beacon hunting. |
| **`v0.1.0`** | `2020-07` | Initial raw PCAP header parser and basic passive IPv4/TCP flow summary CLI. |

## License

MIT — for defensive monitoring, threat hunting, and authorized purple-team lab analysis.
