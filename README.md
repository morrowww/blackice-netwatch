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

## License

MIT — for defensive monitoring, threat hunting, and authorized purple-team lab analysis.
