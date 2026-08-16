# Architecture

## System Overview

```mermaid
graph TB
    subgraph Client
        UI[React Dashboard]
    end

    subgraph Backend
        API[FastAPI Router]
        SVC[Analysis Service]
        subgraph Analyzers
            NET[Network]
            DNS[DNS]
            HTTP[HTTP]
            TLS[TLS]
            FTP[FTP]
            SMTP[SMTP]
            IOC[IOC Extractor]
            MAL[Malware Hunter]
            BEA[Beacon Detector]
            RISK[Risk Scorer]
        end
        TI[Threat Intel Engine]
        REP[Reporting Engine]
        DB[(SQLite / PostgreSQL)]
    end

    UI -->|Upload PCAP| API
    API --> SVC
    SVC --> Analyzers
    SVC --> TI
    SVC --> REP
    SVC --> DB
    API -->|JSON/PDF| UI
```

## Analysis Pipeline

1. **Upload** — File validated (type, size, magic bytes), stored securely
2. **Parse** — PyShark reads packets into unified `ParsedPacket` objects
3. **Analyze** — All modules run against shared packet list
4. **Enrich** — Threat intel providers check extracted IOCs (optional)
5. **Score** — Risk engine aggregates findings into 0–100 score
6. **Report** — Executive summary, PDF, JSON, CSV generated
7. **Store** — Results persisted to database

## Module Design

Each analyzer follows the same pattern:

```python
class SomeAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket]) -> SomeAnalysis:
        ...
        return result  # dataclass with to_dict()
```

Analyzers are stateless and receive pre-parsed packets for efficiency (single PCAP read).

## Beacon Detection Algorithm

Unlike simple packet-count heuristics, beacon detection uses:

1. Group packets by `(src_ip, dst_ip, dst_port)` flow
2. Require minimum connection count (default: 10)
3. Calculate inter-arrival intervals
4. Compute jitter = stddev / mean
5. Flag flows with low jitter (< 0.3) and regular intervals (5s–3600s)
6. Assign confidence based on count, jitter, and interval range

## Risk Scoring

Weighted additive model capped at 100:

| Factor | Weight |
|--------|--------|
| Malicious VT hit | +40 |
| Known malware domain | +30 |
| DGA domain | +25 |
| Data exfiltration | +25 |
| Webshell indicator | +35 |
| Beaconing | +20 |
| Suspicious download | +20 |
| Credential exposure | +15 |
| Port scan | +15 |
| Phishing | +20 |

Classification: 0–20 Informational, 21–40 Low, 41–60 Medium, 61–80 High, 81–100 Critical.

## Threat Intelligence

Pluggable provider architecture (all optional):

```
ThreatIntelProvider (ABC)
├── VirusTotalProvider   — IP, domain, URL, hash reputation
├── AbuseIPDBProvider    — IP abuse confidence score
└── AlienVaultOTXProvider — Threat pulses and IOC matching
```

Providers with missing API keys are skipped gracefully. No errors are shown to users.

## Data Flow

```
PCAP File → PacketCaptureReader → ParsedPacket[]
    → [NetworkAnalyzer, DNSAnalyzer, ...] → dict results
    → IOCExtractor → ThreatIntelEngine → RiskScorer
    → ExecutiveSummary + PDF/JSON/CSV → Database
```

## Security Model

- Filenames sanitized, path traversal blocked
- Uploaded files never executed
- File type validated by extension AND magic bytes
- Size limits enforced server-side
- No shell commands on user input
