# Threat Hunting Methodology

This document describes the evidence-based detection logic used by the SOC PCAP Analyzer.

## Philosophy

The platform **never automatically declares malware infection** and **never attributes malware families** (e.g., Emotet, Cobalt Strike) without corroborating threat intelligence evidence.

Every finding includes:

| Field | Description |
|-------|-------------|
| **Finding** | What was observed (always prefixed with Potential/Suspicious where applicable) |
| **Evidence** | Specific packet-derived facts |
| **Flows Involved** | Source → destination flows |
| **IOC References** | Related indicators for TI lookup |
| **Confidence** | Low / Medium / High Confidence |
| **Analyst Explanation** | Plain-language context and false-positive guidance |

When evidence is insufficient, the platform states: *"Insufficient evidence to confirm malicious activity."*

## False Positive Reduction

The following are **not** flagged as malicious on their own:

- TLS/encrypted traffic
- High packet counts
- Non-standard ports
- Random URL paths
- Self-signed certificates
- Suspicious TLDs

Elevated severity requires **correlated indicators** (e.g., beaconing + TI hit, DGA + NXDOMAIN volume, payload download + periodic callbacks).

## Detection Categories

### 1. Potential Beaconing

**Method**: Statistical interval analysis per flow — not packet count.

- Mean interval, standard deviation, jitter (CV)
- Minimum 10 connections to same `(src, dst, port)`
- Interval range 5s–3600s, jitter threshold ≤ 0.3

**MITRE**: T1071, T1571

### 2. DGA-Like Domains

**Method**: Shannon entropy + consonant ratio on domain labels.

- Entropy > 3.0, consonant ratio > 60%, label ≥ 8 chars
- Risk score increases only when correlated with TI or beaconing

### 3. DNS Tunneling (Potential)

Requires long DNS queries **and** elevated NXDOMAIN or beacon correlation.

**MITRE**: T1071.004

### 4. HTTP Threats

- Credential patterns in URLs (confirmed exposure)
- Executable/script content-type downloads
- Webshell path patterns (only elevated with behavioral correlation)
- HTTP tunneling: long encoded POST URIs + correlation

### 5. TLS Observations

Certificates are reported for analyst review. Self-signed or expired certs do **not** increase risk score alone.

### 6. Behavioral Detections

| Category | Threshold | Correlation Required |
|----------|-----------|---------------------|
| Port scanning | ≥25 hosts, ≥75 pairs, ≥10 ports | Multi-destination + multi-port |
| Brute force | ≥50 connections to auth port | None (high volume) |
| Lateral movement | ≥2 internal targets, ≥2 admin ports each | Internal-only |
| Data exfiltration | >50 MB outbound | TI or HTTP activity for Medium |
| Coordinated communication | ≥8 hosts → same external IP | Beacon or DGA |

## Threat Intelligence

Supported providers (all optional):

- **VirusTotal** — IP, domain, URL, hash reputation
- **AbuseIPDB** — Abuse confidence score, report count
- **AlienVault OTX** — Threat pulse matching

When API keys are absent, enrichment is silently skipped. Analysis continues with local heuristics.

## Risk Scoring

| Score | Classification |
|-------|---------------|
| 0–20 | Informational |
| 21–40 | Low |
| 41–60 | Medium |
| 61–80 | High |
| 81–100 | Critical |

Scores are based on correlated factors, not single weak signals.

## MITRE ATT&CK Mapping

Findings are mapped to MITRE ATT&CK technique IDs where applicable. Mapping indicates behavioral similarity — not confirmed adversary attribution.
