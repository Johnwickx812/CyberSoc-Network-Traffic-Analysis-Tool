# Threat Hunting Methodology

This document describes the detection logic used by the SOC PCAP Analyzer platform.

## Philosophy

The platform **never automatically declares malware infection**. All findings include:

- **Confidence level**: Low, Medium, High, Critical
- **Evidence**: Specific indicators that triggered the detection
- **Explanation**: Why the score was assigned

Analysts must correlate findings with organizational context before escalation.

## Detection Categories

### 1. Beaconing / C2 Communication

**Method**: Statistical analysis of connection intervals per flow.

**Indicators**:
- Regular time intervals between connections to same destination
- Low jitter (coefficient of variation < 0.3)
- Minimum 10 connections to same `(src, dst, port)`
- Interval range 5 seconds to 1 hour

**Confidence scoring**:
- Connection count ≥ 50: +2
- Jitter < 0.1: +2
- Interval 30s–600s (typical C2): +1

### 2. Domain Generation Algorithm (DGA)

**Method**: Shannon entropy analysis on domain labels.

**Indicators**:
- Entropy > 3.5 on subdomain label
- High consonant ratio (> 60%)
- Label length ≥ 8 characters

### 3. Suspicious DNS

**Indicators**:
- NXDOMAIN responses (failed lookups)
- Long domain names (> 50 chars) — potential DNS tunneling
- Suspicious TLDs (.xyz, .top, .gq, .tk, etc.)

### 4. HTTP Threats

**Indicators**:
- Encoded URLs (> 5 percent-encoded characters)
- Command execution patterns (`cmd=`, `exec=`, `eval(`)
- Webshell paths (c99, r57, wso, shell.php)
- Credential transmission in URLs
- Payload downloads (octet-stream, exe content types)

### 5. TLS Anomalies

**Indicators**:
- Self-signed certificates
- Expired certificates
- Weak cipher suites (RC4, DES, NULL, EXPORT)

### 6. Credential Exposure

**Indicators**:
- FTP PASS commands in cleartext
- HTTP URLs containing password/credential keywords

### 7. Email Threats (SMTP)

**Indicators**:
- Phishing keywords in subjects
- Suspicious attachment extensions (.exe, .scr, .hta, .iso)
- Credential harvesting URLs in email body

### 8. Lateral Movement / Scanning

**Indicators**:
- Single source contacting > 20 unique destinations on multiple ports
- High connection count to diverse targets

### 9. Data Exfiltration

**Indicators**:
- Outbound data volume > 10 MB from single host
- Combined with beaconing or unusual ports increases confidence

### 10. File Detection

**Method**: Magic byte signature matching on packet payloads.

**Detected types**: PE, ZIP, RAR, ELF, PDF, Office, JavaScript, PowerShell

**Hashes**: MD5, SHA1, SHA256 calculated on extracted content.

## Investigation Workflow

1. **Upload PCAP** → Review executive summary and risk score
2. **Check IOCs** → Cross-reference with SIEM/EDR
3. **Review timeline** → Identify attack sequence
4. **Examine malware findings** → Focus on High/Critical confidence
5. **Validate with threat intel** → Configure API keys for enrichment
6. **Generate report** → Share PDF with stakeholders
7. **Escalate** → Based on risk classification and organizational policy

## False Positive Mitigation

- Confidence levels prevent automatic blocking
- Multiple corroborating indicators required for Critical classification
- Private IP addresses filtered from external IOC lists
- Known-good patterns (e.g., regular DNS to CDN) not flagged
- Analyst review always recommended for Medium+ findings

## Recommended Actions by Risk Level

| Level | Action |
|-------|--------|
| Informational | Log and monitor |
| Low | Review during next shift |
| Medium | Investigate within 4 hours |
| High | Investigate immediately, isolate if confirmed |
| Critical | Immediate response, incident declaration |
