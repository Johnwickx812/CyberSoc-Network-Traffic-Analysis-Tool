# SOC PCAP Analyzer

A production-quality network forensics platform that automates 60–70% of a SOC analyst's PCAP investigation workflow. Upload a `.pcap` or `.pcapng` file and receive automated network analysis, IOC extraction, threat hunting, timeline generation, risk scoring, and executive reports.

![Python](https://img.shields.io/badge/Python-3.12+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green)
![React](https://img.shields.io/badge/React-19-61DAFB)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Features

- **Network Overview** — Packets, bytes, protocols, hosts, conversations, top talkers
- **Protocol Analysis** — DNS, HTTP, TLS, FTP, SMTP deep inspection
- **IOC Extraction** — IPs, domains, URLs, emails, hashes (JSON/CSV/PDF export)
- **Threat Hunting** — Beaconing, C2, exfiltration, port scanning, DGA detection
- **Beacon Detection** — Periodicity-based analysis (not packet count alone)
- **Risk Scoring** — 0–100 score with Informational → Critical classification
- **Threat Intelligence** — Pluggable VT, AbuseIPDB, OTX, ThreatFox, GreyNoise
- **Reporting** — Executive summary, technical report, PDF/JSON/CSV export
- **SOC Dashboard** — Dark-mode React UI with Recharts visualizations

## Architecture

```
soc-pcap-analyzer/
├── backend/          # FastAPI + PyShark/Scapy analyzers
│   ├── app/
│   │   ├── analyzers/    # Network, DNS, HTTP, TLS, FTP, SMTP, IOC, malware
│   │   ├── threat_intel/ # Pluggable TI providers
│   │   ├── reporting/    # PDF, JSON, CSV, executive summary
│   │   ├── api/          # REST endpoints
│   │   └── services/     # Analysis orchestration
│   └── tests/
├── frontend/         # React + TypeScript + TailwindCSS
├── docker/           # Docker Compose (backend + frontend + PostgreSQL)
├── uploads/          # PCAP storage
└── reports/          # Generated reports
```

## Quick Start

### Docker (Recommended)

```bash
cd docker
docker compose up --build
```

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API Docs: http://localhost:8000/docs

### Local Development

**Backend:**

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Requires tshark (Wireshark CLI)
sudo apt install tshark   # Debian/Ubuntu

uvicorn app.main:app --reload --port 8000
```

**Frontend:**

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:3000

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/upload` | Upload PCAP file |
| POST | `/api/v1/analyze/{id}` | Trigger/re-trigger analysis |
| GET | `/api/v1/report/{id}` | Full JSON report |
| GET | `/api/v1/report/{id}/pdf` | Download PDF report |
| GET | `/api/v1/report/{id}/csv` | Download IOC CSV |
| GET | `/api/v1/ioc/{id}` | Extracted IOCs |
| GET | `/api/v1/timeline/{id}` | Event timeline |
| GET | `/api/v1/summary/{id}` | Executive summary |
| GET | `/api/v1/dashboard/{id}` | Dashboard data |
| GET | `/api/v1/status/{id}` | Analysis status |

## Threat Intelligence (Optional)

Copy `.env.example` to `.env` and add API keys. The platform works fully without keys — threat intel enrichment is additive.

```env
VIRUSTOTAL_API_KEY=your_key
ABUSEIPDB_API_KEY=your_key
OTX_API_KEY=your_key
GREYNOISE_API_KEY=your_key
```

## Testing

```bash
cd backend
pip install -r requirements.txt
pytest -v --cov=app --cov-report=term-missing
```

## Documentation

- [Installation Guide](docs/installation.md)
- [Docker Guide](docs/docker.md)
- [Architecture](docs/architecture.md)
- [Threat Hunting Methodology](docs/threat-hunting.md)

## Security

- Upload validation (type, size, magic bytes)
- Path traversal prevention
- No execution of uploaded content
- Sanitized filenames
- Configurable upload size limits

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.12, FastAPI, PyShark, Scapy, Pandas |
| Frontend | React 19, TypeScript, TailwindCSS, Recharts |
| Database | SQLite (dev), PostgreSQL (prod) |
| Reports | ReportLab (PDF) |
| Deployment | Docker, Docker Compose, Nginx |

## License

MIT
