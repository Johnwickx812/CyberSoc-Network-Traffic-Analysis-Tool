# SOC PCAP Analyzer — Production-Grade SOC Investigation Platform

[![Python](https://img.shields.io/badge/Python-3.12+-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-19-61DAFB)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue)](https://www.typescriptlang.org)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A persistent, evidence-driven, human-readable SOC investigation platform where cybersecurity analysts can upload PCAP files, analyze network and protocol activity, hunt for threats, annotate findings, revisit historical investigations, and generate publication-grade PDF/CSV/JSON reports.

---

## 🌟 Core Features

- **Persistent Investigation Model** — Every PCAP upload creates a persistent database investigation record stored safely across sessions and restarts.
- **Role-Based Access Control & Auth** — Secure JWT authentication with bcrypt password hashing for Admin and Analyst user accounts.
- **Global SOC Overview Dashboard** — Real-time metrics showing total investigations, today's activity, active/completed status, critical alerts, and recent threat findings.
- **Evidence-First Threat Detection** — Automated detections for port scanning, brute-force attempts, C2 beaconing, web attacks (SQLi, XSS, Cmd Injection), LotL binaries, Stratum crypto-mining, and exfiltration.
- **Explainable Risk Scoring** — Transparent 0–100 risk score with clear point breakdown (e.g. `+30 Malicious IP`, `+20 Port scanning`).
- **Publication-Grade PDF Reports** — High-end ReportLab PDF generation with cover metadata, executive summary, evidence-based findings, affected hosts table, IOC table, timeline, MITRE ATT&CK mapping, and recommendations.
- **Multi-Dataset CSV Exports** — Zipped `.zip` export bundle containing separate structured CSVs (`findings.csv`, `iocs.csv`, `connections.csv`, `dns.csv`, `http.csv`, `timeline.csv`) for Excel, Pandas, and SIEM ingestion.
- **Indented JSON Exports** — Schema-compliant machine-readable reports.
- **Analyst Notes & Tags** — Add timestamped notes, annotate observations, and tag investigations for quick organization.
- **Audit Logging** — Immutable log of all user logins, uploads, analysis runs, updates, report downloads, and deletions.

---

## 🏗️ Architecture Overview

```
soc-pcap-analyzer/
├── backend/
│   ├── app/
│   │   ├── api/             # REST endpoints (auth, investigations, dashboard, audit)
│   │   ├── analyzers/       # Streaming EK tshark & Scapy packet inspection engines
│   │   ├── core/            # Security, JWT auth, bcrypt, path sanitization
│   │   ├── database/        # SQLAlchemy models (User, Investigation, Finding, IOC, Notes, Audit)
│   │   ├── reporting/       # Publication-grade PDF, CSV zip, JSON report generators
│   │   ├── services/        # Orchestration & analysis workflow engine
│   │   └── threat_intel/    # Pluggable Threat Intel providers
│   └── tests/               # Pytest suite
├── frontend/                # React 19 + TypeScript + TailwindCSS + Lucide Icons
├── docker/                  # Docker Compose configuration (PostgreSQL + FastAPI + Vite)
├── uploads/                 # Secure PCAP storage
└── reports/                 # Generated PDF, CSV, and JSON reports
```

---

## 🚀 Quick Start

### 1. Local Setup

**Backend Setup:**

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Ensure tshark is installed (optional but recommended for fast EK streaming)
sudo apt update && sudo apt install -y tshark

# Run FastAPI development server
uvicorn app.main:app --reload --port 8000
```

**Frontend Setup:**

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:3000 in your browser.

**Default Seed Admin Credentials:**
- **Username**: `admin`
- **Password**: `Admin123!`

---

### 2. Docker Setup

```bash
cd docker
docker compose up --build
```

---

## 🧪 Testing

Run the full backend test suite:

```bash
cd backend
.venv/bin/pytest -v
```

Build the frontend for production:

```bash
cd frontend
npm run build
```

---

## 📄 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/login` | Authenticate user & issue JWT token |
| POST | `/api/v1/auth/register` | Register analyst account |
| GET | `/api/v1/auth/me` | Current authenticated user info |
| GET | `/api/v1/dashboard/overview` | Live global SOC overview metrics |
| POST | `/api/v1/upload` | Upload PCAP & create persistent investigation |
| GET | `/api/v1/investigations` | Search, filter, and list historical investigations |
| GET | `/api/v1/investigations/{id}` | Detailed investigation view |
| PATCH | `/api/v1/investigations/{id}` | Update title, description, or tags |
| DELETE | `/api/v1/investigations/{id}` | Delete investigation & storage |
| POST | `/api/v1/investigations/{id}/notes` | Add analyst note |
| GET | `/api/v1/report/{id}/pdf` | Download publication PDF report |
| GET | `/api/v1/report/{id}/csv` | Download multi-dataset CSV zip |
| GET | `/api/v1/report/{id}/json` | Download indented JSON report |
| GET | `/api/v1/audit-logs` | Retrieve system audit logs |

---

## 🛡️ Security

- All uploaded files are validated for size limits and magic packet headers.
- File paths are strictly sanitized to prevent path traversal attacks.
- JWT tokens are verified on all sensitive endpoints.
- Passwords are strictly hashed with bcrypt (never stored in plaintext).

---

## 📜 License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.
