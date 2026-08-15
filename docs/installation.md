# Installation Guide

## Prerequisites

- Python 3.12+
- Node.js 20+
- tshark (Wireshark command-line tools)
- libmagic (for file type detection)

### Ubuntu/Debian

```bash
sudo apt update
sudo apt install -y python3.12 python3.12-venv tshark libmagic1
```

### macOS

```bash
brew install python@3.12 wireshark libmagic
```

## Backend Setup

```bash
cd backend
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create environment file:

```bash
cp ../.env.example ../.env
```

Start the API server:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Verify: `curl http://localhost:8000/health`

## Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

The dev server proxies `/api` requests to `localhost:8000`.

## Production (PostgreSQL)

Set in `.env`:

```env
POSTGRES_URL=postgresql+asyncpg://user:password@localhost:5432/soc_analyzer
```

Create the database:

```sql
CREATE DATABASE soc_analyzer;
CREATE USER soc WITH PASSWORD 'your_password';
GRANT ALL PRIVILEGES ON DATABASE soc_analyzer TO soc;
```

## Running Tests

```bash
cd backend
pytest -v
pytest --cov=app --cov-report=html
```

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `tshark not found` | Install Wireshark/tshark package |
| Permission denied on tshark | `sudo usermod -aG wireshark $USER` then re-login |
| Upload fails with 413 | Increase `MAX_UPLOAD_SIZE_MB` in `.env` |
| PyShark parse errors | Ensure PCAP is not corrupted; try opening in Wireshark |
