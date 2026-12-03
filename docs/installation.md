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

## Production (Neon PostgreSQL + Render)

The backend supports external **Neon PostgreSQL** databases (including Neon's pooled `-pooler` endpoints) via `POSTGRES_URL`:

```env
ENVIRONMENT=production
JWT_SECRET_KEY=<strong-random-secret>
POSTGRES_URL=postgresql://neondb_owner:<password>@ep-example-pooler.<region>.aws.neon.tech/neondb?sslmode=require&channel_binding=require
CORS_ORIGINS=https://your-frontend.vercel.app
```

### Neon Pooled Connection Notes

1. **Use Neon's Pooled Connection String**: In the Neon Console, copy the **Pooled connection** string (hostname containing `-pooler.<region>.aws.neon.tech`).
2. **Automatic URL & SSL Normalization**: `POSTGRES_URL` accepts `postgres://`, `postgresql://`, or `postgresql+asyncpg://` as-is. Query parameters unsupported by `asyncpg` (such as `channel_binding=require`) are stripped automatically, and `sslmode=require` (or `.neon.tech` hosts) enables TLS via `connect_args`.
3. **PgBouncer Transaction Pooling Compatibility**: When `-pooler.` is detected in the hostname (or `pgbouncer=true` / `POSTGRES_POOLER_MODE=true` is set), the backend automatically disables prepared statement caching (`statement_cache_size=0` and `prepared_statement_cache_size=0`) so `asyncpg` and SQLAlchemy work safely with Neon's PgBouncer pooler.
4. **Scale-to-Zero & Pool Settings**: SQLAlchemy is configured with `pool_pre_ping=True`, `pool_recycle=240`, `pool_size=5`, and `max_overflow=10` to recover cleanly after Neon compute suspension.
5. **Startup Table Creation**: On startup, `init_db()` runs `Base.metadata.create_all` to create all required tables automatically if they do not exist.
6. **Render Setup**: Deploy the backend on Render using Docker (`docker/Dockerfile.backend`, context `.`) so `tshark` and `libmagic1` are installed. Do **not** provision a Render PostgreSQL database; set `POSTGRES_URL` to your Neon pooled connection string in Render's Environment Variables. Verify connectivity via `GET /health/ready`.

## Local PostgreSQL (Optional)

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
