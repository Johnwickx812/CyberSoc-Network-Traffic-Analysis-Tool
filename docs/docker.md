# Docker Deployment Guide

## Quick Start

```bash
cd docker
docker compose up --build -d
```

Services:

| Service | Port | Description |
|---------|------|-------------|
| frontend | 3000 | Nginx serving React app |
| backend | 8000 | FastAPI analysis engine |
| db | 5432 | PostgreSQL 16 |

## Environment Variables

Create `docker/.env` or set in `docker-compose.yml`:

```yaml
environment:
  - VIRUSTOTAL_API_KEY=your_key
  - ABUSEIPDB_API_KEY=your_key
```

## Volumes

- `uploads` — Persisted PCAP files
- `reports` — Generated PDF/JSON/CSV reports
- `pgdata` — PostgreSQL data

## Scaling

For high-volume deployments:

1. Run multiple backend replicas behind a load balancer
2. Use shared storage (NFS/S3) for uploads and reports
3. Use Redis for job queue (Celery) — future enhancement
4. Point all backends to the same PostgreSQL instance

## Health Checks

```bash
curl http://localhost:8000/health
curl http://localhost:3000
```

## Logs

```bash
docker compose logs -f backend
docker compose logs -f frontend
```

## Teardown

```bash
docker compose down        # Stop services
docker compose down -v     # Stop and remove volumes
```

## Building Individual Images

```bash
# Backend only
docker build -f docker/Dockerfile.backend -t soc-pcap-backend ..

# Frontend only
docker build -f docker/Dockerfile.frontend -t soc-pcap-frontend ..
```
