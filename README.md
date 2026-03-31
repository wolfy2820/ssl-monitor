# 🔒 SSL Monitor

> SSL/TLS certificate monitoring & analysis API — never let a cert expire again.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**Stop certificate outages before they cost you customers.** SSL Monitor continuously watches your domains, analyzes certificate health, and alerts you before anything expires.

## Features

- ✅ Full certificate chain validation (root → intermediate → leaf)
- ✅ Expiry countdown with configurable alert thresholds
- ✅ Protocol version detection (TLS 1.0/1.1/1.2/1.3)
- ✅ Cipher suite enumeration & grading
- ✅ Weak key detection (< 2048-bit RSA, < 256-bit EC)
- ✅ Self-signed & wildcard detection
- ✅ OCSP stapling verification
- ✅ HSTS preload list check
- ✅ Webhook alerts (Slack, Discord, HTTP)
- ✅ Email notifications via SMTP
- ✅ SQLite-backed monitoring history
- ✅ Bulk domain checking (50/request)

## Quick Start

```bash
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app --host 0.0.0.0 --port 8000
```

## API Reference

### Check a Domain
```bash
curl -X POST http://localhost:8000/v1/check \
  -H "Content-Type: application/json" \
  -d '{"domain": "github.com"}'
```

### Add to Monitoring
```bash
curl -X POST http://localhost:8000/v1/monitor \
  -H "Content-Type: application/json" \
  -d '{"domain": "yoursite.com", "alert_days": [30, 14, 7, 1]}'
```

### List Monitored Domains
```bash
curl http://localhost:8000/v1/monitor/list
```

## Pricing

| Plan | Domains | Price |
|------|---------|-------|
| Free | 5 | $0/mo |
| Pro | 100 | $14/mo |
| Business | 1,000 | $49/mo |
| Enterprise | Unlimited | Contact us |

## License

MIT — Copyright 2024 Gavin Lamb
