# Kulukuitit — Mobile Receipt Scanner & Archive

A self-hosted web app for small businesses to quickly capture and archive expense receipts.
Built with Flask + SQLite. Single Python file, runs in Docker.

## Features

- 📷 **Instant capture** — open the app, tap the camera button, done
- 🔐 **Two-factor authentication** — password + Google Authenticator for all users
- 👥 **User roles** — Superadmin, Admin, Employee, Viewer (accountant)
- 📁 **Archive** — filter by month, year, or date range
- ⬇ **ZIP download** — export receipts for any period (for bookkeeping)
- 🌙 **Mobile-first dark UI** — works great on phone and desktop
- 🇫🇮 UI language: Finnish

## User roles

| Role | Upload | Record/Delete | Archive | ZIP | Admin panel |
|------|--------|---------------|---------|-----|-------------|
| Superadmin | ✓ | ✓ | ✓ | ✓ | ✓ |
| Admin | ✓ | ✓ | ✓ | ✓ | — |
| User (employee) | ✓ | — | — | — | — |
| Viewer (accountant) | — | — | ✓ | ✓ | — |

## Receipt workflow

1. **Employee** opens the app on their phone → taps 📷 → takes a photo → receipt saved
2. **Admin** reviews unprocessed receipts → adds date + description → marks as recorded
3. **Viewer** (accountant) logs in → filters by month → downloads ZIP

## Quick start

**Requirements:** Docker and Docker Compose

```bash
git clone https://github.com/YOUR_USERNAME/kulukuitit.git
cd kulukuitit
docker compose up -d
```

Open `http://your-server:8081` in a browser.

**First run:** the app shows a setup wizard — create your superadmin account and scan the QR code with Google Authenticator.

## HTTPS (recommended for internet-facing deployments)

Put the app behind a reverse proxy (e.g. Nginx Proxy Manager, Traefik, Caddy) that handles SSL, then set:

```yaml
# docker-compose.yml
environment:
  - SECURE_COOKIES=true
```

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATA_DIR` | `/data/kulukuitit` | Where database and files are stored |
| `PORT` | `8081` | Listening port |
| `MAX_MB` | `50` | Maximum upload size in MB |
| `SECURE_COOKIES` | `false` | Set `true` when running behind HTTPS |

## Data

All data is stored in the `./data` directory (mounted as a Docker volume):

```
data/
├── files/        ← receipt images and PDFs
├── receipts.db   ← SQLite database
└── settings.json ← hashed password and secret key
```

Back up the `data/` directory to keep your receipts safe.

## License

MIT
