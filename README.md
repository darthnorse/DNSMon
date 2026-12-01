# DNSMon - DNS Ad-Blocker Monitor

A comprehensive web-based dashboard for monitoring and managing multiple Pi-hole v6, AdGuard Home, and Technitium DNS servers with real-time alerts, configuration sync, and multi-channel notifications.

![Dashboard](https://img.shields.io/badge/Dashboard-React-61DAFB?style=flat-square&logo=react)
![Backend](https://img.shields.io/badge/Backend-FastAPI-009688?style=flat-square&logo=fastapi)
![Database](https://img.shields.io/badge/Database-PostgreSQL-4169E1?style=flat-square&logo=postgresql)
![Docker](https://img.shields.io/badge/Docker-Multi--arch-2496ED?style=flat-square&logo=docker)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-ffdd00?style=flat-square&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/darthnorse)

## Table of Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
- [Architecture](#architecture)
- [Docker Images](#docker-images)
- [API](#api)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [Performance](#performance)
- [License](#license)
- [Contributing](#contributing)
- [Support](#support)

## Screenshots

| Dashboard | Statistics |
|-----------|------------|
| ![Dashboard](docs/images/dnsmon_dashboard.png) | ![Statistics](docs/images/dnsmon_statistics.png) |

## Features

### Multi-Server Support
- **Pi-hole v6** - Full REST API integration
- **AdGuard Home** - Native API support, with passive DNS
- **Technitium DNS** - Full API integration with backup/restore sync, with passive DNS
- Monitor unlimited servers from a single dashboard
- Per-server statistics and health monitoring

Some features depend on what each server reports:

| | Pi-hole v6 | AdGuard Home | Technitium |
|---|---|---|---|
| Query monitoring, statistics and alerts | ✓ | ✓ | ✓ |
| Configuration sync | ✓ | ✓ | ✓ |
| Passive DNS (what each query resolved to) | | ✓ | ✓ |
| GeoIP: country and network owner, country filter and alerts | | ✓ | ✓ |
| Full outage recovery from the server's log | | ✓ | ✓ |

### Real-time Query Monitoring
- Automatic query ingestion with configurable polling intervals
- Advanced search across domain, client IP, and hostname
- Date range filtering with pagination
- Query status tracking (allowed, blocked, cached)
- Query context: see what a device looked up around any query
- Recovers queries missed during an outage from the server's own log (AdGuard Home and Technitium), without a burst of stale alerts

### Passive DNS
- Stores the IP addresses and CNAME targets each query resolved to (AdGuard Home and Technitium; Pi-hole doesn't report answers)
- **Lookup** page: every IP a domain resolved to, and every domain and device behind an IP
- Search by resolved IP or CNAME
- `resolve` API to name a connection: which domain did this device look up that resolved to this IP?
- Answers share the query retention setting

### Apps and Categories
- **Insights** page: top apps and categories, with a drill-down into the domains behind each app
- App and category labels under domains on the Dashboard and in Statistics
- Labels come from feeds you control under **Settings** → **Insight Sources** (AdGuard's app list, DNSMon's own list, v2fly Community and Hagezi Pro.Plus), each with its own toggle
- **Top Uncategorized Domains** work-list shows what isn't labelled yet
- Classify a domain in a click, with autocomplete and a "did you mean?" check, or manage your own definitions under **Settings** → **App Definitions**

### Firewall IP Export
- Publish the IPs a category's domains resolved to as a plain-text list that a firewall alias can fetch (OPNsense "URL Table (IPs)", pfSense "URL Table")
- Named exports under **Settings** → **Firewall Export**: pick a category, exclude domains by keyword, optionally round IPv4 addresses to /24, and choose how many days back to look
- Live preview of the list while you edit
- The preview flags ranges that other sites also resolve into (common on shared CDNs when rounding to /24), shows the domains behind each entry, and lets you exclude a domain in one click
- Private and local addresses are never exported
- Needs AdGuard Home or Technitium, since Pi-hole doesn't report answers

### Threat Detection (optional)
- Flag queries to known malicious domains using the Q-Feeds threat feed (off by default; add your API key in **Settings** → **Insight Sources**)
- Threat badges on queries and a **Malicious queries (24h)** tile on the Dashboard
- Alert rules can fire on any query to a flagged domain

### GeoIP (optional)
- Country and network owner for the IPs in DNS answers, using MaxMind's free GeoLite2 databases
- Needs AdGuard Home or Technitium, since Pi-hole doesn't report answers
- Filter searches by country, and see top resolved countries in Statistics
- Databases are downloaded to your server and refreshed automatically; lookups stay local
- Everything else works without it

### Comprehensive Statistics
- Query counts (today, week, month, all-time)
- Block rate percentages
- Hourly/daily query trends with charts
- Top domains and top blocked domains
- Top clients with hostname resolution
- Per-server breakdown with blocked/cached counts
- New client detection

### Flexible Alert System
- Pattern-based rules with wildcard support:
  - Domain patterns (e.g., `*ads*`, `*.gambling.*`)
  - Client IP patterns (e.g., `192.168.1.*`)
  - Client hostname patterns (e.g., `*kids-tablet*`)
- Exclusion patterns to reduce false positives
- Exclude client IPs by exact address, wildcard or CIDR range
- Match on blocked or allowed queries only, with or without a pattern
- Alert on queries to malicious domains (needs a threat feed)
- Alert when a query resolves to chosen countries (needs GeoIP and a server that reports answers)
- Alert on domain categories from the classifier (e.g. Gambling or Social); a rule fires on a matching category **or** keyword, and exclusions still apply
- Configurable cooldown periods to prevent alert spam
- Batched notifications for multiple matches
- Per-channel options: deduplicate domains, and tag each domain with its matched category

### Multi-Channel Notifications
- **Telegram** - Bot integration with chat ID support
- **Pushover** - Priority and sound customization
- **Ntfy** - Self-hosted or ntfy.sh
- **Discord** - Webhook integration
- **Webhook** - Generic HTTP webhooks (POST/PUT/GET)
- Custom message templates with variables (e.g. `{rule_name}`, `{query_list}`, `{countries}`, `{categories}`)
- Per-channel enable/disable and error tracking

### Configuration Sync
Designate a "source" server and sync its configuration to target servers automatically or on-demand.

**Pi-hole syncs:**
- Gravity database (via Teleporter):
  - Adlists (blocklists/subscriptions)
  - Whitelist and blacklist domains
  - Regex whitelist and blacklist
  - Groups and group assignments
  - Client definitions and group memberships
- DNS settings:
  - Local DNS records (A/AAAA)
  - CNAME records
  - Upstream DNS servers
  - Conditional forwarding rules

**AdGuard Home syncs:**
- User filtering rules
- DNS configuration and upstream servers
- DNS rewrites
- Blocklist and allowlist subscriptions
- Persistent client settings
- Blocked services and their schedule
- Safe browsing, parental control and safe search

**Technitium DNS syncs** (via backup/restore):
- Block list URLs (subscriptions)
- DNS settings and configuration
- Log settings
- Allowed zones (whitelist)
- Blocked zones (blacklist)
- Authoritative DNS zones

Includes sync history with detailed logs and error tracking.

### Blocking Control
- Enable/disable blocking per server or globally
- Timed disable with automatic re-enable
- Real-time blocking status display

### Domain Management
- View and manage whitelist/blacklist across all servers
- Quick whitelist/blacklist actions from query results
- Regex list support (Pi-hole)

### API Keys & Programmatic Access
- Create API keys for scripting and automation
- Read-only or admin-level key permissions
- Optional expiration dates
- All REST endpoints accessible via `Authorization: Bearer <key>`

### Security
- Built-in authentication with session management
- Admin and regular user roles
- API key authentication for programmatic access
- OIDC/SSO integration (Google, Authentik, Keycloak, etc.)
- Rate-limited login attempts
- Secure password hashing (bcrypt)

## Installation

### Requirements
- Docker and Docker Compose
- Pi-hole v6, AdGuard Home, and/or Technitium DNS server(s)

### Quick Start

1. Create a directory and `docker-compose.yml`:

```bash
mkdir dnsmon && cd dnsmon
```

```yaml
# docker-compose.yml
services:
  postgres:
    image: postgres:16
    container_name: dnsmon-postgres
    environment:
      POSTGRES_DB: dnsmon
      POSTGRES_USER: dnsmon
      POSTGRES_PASSWORD: changeme  # Change this!
    volumes:
      - dnsmon_postgres_data:/var/lib/postgresql/data
    # Uncomment to tune Postgres memory usage (adjust to your system):
    # command:
    #   - "postgres"
    #   - "-c"
    #   - "shared_buffers=256MB"
    #   - "-c"
    #   - "work_mem=64MB"
    #   - "-c"
    #   - "effective_cache_size=1GB"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U dnsmon"]
      interval: 10s
      timeout: 5s
      retries: 5
    restart: unless-stopped

  app:
    image: ghcr.io/darthnorse/dnsmon:latest
    container_name: dnsmon-app
    depends_on:
      postgres:
        condition: service_healthy
    environment:
      DATABASE_URL: postgresql://dnsmon:changeme@postgres:5432/dnsmon  # Match password above
      TZ: America/Denver  # Your timezone
    ports:
      - "8000:8000"
    volumes:
      - dnsmon_geoip:/app/geoip
    restart: unless-stopped

volumes:
  dnsmon_postgres_data:
  dnsmon_geoip:
```

2. Start the services:

```bash
docker compose up -d
```

3. Open `http://localhost:8000` and create your admin account

4. Go to **Settings** → **DNS Servers** to add your Pi-hole, AdGuard Home, or Technitium DNS servers

That's it! DNSMon will start monitoring your DNS servers immediately.

## Configuration

All configuration is done through the web UI - no config files needed!

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `POSTGRES_PASSWORD` | PostgreSQL password | `changeme` |
| `TZ` | Timezone for display | `UTC` |
| `DNSMON_SECRET_KEY` | Session signing key (recommended for production) | Auto-generated |
| `DNSMON_COOKIE_SECURE` | Set to `true` if behind HTTPS | `false` |

### Reverse Proxy

DNSMon works behind reverse proxies (Nginx, Caddy, Traefik, etc.) with no extra configuration. Proxy headers (`X-Forwarded-Proto`, `X-Forwarded-For`) are trusted automatically so that OIDC redirects and client IP detection use the correct external URL.

If your proxy terminates TLS, set the cookie secure flag:

```yaml
environment:
  DNSMON_COOKIE_SECURE: "true"
```

Ensure your reverse proxy forwards the standard headers. Example for **Nginx**:

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

### Adding DNS Servers

1. Go to **Settings** → **DNS Servers**
2. Click **Add Server**
3. Enter:
   - **Name**: Friendly name (e.g., "Primary Pi-hole")
   - **Type**: Pi-hole, AdGuard Home, or Technitium DNS
   - **URL**: Server URL (e.g., `http://192.168.1.100`)
   - **Password/API Key**: Your server's password or API token
4. Click **Test Connection** to verify
5. Save and the server will start being monitored

### Technitium Query Logs

DNSMon reads Technitium's query log through the **Query Logs (Sqlite)** DNS App, so install it from **Apps** on the Technitium server. The app keeps 10,000 records by default. On a busy server that limits how far back DNSMon can recover after an outage, so raise `maxLogRecords` in the app's settings if you need more.

### Setting Up GeoIP

GeoIP adds details to DNS answers, so it needs at least one AdGuard Home or Technitium server. It adds nothing on a Pi-hole-only install.

1. Create a free [MaxMind GeoLite2 account](https://www.maxmind.com/en/geolite2/signup) and generate a license key.
2. In DNSMon, go to **Settings** → **GeoIP** and enter your Account ID and license key.

Check the **Saved key** line under the field afterwards: it shows the saved key's length and last 4 characters, so you can spot a browser or password manager filling in something else. Countries are added to new queries from then on; older queries aren't backfilled.

### Setting Up a Firewall IP Export

An export turns the IPs that one category's domains resolved to into a list a firewall can use as an alias, for example to route or inspect that traffic. It needs at least one AdGuard Home or Technitium server.

1. In DNSMon, go to **Settings** → **API Keys** and create a read-only key.
2. Go to **Settings** → **Firewall Export**, click **New export**, and give it a name (e.g. `streaming-list`), a category (e.g. `Streaming`), any keywords to exclude, and whether to round IPv4 addresses to /24. Check the preview, then save.
3. Copy the export's URL, `https://<dnsmon>/api/export/ips/streaming-list`.
4. In OPNsense, go to **Firewall** → **Aliases** and add an alias of type **URL Table (IPs)** with that URL. Set **Authorization** to Bearer and paste the API key. In pfSense, use a **URL Table** alias.

Everything except the name lives in DNSMon, so changing an export's settings reaches the firewall on its next fetch. The list has one entry per line and nothing else. A fetch that fails returns an error rather than an empty list, so the firewall keeps its previous list. That includes an unknown export name, or a category that no longer exists.

### Setting Up Notifications

1. Go to **Settings** → **Notifications**
2. Click **Add Channel**
3. Choose your notification type and configure:

#### Telegram
1. Create a bot via [@BotFather](https://t.me/botfather)
2. Get your chat ID by messaging [@userinfobot](https://t.me/userinfobot)
3. Enter bot token and chat ID

#### Pushover
1. Create an application at [pushover.net](https://pushover.net)
2. Enter your app token and user key

#### Discord
1. Create a webhook in your Discord channel settings
2. Paste the webhook URL

#### Ntfy
1. Choose a topic name
2. Optionally specify a self-hosted server URL

### Creating Alert Rules

1. Go to **Alert Rules**
2. Click **Create Rule**
3. Configure patterns:
   - **Categories**: pick classifier categories; the rule fires on a category **or** a domain pattern
   - **Domain Pattern**: `*ads*,*tracker*,*malware*` (comma-separated)
   - **Client IP Pattern**: `192.168.1.100` or `192.168.1.*`
   - **Exclude Domains**: `safe-site.com,another-safe.com`
4. Set cooldown period (minutes between alerts)
5. Save - alerts will be sent to all enabled notification channels

## Architecture

```
┌─────────────────┐
│     Browser     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐      ┌─────────────────┐
│   DNSMon App    │◄────►│   PostgreSQL    │
│  (FastAPI +     │      │   (Data Store)  │
│   React SPA)    │      └─────────────────┘
└────────┬────────┘
         │
         ▼
┌───────────────────────────────────────────────┐
│              DNS Ad-Blockers                  │
│  ┌─────────┐  ┌─────────┐  ┌────────────┐     │
│  │ Pi-hole │  │ AdGuard │  │ Technitium │     │
│  │   v6    │  │  Home   │  │    DNS     │     │
│  └─────────┘  └─────────┘  └────────────┘     │
└───────────────────────────────────────────────┘
```

- **Backend**: Python FastAPI with async SQLAlchemy
- **Frontend**: React 18 with TypeScript and Tailwind CSS
- **Database**: PostgreSQL 16 with timezone-aware timestamps
- **Scheduler**: APScheduler for background tasks

## Docker Images

Pre-built multi-architecture images are available on GitHub Container Registry:

```bash
docker pull ghcr.io/darthnorse/dnsmon:latest
```

Supported architectures:
- `linux/amd64` (x86 64-bit)
- `linux/arm64` (ARM 64-bit, e.g., Raspberry Pi 4+)

## API

Full interactive API documentation is available at `/docs` (Swagger UI) or `/redoc` (ReDoc) on your DNSMon instance.

All endpoints support API key authentication via the `Authorization: Bearer <key>` header. Create keys in **Settings** → **API Keys**.

### Quick Examples

```bash
# Get dashboard statistics
curl -H "Authorization: Bearer YOUR_API_KEY" http://localhost:8000/api/stats

# Search queries
curl -H "Authorization: Bearer YOUR_API_KEY" "http://localhost:8000/api/queries?domain=example.com&limit=10"

# Get blocking status
curl -H "Authorization: Bearer YOUR_API_KEY" http://localhost:8000/api/blocking/status

# Disable blocking on all servers for 5 minutes
curl -X POST -H "Authorization: Bearer YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": false, "duration": 300}' http://localhost:8000/api/blocking/all
```

### Endpoints

### Authentication
- `POST /api/auth/login` - Login
- `POST /api/auth/logout` - Logout
- `GET /api/auth/check` - Check auth status

### Queries
- `GET /api/queries` - Search queries with filters
- `GET /api/queries/count` - Count matching queries

### Insights and Classification
- `GET /api/insights/apps` - Top apps
- `GET /api/insights/categories` - Top categories
- `GET /api/insights/apps/domains` - Domains behind an app
- `GET /api/insights/uncategorized-domains` - Domains with no label yet
- `GET /api/insights/threats` - Queries to malicious domains
- `GET /api/classify/label` - A domain's current label
- `POST /api/classify` - Classify a domain (admin)
- `DELETE /api/classify` - Remove a classification (admin)

### Passive DNS
- `GET /api/pdns/domain/{domain}` - IPs and CNAMEs a domain resolved to
- `GET /api/pdns/ip/{ip}` - Domains and clients behind an IP
- `GET /api/pdns/resolve?ip=&client=&at=` - Name a connection (`POST` for a batch)

### Firewall IP Export
- `GET /api/export/ips/{name}` - The export's list as plain text, one IP or /24 per line
- `GET /api/ip-exports` - List exports
- `POST /api/ip-exports` - Create an export (admin)
- `PUT /api/ip-exports/{id}` - Update an export (admin)
- `DELETE /api/ip-exports/{id}` - Delete an export (admin)
- `POST /api/ip-exports/preview` - Preview a list from unsaved settings
- `POST /api/ip-exports/preview/domains` - The domains behind each preview entry, and which ranges are shared with other sites
- `GET /api/ip-exports/categories` - Categories an export can use

### GeoIP
- `GET /api/geoip` - Status
- `PUT /api/geoip` - Save or clear credentials (admin)
- `POST /api/geoip/refresh` - Refresh the databases now (admin)

### Statistics
- `GET /api/stats` - Dashboard statistics
- `GET /api/statistics` - Detailed statistics with time series

### Alert Rules
- `GET /api/alert-rules` - List rules
- `GET /api/alert-rules/categories` - Categories a rule can match
- `POST /api/alert-rules` - Create rule
- `PUT /api/alert-rules/{id}` - Update rule
- `DELETE /api/alert-rules/{id}` - Delete rule

### Notification Channels
- `GET /api/notification-channels` - List channels
- `POST /api/notification-channels` - Create channel
- `POST /api/notification-channels/{id}/test` - Send test notification

### Settings
- `GET /api/settings` - Get all settings
- `POST /api/settings/pihole-servers` - Add DNS server
- `POST /api/settings/pihole-servers/test` - Test connection

### Blocking Control
- `GET /api/blocking/status` - Get blocking status
- `POST /api/blocking/{server_id}` - Set blocking for server
- `POST /api/blocking/all` - Set blocking for all servers

### Domain Management
- `GET /api/domains/whitelist` - Get whitelist
- `POST /api/domains/whitelist` - Add to whitelist
- `POST /api/domains/blacklist` - Add to blacklist

### Sync
- `GET /api/sync/preview` - Preview sync changes
- `POST /api/sync/execute` - Execute sync
- `GET /api/sync/history` - Get sync history

## Development

For contributors who want to modify DNSMon:

```bash
# Clone repository
git clone https://github.com/darthnorse/DNSMon.git
cd DNSMon

# Start PostgreSQL
docker run -d -p 5432:5432 \
  -e POSTGRES_DB=dnsmon \
  -e POSTGRES_USER=dnsmon \
  -e POSTGRES_PASSWORD=changeme \
  postgres:16

# Backend
pip install -r requirements.txt
export DATABASE_URL=postgresql://dnsmon:changeme@localhost:5432/dnsmon
python -m backend.main

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

To build a local Docker image:

```bash
docker build -t dnsmon .
```

## Troubleshooting

### No queries appearing
1. Check server configuration in Settings → DNS Servers
2. Verify credentials with "Test Connection"
3. Check logs: `docker compose logs app`
4. Ensure your DNS server's API is accessible

### Notifications not working
1. Verify channel configuration in Settings → Notifications
2. Use "Send Test" to verify connectivity
3. Check for error messages on the channel card
4. Ensure your notification service credentials are correct

### Login issues
1. Clear browser cookies and try again
2. Check if rate limiting is active (wait 60 seconds)
3. Reset password via database if needed

### Database connection errors
1. Ensure PostgreSQL is running: `docker compose ps`
2. Check password matches in `.env` and compose file
3. Restart services: `docker compose restart`

## Performance

- Tested with 250k+ queries/day
- Efficient bulk insert with duplicate detection
- Configurable data retention (default 60 days)
- Connection pooling for database efficiency
- Background task scheduling with overlap prevention

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

## Credits

Built with:
- [FastAPI](https://fastapi.tiangolo.com/) - Modern Python web framework
- [React](https://react.dev/) - UI library
- [PostgreSQL](https://www.postgresql.org/) - Database
- [Tailwind CSS](https://tailwindcss.com/) - Styling
- [Recharts](https://recharts.org/) - Charts
- [SQLAlchemy](https://www.sqlalchemy.org/) - ORM

## Support

If you find DNSMon useful, consider buying me a coffee!

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-ffdd00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/darthnorse)

## Acknowledgments

This project has been developed with vibe coding and AI assistance using [Claude Code](https://docs.anthropic.com/en/docs/claude-code). The codebase includes clean, well-documented code with proper error handling, comprehensive testing considerations, modern async/await patterns, robust database design, and production-ready deployment configurations.
