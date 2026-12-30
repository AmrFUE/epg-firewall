# EPG Standalone Firewall

> Production-ready **Secure Email Gateway (MX Proxy & Outbound Smarthost)** — **no bundled mail server, webmail client, or hardcoded API keys**.

Just point a domain's **MX record** to this firewall. All inbound email is inspected first and forwarded cleanly over SMTP/STARTTLS to your real mail server (Google Workspace, Microsoft 365, Exchange, Postfix, etc.). Optionally route **outbound email** through port `:587` (authenticated per-domain SMTP API key or IP allowlist) to protect your sender reputation.

This repository is the standalone, production-hardened successor to the graduation project [AmrFUE/Email-Protection-Gateway](https://github.com/AmrFUE/Email-Protection-Gateway), refactored so it runs independently without `poste.io`, `mailu`, or any demo domain.

---

## Architecture

```text
                    INBOUND (MX :25)
  Internet ───────────────────────────────┐
                                          ▼
                                 ┌─────────────────┐
                                 │   EPG Gateway   │  Rate limit, loop guard,
                                 │  :25 IN / :587  │  multi-domain check, TLS
                                 └────────┬────────┘
                                          │ Redis Queue
                                          ▼
                                 ┌─────────────────┐
                                 │  Orchestrator   │  Per-domain policy engine
                                 └──┬───┬───┬───┬──┘
                                    │   │   │   │
          ┌─────────────────────────┘   │   │   └─────────────────────────┐
          ▼                             ▼   ▼                             ▼
  Static Malware Scanner      Phishing Service (Opt.)   Dynamic Sandbox (Opt.)   Spam Filter
    (Internal :8003)            External URL             External URL          (Internal :8001)
   YARA + IOC + ML (Amr)        (Hady Hesham)            (Hady Hesham)           (Ali Ahmed)
                                          │
                                          ▼
                    ┌─────────────────────┴─────────────────────┐
                    │                                           │
             Inbound CLEAN/TAGGED                       Outbound CLEAN
                    ▼                                           ▼
     Customer's Real Mail Server                   Recipient Public MX (:25)
  (Google Workspace / M365 / Custom)               (RFC 5321 MX + STARTTLS)
```

---

## Key Features

- **Pure Email Firewall (No Mail Client):** Zero `poste.io`, IMAP, POP3, or webmail containers. Quarantine release delivers directly via **SMTP**.
- **Multi-Domain Routing (PostgreSQL + Redis):** Protect unlimited domains from one gateway. Each domain has its own destination mail server, port, TLS mode (`STARTTLS` / `SSL` / plain), policies, and verification state.
- **Inbound MX Proxy (`:25`):** Rejects unknown domains (`550 5.7.1`) so the firewall is never an open relay. Includes per-IP rate limiting, message size caps, loop detection, and configurable fail policy (`quarantine` / `tempfail` / `deliver`).
- **Outbound Smarthost Relay (`:587`):** Authenticate customer mail servers using a **per-domain PBKDF2-hashed SMTP API key** or **CIDR IP allowlist**. Scans outbound mail and relays to recipients' public MX records.
- **DNS Onboarding & Live Verification:** Dashboard generates exact **MX**, **TXT ownership verification**, **SPF**, and **DMARC** records for each domain, checks live DNS propagation, and runs a non-destructive SMTP destination handshake test.
- **Zero Hardcoded Secrets or External IPs:** All optional API keys and external service URLs (`PHISHGUARD_URL`, `DYNAMIC_URL`, Threat Intel keys) are entered by the administrator via `.env` or the **Dashboard → Settings** page.
- **Hardened Auth:** PBKDF2-SHA256 salted password hashes for dashboard users and outbound relay keys, `HttpOnly`/`SameSite=lax` session cookies, HTML escaping, and explicit required secrets in `docker-compose.yml`.

---

## Quick Start

### 1. Clone & Configure Environment

```bash
git clone https://github.com/AmrFUE/epg-firewall.git
cd epg-firewall

cp .env.example .env
cp config/.env.example config/.env
```

Edit `.env` and set strong values for:
- `SMTP_HOSTNAME` — public hostname of this firewall (e.g. `mx.firewall.yourdomain.com`), with an **A record** pointing to your server IP.
- `POSTGRES_PASSWORD`
- `REDIS_PASSWORD`
- `DASHBOARD_PASS`
- `SECRET_KEY` (generate with: `python3 -c "import secrets; print(secrets.token_hex(32))"`)

*(Optional)* Place TLS certificates (`fullchain.pem` / `privkey.pem`) in `./certs` and set `TLS_CERT_PATH=/certs/fullchain.pem` and `TLS_KEY_PATH=/certs/privkey.pem` to enable **STARTTLS** on `:25` and `:587`.

### 2. Start the Stack

```bash
docker compose up --build -d
```

Services started:
- **SMTP Gateway:** `:25` (inbound MX) and `:587` (outbound smarthost)
- **Admin Dashboard:** `http://localhost:8080`
- **Internal services (not exposed publicly):** `malware-scanner:8003`, `spam-filter:8001`, `orchestrator`, `redis`, `postgres`

### 3. Add Your First Domain (DNS Setup)

1. Sign in to the dashboard (`http://localhost:8080`) using `DASHBOARD_USER` / `DASHBOARD_PASS`.
2. Go to **Settings → Gateway Identity**, confirm your **Gateway MX Hostname** and **Public IPv4**, and optionally enter Threat Intel API keys or URLs for Hady Hesham's Phishing / Dynamic Sandbox services.
3. Go to **Domains & DNS → Add Protected Domain**:
   - **Domain:** `company.com`
   - **Destination Mail Server:** e.g. `aspmx.l.google.com`, `company-com.mail.protection.outlook.com`, or your own mail server host/IP
   - **Port & TLS:** typically `25` with `STARTTLS`
   - Toggle **Inbound MX Proxy (`:25`)** and optionally **Outbound Smarthost Relay (`:587`)**
4. Click **DNS** to copy the exact records to add in your DNS provider:
   - `MX @` → `10 mx.firewall.yourdomain.com`
   - `TXT @` → `epg-verify=<token>`
   - `TXT @` → SPF record authorizing your firewall IP if outbound relay is enabled
   - `TXT _dmarc` → recommended DMARC policy
5. Click **Verify** to check live DNS propagation and **Test SMTP** to confirm connectivity to your real mail server.

> **Important:** Make sure your destination mail server restricts port 25 inbound traffic (or accepts mail) from your firewall's IP so attackers cannot bypass the gateway by emailing the origin server directly.

---

## Optional External Modules

This firewall works out of the box with the built-in **Static Malware Scanner** and **Spam Filter**, and supports plugging in two standalone companion services via **Dashboard → Settings** (or `.env`):

1. **Phishing Detection Service (PhishGuard)** — set `ENABLE_PHISHING=true`, `PHISHGUARD_URL`, and optional `PHISHGUARD_API_KEY`.
   - Repository: https://github.com/Hadyhesham7/Advanced-Phishing-Emails-Security-Gateway
   - Author: **Hady Hesham** — https://www.linkedin.com/in/hady-hesham-932093200/
2. **Dynamic Analysis Sandbox** — set `ENABLE_DYNAMIC=true`, `DYNAMIC_URL`, and optional `DYNAMIC_API_KEY`.
   - Repository: https://github.com/Hadyhesham7/Dynamic-Sandbox
   - Author: **Hady Hesham** — https://www.linkedin.com/in/hady-hesham-932093200/

Expected API contracts:
- Phishing service: `POST {PHISHGUARD_URL}/scan` (multipart `.eml` file) and `GET {PHISHGUARD_URL}/health`
- Dynamic Sandbox: `POST {DYNAMIC_URL}/api/v1/analyze` → `{"job_id": "..."}`, `GET {DYNAMIC_URL}/api/v1/status/{job_id}`, and `GET {DYNAMIC_URL}/api/v1/health`

---

## Repository Layout

```text
epg-firewall/
├── gateway/                   # Multi-domain SMTP gateway (:25 IN / :587 OUT / :8025 health)
├── orchestrator/              # Policy-aware Redis queue pipeline orchestrator
├── dashboard/                 # FastAPI admin UI + Domains/DNS + SMTP quarantine release
│   ├── db.py                  # PostgreSQL schema & PBKDF2 hashing
│   ├── dns_verifier.py        # DNS record generator, verifier & SMTP probe
│   ├── dashboard_api.py       # REST API & SSE live stream
│   └── static/index.html      # Web dashboard (Domains & DNS, Settings, Logs, Quarantine)
├── services/
│   ├── malware-scanner/       # Static Malware Scanner (YARA + IOC + ML) — by Amr
│   ├── spam-filter/           # Spam Filter (Header + Body ML) — by Ali Ahmed
│   └── shared/                # Shared EML parsing helpers
├── config/.env.example        # Threat intelligence API key template (empty)
├── docker-compose.yml         # Standalone production Compose stack
├── .env.example               # Main environment template (no secrets)
└── CREDITS.md                 # Full team attribution
```

---

## Credits & Authors

Built from the **Email Protection Gateway (EPG)** graduation project — Faculty of Computers and Information Technology, Future University in Egypt (FUE), 2026.

- **Amr (`AmrFUE`)** — Standalone Firewall Architecture, SMTP Gateway, Orchestrator, Admin Dashboard & Static Malware Scanner
- **Hady Hesham** ([LinkedIn](https://www.linkedin.com/in/hady-hesham-932093200/)) — Phishing Detection Service ([Advanced-Phishing-Emails-Security-Gateway](https://github.com/Hadyhesham7/Advanced-Phishing-Emails-Security-Gateway)) & Dynamic Analysis Sandbox ([Dynamic-Sandbox](https://github.com/Hadyhesham7/Dynamic-Sandbox))
- **Ali Ahmed** ([LinkedIn](https://www.linkedin.com/in/ali-ahmed-4b776240a)) — Spam Filter Microservice (`services/spam-filter/`)

See [CREDITS.md](CREDITS.md) for full details.
