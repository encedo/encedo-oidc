# Encedo OIDC Provider

HSM-anchored OpenID Connect Identity Provider. Private keys **never leave the HSM**. Every token signing requires physical confirmation on a mobile device or a passphrase.

- **Protocol:** OpenID Connect Core 1.0 + PKCE (RFC 7636)
- **Signing:** Ed25519 (EdDSA) or P-256/P-384/P-521 (ECDSA) on Encedo HEM hardware, chosen per user
- **Storage:** Redis only — no SQL database
- **Runtime:** Node.js v22 ESM, Express 4

---

## Quick Start (local development)

### Prerequisites

- Node.js v22+
- Redis 7+
- An Encedo PPA or EPA device (or `my.ence.do` USB key)

```
git clone --recurse-submodules https://github.com/encedo/encedo-oidc.git
cd encedo-oidc
npm install

cp .env.example .env
# Edit .env -- set ADMIN_SECRET and ISSUER=http://localhost:3000

sudo systemctl start redis

npm run dev    # hot reload
# or
npm start
```

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | HTTP port |
| `ISSUER` | — | Public OIDC issuer URL (e.g. `https://auth.example.com`) |
| `ADMIN_SECRET` | — | Bearer token for admin API — must be set |
| `REDIS_URL` | `redis://127.0.0.1:6379` | Redis connection string (`rediss://` for TLS) |
| `NODE_ENV` | `development` | Set to `production` to enable HSTS |
| `ADMIN_ALLOWED_IPS` | `127.0.0.1,::1` | Comma-separated IPs/CIDRs allowed to reach admin API |
| `TRUST_PROXY` | — | **Required** behind nginx/Caddy: `1` = one trusted hop (`req.ip` from `X-Forwarded-For`). Without it every per-IP rate limit is one bucket shared by all visitors and `ADMIN_ALLOWED_IPS` is matched against the proxy |
| `CSP_CONNECT_EXTRA` | — | Extra space-separated origins for CSP `connect-src` (EPA custom domains) |
| `SECURITY_LOG_MAX` | `20000` | Cap of the `security:log` audit ZSET (oldest entries trimmed) |
| `LANDING_PAGE` | — | Set to `1` to serve the product landing page at `/` (public instance). The status page is always available at `/status` |
| `SSO_ENABLED` | `1` | `0` switches single sign-on off for every client and user (see *Single sign-on*) |
| `SSO_MAX_SECONDS` | `28800` | Oldest HEM authorization a browser may reuse as SSO (8 h) |
| `ATTEST_POLICY` | `advisory` | Key attestation at enrollment: `advisory` (record only), `require` (valid attestation, PPA or EPA), `require_hard` (PPA chained to the Encedo root). Per-user override in the admin panel |
| `ATTEST_URL` | `https://attest.encedo.com` | Encedo attestation service (CA list, registry/revocation for PPA). Empty = offline only |
| `SSO_SUGGEST_SECONDS` | `28800` | Token lifetime the sign-in page asks the HEM for when the user ticks “remember” (passphrase path; with the mobile app the phone's answer sets it) |
| `SMTP_HOST` | — | Mail relay for enrollment / verification emails. Email features stay off unless both `SMTP_HOST` and `MAIL_FROM` are set (see *Email delivery*) |
| `SMTP_MODE` | `starttls` | `starttls` (STARTTLS upgrade, TLS required) or `ssl` (implicit TLS) |
| `SMTP_PORT` | `587` / `465` | Defaults follow `SMTP_MODE` |
| `SMTP_USER`, `SMTP_PASS` | — | Relay credentials; leave empty if the relay authorises by IP |
| `MAIL_FROM` | — | Sender, e.g. `"Encedo <do-not-reply@example.com>"` |
| `GIT_COMMIT` | build arg | Shown by `/health` and the status page. The Docker build passes it (`--build-arg`); a ZIP install has no `.git`, so set it in `.env` if you want it reported |
| `RP_CLIENT_ID`, `RP_CLIENT_SECRET` | — | Development only: credentials for the test Relying Party `rp-server.mjs` |

### Development and tests

```
npm run dev                  # nodemon
npm test                     # node --test test/*.test.js: validators, browser helpers, OIDC flows
                             # against a spawned app + redis-server with a software key (no HEM)
node test/e2e/sso.mjs        # browser E2E of the sign-in and sign-out pages: headless Chromium (CDP)
                             # against a fake HEM; needs chromium (or CHROME=/path) and redis-server
npm run lint                 # eslint src/
node rp-server.mjs           # test Relying Party on http://localhost:9876 (RP_CLIENT_ID/SECRET in .env)
```

CI (`.github/workflows/ci.yml`) runs lint, `npm test` and the browser E2E as a separate job on every push to
`main` and every pull request. The SDK submodule must be checked out for the E2E, otherwise the sign-in page has
nothing to sign with.

---

## Production Deployment — Single Instance

One OIDC provider for one organization. Redis and Node.js run directly on the host, managed by systemd.

### Step-by-step on Ubuntu 24.04

#### 1. Install Node.js 22, Redis, and git

```
sudo apt install -y git
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs redis-server
sudo systemctl enable --now redis-server
```

#### 2. Download and extract release

```
sudo useradd -r -s /usr/sbin/nologin -d /opt/encedo-oidc encedo
sudo mkdir -p /opt/encedo-oidc
sudo chown encedo:encedo /opt/encedo-oidc

VERSION=v1.1.0
curl -fsSL https://github.com/encedo/encedo-oidc/releases/download/${VERSION}/encedo-oidc-${VERSION}.zip \
  -o /tmp/encedo-oidc.zip
sudo unzip /tmp/encedo-oidc.zip -d /opt/encedo-oidc
sudo chown -R encedo:encedo /opt/encedo-oidc
```

#### 3. Configure

```
sudo -u encedo cp /opt/encedo-oidc/.env.example /opt/encedo-oidc/.env
sudo chmod 600 /opt/encedo-oidc/.env
sudo nano /opt/encedo-oidc/.env
```

Minimum required settings:

```ini
PORT=3000
NODE_ENV=production
ISSUER=https://auth.example.com
ADMIN_SECRET=replace-with-a-strong-random-secret
ADMIN_ALLOWED_IPS=127.0.0.1,::1,YOUR.ADMIN.IP
TRUST_PROXY=1
```

#### 4. Point DNS to your server

Add an A record in your DNS provider:

```
auth.example.com  A  <your-server-public-ip>
```

Wait for propagation before the next step (`dig auth.example.com` should return your IP).

#### 5. Install nginx

```
sudo apt install -y nginx
sudo systemctl enable nginx
```

Do **not** start nginx yet — port 80 must be free for certbot in the next step.

#### 6. TLS certificate (Let's Encrypt)

```
sudo apt install -y certbot
sudo certbot certonly --standalone -d auth.example.com
```

Add a deploy hook so nginx reloads automatically after each renewal:

```
sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh << 'EOF'
#!/bin/sh
systemctl reload nginx
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

certbot's systemd timer runs `certbot renew` twice a day — no cron needed. Renewal uses the webroot location defined in the nginx config below.

#### 7. Configure nginx

Create `/etc/nginx/sites-available/encedo-oidc` with the following content:

```nginx
upstream oidc_backend {
    server 127.0.0.1:3000;
    keepalive 16;
}

limit_req_zone $binary_remote_addr zone=oidc_login:10m   rate=5r/m;
limit_req_zone $binary_remote_addr zone=oidc_token:10m   rate=10r/m;
limit_req_zone $binary_remote_addr zone=oidc_general:10m rate=120r/m;
limit_req_zone $binary_remote_addr zone=oidc_jwks:10m    rate=60r/m;
limit_req_zone $binary_remote_addr zone=oidc_signup:10m  rate=20r/m;

server {
    listen 443 ssl;
    http2 on;
    server_name auth.example.com;

    ssl_certificate     /etc/letsencrypt/live/auth.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/auth.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;

    limit_req_status 429;

    error_page 403 @error_403;
    error_page 429 @error_429;
    error_page 502 @error_502;
    error_page 503 @error_503;
    error_page 504 @error_504;
    location @error_403 { default_type text/html; return 403 '<!DOCTYPE html><html><head><title>403</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>403</h1></body></html>'; }
    location @error_429 { default_type text/html; return 429 '<!DOCTYPE html><html><head><title>429</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>429</h1></body></html>'; }
    location @error_502 { default_type text/html; return 502 '<!DOCTYPE html><html><head><title>502</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>502</h1></body></html>'; }
    location @error_503 { default_type text/html; return 503 '<!DOCTYPE html><html><head><title>503</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>503</h1></body></html>'; }
    location @error_504 { default_type text/html; return 504 '<!DOCTYPE html><html><head><title>504</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>504</h1></body></html>'; }

    location = /authorize/login {
        limit_req zone=oidc_login burst=3 nodelay;
        proxy_pass http://oidc_backend;
        include /etc/nginx/proxy_params;
    }
    location = /token {
        limit_req zone=oidc_token burst=5 nodelay;
        proxy_pass http://oidc_backend;
        include /etc/nginx/proxy_params;
    }
    location = /jwks.json {
        limit_req zone=oidc_jwks burst=20 nodelay;
        proxy_pass http://oidc_backend;
        include /etc/nginx/proxy_params;
    }
    location = /signup/prefill         { limit_req zone=oidc_signup burst=5 nodelay; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location = /signup/register        { limit_req zone=oidc_login  burst=2 nodelay; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location = /signup-client/prefill  { limit_req zone=oidc_signup burst=5 nodelay; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location = /signup-client/register { limit_req zone=oidc_login  burst=2 nodelay; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location = /admin/invite        { limit_req zone=oidc_login burst=2 nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location = /admin/invite-client { limit_req zone=oidc_login burst=2 nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass http://oidc_backend; include /etc/nginx/proxy_params; }
    location /admin {
        allow 10.0.0.0/8;
        allow 127.0.0.1;
        deny  all;
        proxy_pass http://oidc_backend;
        include /etc/nginx/proxy_params;
    }
    location / {
        limit_req zone=oidc_general burst=20 nodelay;
        proxy_pass http://oidc_backend;
        include /etc/nginx/proxy_params;
    }
}

# HTTP: ACME webroot for cert renewal + redirect to HTTPS
server {
    listen 80;
    server_name auth.example.com;
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 301 https://$host$request_uri; }
}
```

```
sudo nano /etc/nginx/sites-available/encedo-oidc   # paste the config above
sudo ln -s /etc/nginx/sites-available/encedo-oidc /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl start nginx
```

#### 8. systemd service

```
sudo tee /etc/systemd/system/encedo-oidc.service << 'EOF'
[Unit]
Description=Encedo OIDC Provider
After=network.target redis.service

[Service]
Type=simple
User=encedo
WorkingDirectory=/opt/encedo-oidc
EnvironmentFile=/opt/encedo-oidc/.env
ExecStart=/usr/bin/node src/app.js
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable --now encedo-oidc
```

#### 9. Verify

```
sudo systemctl status encedo-oidc
curl https://auth.example.com/.well-known/openid-configuration
```

The server is running. Continue to [First Steps After Startup](#first-steps-after-startup) to create your first client and user.

---

## Production Deployment — Multi-Tenant (Docker)

Run multiple independent organizations on one server. Each tenant gets its own OIDC container and Redis container, fully isolated. A shared nginx container sits in front and routes by subdomain. All tenant containers use one Docker image built once from this repo.

```
acme.oidc.encedo.com    ──┐
bigcorp.oidc.encedo.com ──┼── nginx ──► oidc-acme    ──► redis-acme
                          │         └─► oidc-bigcorp ──► redis-bigcorp
```

### Directory layout

```
/opt/encedo-oidc/
├── src/                        ← git clone of this repo (Docker build context)
├── nginx/
│   ├── docker-compose.yml      ← nginx container, started once, never changes
│   ├── nginx.conf              ← add one server block per tenant
│   └── proxy_params
└── tenants/
    ├── docker-compose.yml      ← template, identical for every tenant, never edit
    ├── acme/
    │   └── .env                ← only this file differs per tenant (chmod 600)
    └── bigcorp/
        └── .env
```

Redis data lives in named Docker volumes (`redis-{tenant}-data`) — survives container restarts and `docker compose down`.

Each tenant's Redis runs **only on that tenant's internal Docker network** (`oidc-{tenant}-internal`, no route to nginx, to other tenants or outside) and requires the password from `REDIS_PASSWORD` in the tenant `.env`. The OIDC container is on both networks: `oidc-net` for nginx, the internal one for its Redis. A compromised container anywhere on `oidc-net` therefore cannot read another tenant's users, client secrets or access tokens.

### Step-by-step on Ubuntu 24.04

#### 1. Install Docker and git

```
sudo apt install -y git
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
```

#### 2. Point DNS to your server

Add a single wildcard A record in your DNS provider:

```
*.oidc.encedo.com  A  <server-ip>
```

This covers all current and future tenants — no DNS change needed when adding a new one. Wait for propagation (`dig acme.oidc.encedo.com` should return your IP).

> **Note:** a wildcard DNS A record and a wildcard TLS cert are independent. The `*` here just routes all subdomains to your server. TLS certs are still issued per subdomain via HTTP-01 — no DNS challenge needed.

#### 3. TLS certificates (Let's Encrypt)

Docker is not running yet, so port 80 is free for certbot's built-in web server:

```
sudo apt install -y certbot
sudo certbot certonly --standalone -d acme.oidc.encedo.com
sudo certbot certonly --standalone -d bigcorp.oidc.encedo.com
```

Certificates land in `/etc/letsencrypt/live/<domain>/`. They are bind-mounted into the nginx container. See [Cert renewal](#cert-renewal) for automated renewal setup.

#### 4. Create directory structure and shared Docker network

```
sudo mkdir -p /opt/encedo-oidc/nginx
sudo mkdir -p /opt/encedo-oidc/tenants/acme
sudo mkdir -p /opt/encedo-oidc/tenants/bigcorp
sudo chown -R $USER /opt/encedo-oidc

docker network create oidc-net
```

#### 5. Clone repo and build the OIDC image

```
git clone --recurse-submodules https://github.com/encedo/encedo-oidc.git /opt/encedo-oidc/src
docker build --build-arg GIT_COMMIT=$(git -C /opt/encedo-oidc/src rev-parse --short HEAD) \
  -t encedo-oidc:latest /opt/encedo-oidc/src
```

The image is built once and shared by all tenants. See [Updating](#updating) for how to deploy new releases.

#### 6. Create nginx/proxy_params

```
cat > /opt/encedo-oidc/nginx/proxy_params << 'EOF'
proxy_set_header Host              $host;
proxy_set_header X-Real-IP         $remote_addr;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_http_version 1.1;
proxy_set_header Connection "";
EOF
```

#### 7. Create nginx/nginx.conf

```nginx
# nginx/nginx.conf
events {}

http {
    resolver 127.0.0.11 valid=10s;  # Docker internal DNS — required for runtime container name resolution

    limit_req_zone $binary_remote_addr zone=oidc_login:10m   rate=5r/m;
    limit_req_zone $binary_remote_addr zone=oidc_token:10m   rate=10r/m;
    limit_req_zone $binary_remote_addr zone=oidc_general:10m rate=120r/m;
    limit_req_zone $binary_remote_addr zone=oidc_jwks:10m    rate=60r/m;
    limit_req_zone $binary_remote_addr zone=oidc_signup:10m  rate=20r/m;
    limit_req_status 429;
    server_tokens off;   # no nginx version in the Server header or error pages

    # HTTPS for a name we do not serve (any other *.oidc.example.com, the bare IP):
    # refuse the TLS handshake instead of answering with the first tenant.
    server {
        listen 443 ssl default_server;
        ssl_reject_handshake on;
    }

    # HTTP: ACME webroot for renewal + redirect everything else to HTTPS
    server {
        listen 80;
        server_name ~^[^.]+\.oidc\.example\.com$;
        location /.well-known/acme-challenge/ {
            root /var/www/certbot;
        }
        location / {
            return 301 https://$host$request_uri;
        }
    }

    # HTTPS — tenant: acme
    server {
        listen 443 ssl;
        http2 on;
        server_name acme.oidc.example.com;
        ssl_certificate     /etc/letsencrypt/live/acme.oidc.example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/acme.oidc.example.com/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers   ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
        set $backend http://oidc-acme:3000;

        error_page 403 @error_403;
        error_page 429 @error_429;
        error_page 502 @error_502;
        error_page 503 @error_503;
        error_page 504 @error_504;
        location @error_403 { default_type text/html; return 403 '<!DOCTYPE html><html><head><title>403</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>403</h1></body></html>'; }
        location @error_429 { default_type text/html; return 429 '<!DOCTYPE html><html><head><title>429</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>429</h1></body></html>'; }
        location @error_502 { default_type text/html; return 502 '<!DOCTYPE html><html><head><title>502</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>502</h1></body></html>'; }
        location @error_503 { default_type text/html; return 503 '<!DOCTYPE html><html><head><title>503</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>503</h1></body></html>'; }
        location @error_504 { default_type text/html; return 504 '<!DOCTYPE html><html><head><title>504</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>504</h1></body></html>'; }

        location = /authorize/login        { limit_req zone=oidc_login   burst=3  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /token                  { limit_req zone=oidc_token   burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /jwks.json              { limit_req zone=oidc_jwks    burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/prefill         { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/register        { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/prefill  { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/register { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite           { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite-client    { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location /admin {
            allow 10.0.0.0/8; allow 127.0.0.1; deny all;
            proxy_pass $backend; include /etc/nginx/proxy_params;
        }
        location / { limit_req zone=oidc_general burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
    }

    # HTTPS — tenant: test
    server {
        listen 443 ssl;
        http2 on;
        server_name test.oidc.example.com;
        ssl_certificate     /etc/letsencrypt/live/test.oidc.example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/test.oidc.example.com/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers   ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
        set $backend http://oidc-test:3000;

        error_page 403 @error_403;
        error_page 429 @error_429;
        error_page 502 @error_502;
        error_page 503 @error_503;
        error_page 504 @error_504;
        location @error_403 { default_type text/html; return 403 '<!DOCTYPE html><html><head><title>403</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>403</h1></body></html>'; }
        location @error_429 { default_type text/html; return 429 '<!DOCTYPE html><html><head><title>429</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>429</h1></body></html>'; }
        location @error_502 { default_type text/html; return 502 '<!DOCTYPE html><html><head><title>502</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>502</h1></body></html>'; }
        location @error_503 { default_type text/html; return 503 '<!DOCTYPE html><html><head><title>503</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>503</h1></body></html>'; }
        location @error_504 { default_type text/html; return 504 '<!DOCTYPE html><html><head><title>504</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>504</h1></body></html>'; }

        location = /authorize/login        { limit_req zone=oidc_login   burst=3  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /token                  { limit_req zone=oidc_token   burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /jwks.json              { limit_req zone=oidc_jwks    burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/prefill         { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/register        { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/prefill  { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/register { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite           { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite-client    { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location /admin {
            allow 10.0.0.0/8; allow 127.0.0.1; deny all;
            proxy_pass $backend; include /etc/nginx/proxy_params;
        }
        location / { limit_req zone=oidc_general burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
    }

    # HTTPS — tenant: demo
    server {
        listen 443 ssl;
        http2 on;
        server_name demo.oidc.example.com;
        ssl_certificate     /etc/letsencrypt/live/demo.oidc.example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/demo.oidc.example.com/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers   ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
        set $backend http://oidc-demo:3000;

        error_page 403 @error_403;
        error_page 429 @error_429;
        error_page 502 @error_502;
        error_page 503 @error_503;
        error_page 504 @error_504;
        location @error_403 { default_type text/html; return 403 '<!DOCTYPE html><html><head><title>403</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>403</h1></body></html>'; }
        location @error_429 { default_type text/html; return 429 '<!DOCTYPE html><html><head><title>429</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>429</h1></body></html>'; }
        location @error_502 { default_type text/html; return 502 '<!DOCTYPE html><html><head><title>502</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>502</h1></body></html>'; }
        location @error_503 { default_type text/html; return 503 '<!DOCTYPE html><html><head><title>503</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>503</h1></body></html>'; }
        location @error_504 { default_type text/html; return 504 '<!DOCTYPE html><html><head><title>504</title></head><body style="font-family:sans-serif;text-align:center;padding:15%"><h1>504</h1></body></html>'; }

        location = /authorize/login        { limit_req zone=oidc_login   burst=3  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /token                  { limit_req zone=oidc_token   burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /jwks.json              { limit_req zone=oidc_jwks    burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/prefill         { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup/register        { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/prefill  { limit_req zone=oidc_signup  burst=5  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /signup-client/register { limit_req zone=oidc_login   burst=2  nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite           { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location = /admin/invite-client    { limit_req zone=oidc_login   burst=2  nodelay; allow 10.0.0.0/8; allow 127.0.0.1; deny all; proxy_pass $backend; include /etc/nginx/proxy_params; }
        location /admin {
            allow 10.0.0.0/8; allow 127.0.0.1; deny all;
            proxy_pass $backend; include /etc/nginx/proxy_params;
        }
        location / { limit_req zone=oidc_general burst=20 nodelay; proxy_pass $backend; include /etc/nginx/proxy_params; }
    }

    # Add a new server block for each additional tenant (copy either block above).
}
```

```
nano /opt/encedo-oidc/nginx/nginx.conf   # paste the config above
```

#### 8. Copy nginx/docker-compose.yml from the repo

The repo ships a ready-made `nginx/docker-compose.yml`:

```
cp /opt/encedo-oidc/src/nginx/docker-compose.yml /opt/encedo-oidc/nginx/docker-compose.yml
```

#### 9. Copy the tenant template

The repo ships a ready-made `tenants/docker-compose.yml`. Copy it into each tenant folder — **it is identical for every tenant and never needs editing**. Container names are derived from the `TENANT` variable in `.env`:

```
cp /opt/encedo-oidc/src/tenants/docker-compose.yml /opt/encedo-oidc/tenants/acme/docker-compose.yml
cp /opt/encedo-oidc/src/tenants/docker-compose.yml /opt/encedo-oidc/tenants/bigcorp/docker-compose.yml
```

#### 10. Create tenant .env files

```
cat > /opt/encedo-oidc/tenants/acme/.env << 'EOF'
TENANT=acme
PORT=3000
NODE_ENV=production
ISSUER=https://acme.oidc.encedo.com
REDIS_PASSWORD=<openssl rand -base64 32 | tr -d '/+='>   # compose builds REDIS_URL from it
ADMIN_SECRET=replace-with-strong-secret-acme
ADMIN_ALLOWED_IPS=127.0.0.1,::1,YOUR.ADMIN.IP.HERE
TRUST_PROXY=1
EOF
chmod 600 /opt/encedo-oidc/tenants/acme/.env

cat > /opt/encedo-oidc/tenants/bigcorp/.env << 'EOF'
TENANT=bigcorp
PORT=3000
NODE_ENV=production
ISSUER=https://bigcorp.oidc.encedo.com
REDIS_PASSWORD=<another random secret>
ADMIN_SECRET=replace-with-strong-secret-bigcorp
ADMIN_ALLOWED_IPS=127.0.0.1,::1,YOUR.ADMIN.IP.HERE
TRUST_PROXY=1
EOF
chmod 600 /opt/encedo-oidc/tenants/bigcorp/.env
```

Edit both files — set real secrets and your admin IP:

```
nano /opt/encedo-oidc/tenants/acme/.env
nano /opt/encedo-oidc/tenants/bigcorp/.env
```

#### 11. Start nginx

```
cd /opt/encedo-oidc/nginx && docker compose up -d
```

#### 12. Start tenants

```
cd /opt/encedo-oidc/tenants/acme    && docker compose up -d
cd /opt/encedo-oidc/tenants/bigcorp && docker compose up -d
```

#### 13. Verify

```
docker ps
curl https://acme.oidc.encedo.com/.well-known/openid-configuration
curl https://bigcorp.oidc.encedo.com/.well-known/openid-configuration
```

All containers should be running. Continue to [First Steps After Startup](#first-steps-after-startup).

### Adding a new tenant

DNS is already covered by the wildcard A record — no changes needed there.

1. Get a TLS cert (nginx is running and serving the webroot):
   ```
   sudo certbot certonly --webroot -w /var/www/certbot -d {tenant}.oidc.encedo.com
   ```
2. Create the tenant folder and copy the template:
   ```
   mkdir -p /opt/encedo-oidc/tenants/{tenant}
   cp /opt/encedo-oidc/src/tenants/docker-compose.yml /opt/encedo-oidc/tenants/{tenant}/
   ```
3. Create `.env` (copy from an existing tenant, change `TENANT`, `ISSUER`, `ADMIN_SECRET`):
   ```
   cp /opt/encedo-oidc/tenants/acme/.env /opt/encedo-oidc/tenants/{tenant}/.env
   chmod 600 /opt/encedo-oidc/tenants/{tenant}/.env
   nano /opt/encedo-oidc/tenants/{tenant}/.env
   ```
4. Start the tenant:
   ```
   cd /opt/encedo-oidc/tenants/{tenant} && docker compose up -d
   ```
5. Add a server block to `nginx/nginx.conf` (copy an existing HTTPS block, update `server_name`, cert paths, and `proxy_pass`)
6. Reload nginx:
   ```
   docker compose -f /opt/encedo-oidc/nginx/docker-compose.yml exec nginx nginx -s reload
   ```

No restart of existing tenants required.

### Updating a single tenant

To deploy a change to one tenant only (e.g. for testing):

```
# 1. Pull + build
cd /opt/encedo-oidc/src && git pull && git submodule update --init
docker build --build-arg GIT_COMMIT=$(git -C /opt/encedo-oidc/src rev-parse --short HEAD) \
  -t encedo-oidc:latest /opt/encedo-oidc/src

# 2. Restart only that tenant
cd /opt/encedo-oidc/tenants/test
docker compose up -d --no-deps oidc
```

Redis is untouched — data is safe. Other tenants keep running the previous image.

### Updating

When a new release is available:

```
# 1. Check out the release tag (incl. the hem-sdk-js submodule pin)
cd /opt/encedo-oidc/src && git fetch --tags origin && git checkout vX.Y.Z && git submodule update --init

# 2. Build new image — once, shared by all tenants
docker build --build-arg GIT_COMMIT=$(git -C /opt/encedo-oidc/src rev-parse --short HEAD) \
  -t encedo-oidc:latest /opt/encedo-oidc/src

# 3. Restart each tenant's OIDC container (Redis is untouched, data is safe)
for dir in /opt/encedo-oidc/tenants/*/; do
  [ -f "$dir/docker-compose.yml" ] && docker compose -f "$dir/docker-compose.yml" up -d --no-deps oidc
done

# 4. Confirm what is running: version comes from package.json, commit from the build
curl -s https://oidc.example.com/health   # {"status":"ok","version":"1.1.0","commit":"4739a51",...}
```

`git pull` on `main` works too, but a tag is what the tests gated and what the GitHub Release describes.

#### Upgrading to 1.2.0 (HEM firmware 1.3)

1.2.0 speaks the HEM firmware 1.3 API only. A user whose module still runs older firmware cannot sign in after the upgrade
(for P-256/384/521 keys the older firmware returns a DER signature, which is refused). Update the modules to 1.3 together
with the server.

- A key that is still on the module after its firmware update keeps working: same `kid`, same user record, no re-enrollment.
- Key attestation runs at enrollment and on a re-attestation link (see *Re-attestation*). Existing users keep their old `hw_attested` until then; with the default
  `ATTEST_POLICY=advisory` nothing is refused.
- New settings, both optional: `ATTEST_POLICY` (`advisory` | `require` | `require_hard`) and `ATTEST_URL`
  (default `https://attest.encedo.com`). The old `api.encedo.com/attest` check is gone.
- A new enrollment gives the user a new `kid`; a relying party that caches the JWKS may need a refresh before it accepts it.

### Releasing

Versions are [semver](https://semver.org/) tags `vX.Y.Z`; `package.json` carries the same number and `/health` reports it.
Minor for new behaviour (a feature, a new setting), patch for fixes, major for anything a relying party or an operator must
change for. To cut a release:

```
# 1. bump the version and commit it
npm version 1.2.0 --no-git-tag-version
git commit -am "release: v1.2.0"

# 2. tag and push -- the tag triggers .github/workflows/release.yml
git tag -a v1.2.0 -m "v1.2.0"
git push origin main v1.2.0
```

The workflow runs the test suite (with redis-server), builds `encedo-oidc-v1.2.0.zip` and publishes a GitHub Release with
generated notes from the commits since the previous tag. Every push to `main` also runs CI: lint, unit and integration
tests, and the SSO browser E2E in a separate job. A tag whose tests fail gets no release.

### One-time migration: isolate each tenant's Redis (password + private network)

Tenants created before this template kept every Redis on the shared `oidc-net` without a password. Migrating a tenant restarts its Redis and OIDC container once (about ten seconds of downtime for that tenant; the data volume is untouched). Do one tenant at a time, test first.

```
T=test   # then demo, then prod
cd /opt/encedo-oidc/tenants/$T

# 0. Safety: backup + flush the RDB to disk before Redis is recreated
docker exec oidc-$T node src/cli/backup.js --file - > /var/backups/oidc/pre-isolate-$T-$(date +%F).ndjson.gz
docker exec redis-$T redis-cli SAVE

# 1. Password into .env (written once; compose derives REDIS_URL from it)
echo "REDIS_PASSWORD=$(openssl rand -base64 32 | tr -d '/+=' | cut -c1-40)" >> .env
sed -i '/^REDIS_URL=/d' .env          # the template sets REDIS_URL itself

# 2. New template (creates oidc-$T-internal, recreates both containers)
cp /opt/encedo-oidc/src/tenants/docker-compose.yml docker-compose.yml
docker compose up -d

# 3. Verify
docker ps --format '{{.Names}} {{.Status}}' | grep "$T"                 # both up, oidc healthy after ~30 s
curl -s https://$T.oidc.encedo.com/health                                # {"status":"ok","redis":"up",...}
docker network inspect oidc-net --format '{{range .Containers}}{{.Name}} {{end}}'   # no redis-$T here any more
docker exec redis-$T redis-cli ping                                      # NOAUTH -- password is enforced
docker exec oidc-$T node src/cli/backup.js --file - | gzip -t && echo backup ok   # the app still reaches Redis
```

After the migration, anything that talks to Redis by hand needs the password: `docker exec redis-$T redis-cli -a "$REDIS_PASSWORD" ...`. The backup cron is unaffected — it runs inside `oidc-<tenant>`, which gets `REDIS_URL` with the password from compose. The throwaway `redis-verify` container in the restore check below must be started on the tenant's internal network instead of `oidc-net`: `--network oidc-$T-internal`.

### Cert renewal

nginx serves `/.well-known/acme-challenge/` from `/var/www/certbot`. certbot renews certs without stopping nginx:

```
sudo certbot renew --webroot -w /var/www/certbot
```

Create a deploy hook so nginx reloads automatically after every renewal:

```
sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh << 'EOF'
#!/bin/sh
docker compose -f /opt/encedo-oidc/nginx/docker-compose.yml exec nginx nginx -s reload
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

certbot's systemd timer runs `certbot renew` twice a day — no cron needed. Let's Encrypt sends email reminders at 30/7/1 days before expiry.

> **Note:** the first cert per tenant was issued with `--standalone`. Switch to webroot once so auto-renewal works:
> ```
> sudo certbot certonly --webroot -w /var/www/certbot -d acme.oidc.encedo.com --force-renewal
> sudo certbot certonly --webroot -w /var/www/certbot -d bigcorp.oidc.encedo.com --force-renewal
> ```
> After this, all renewals are fully automatic.

---

## Single sign-on

One HEM authorization can serve several relying parties. When the user ticks **Remember in this browser** on the
sign-in page, the token the HEM issued for the key (`keymgmt:use:<kid>`, lifetime `SSO_SUGGEST_SECONDS`, changeable
by the user on the phone) is kept in that browser's `localStorage` on the provider's origin — and nowhere else: the
server never sees it and therefore still cannot sign anything without the device. The next sign-in to any other
client opens on an **account chooser**; one click checks that the HEM is reachable, has it sign the new ID Token with
the cached token, and redirects. No phone, no passphrase — but the HEM must be present, because it does the signing.

Every layer has to allow it: `SSO_ENABLED`, the client's *Allow single sign-on* toggle (admin panel), the user's
*Allow single sign-on* checkbox (admin panel, Edit user), the “remember” tick in the browser, and the relying party
itself (`prompt=login` or a `max_age` shorter than the session age force a fresh authorization). The ID Token tells
the RP what happened: `auth_time` is the time of the HEM authorization (as the device reports it, see below), and
`amr` ends in `"sso"` for a reused one. A session ends when the token expires, when the user answers *Yes* on the
provider's `/logout` page (RP-initiated logout: the page asks whether to sign out of Encedo as well, as OpenID Connect
RP-Initiated Logout 1.0 §2 recommends; *No* keeps the session and returns to the application), with *Forget all
sessions in this browser*, or when the device refuses the token (unplugged, rebooted) — the page then falls back to
a normal sign-in.

## Level of assurance (acr) — HEM FW 1.3

At every sign-in the page asks the HEM for an **attestation of the login** over a fresh server challenge, with the
token it is about to sign with (`hem.attest(token, {nonce, aud, kid})`, firmware 1.3 / DEV-511). The device signs how
that token was obtained: passphrase or the paired phone app, how long ago (from its uptime, independent of any
clock), on which site (`org`, the Origin of the login request) and, for the phone, what the authenticator app
declared (`actx`: app lock, PIN / fingerprint at this approval, where the app keeps its key). The server checks it
offline — no call to attest.encedo.com per sign-in — against the device attested at enrollment, and only then
builds the ID Token:

| `acr` | Reached when |
|---|---|
| `urn:encedo:loa:0` | the HEM signature only (no attestation, another device, or a key enrolled without attestation) |
| `urn:encedo:loa:1` | the login context comes from the device attested at enrollment |
| `urn:encedo:loa:2` | + the user verified (passphrase; phone app locked or confirmed with PIN / fingerprint) + the login was made on this provider's origin |
| `urn:encedo:loa:3` | + the device is a PPA proven genuine at enrollment (`attest_status` verified, hard); by phone also a PIN / fingerprint at this approval (`actx.uvm`) and the app's storage key in hardware (`actx.hw` `sb` / `tee` / `se`) |

`auth_time` = now − the device's `age` of the login; `amr` lists `hwk`, then `pwd` (passphrase) or `user` (phone
approval), `mfa` when the user was verified, `sso` for a kept session.

- **Required level** = the highest of the client's *Level of assurance* (admin panel), the user's *Minimum level of
  assurance* (Edit user — e.g. 3 for an administrator) and the lowest `urn:encedo:loa:N` the RP lists in
  `acr_values`. A sign-in below it is refused on the page (`insufficient_assurance`); a kept SSO session below it,
  or older than `max_age` by the device's account, turns into a fresh sign-in. For level 3 by phone the page asks
  the app for a PIN / fingerprint at the approval (`ctx` `uv=pin`) — a request; what counts is what the app reports.
- **Another site:** a HEM login whose `org` is not this provider's origin is refused at any level
  (`origin_mismatch`, security event `auth.origin_mismatch`): a page drove the user's device for itself.
- The phone app's context is signed by the app and copied by the device, not checked by it; `hw` says where the key
  that wraps the app's storage lives (the pairing key is decrypted into app memory to sign).
- Default 0 everywhere: nothing changes for existing clients until an admin raises a level. The levels are this
  provider's own (`urn:encedo:loa:*`), not `phr` / `phrh`, until a security review.

## Email delivery (optional)

With `SMTP_HOST` and `MAIL_FROM` set, the admin panel can **email an enrollment or invite link** instead of the
admin pasting it by hand (*Email link* in the invite dialog, *Send verification email* in *Edit user*), and
`/health` reports `mail_enabled: true`. Transport is TLS only: `SMTP_MODE=starttls` (587, STARTTLS required) or
`ssl` (465, implicit TLS). DKIM, SPF and DMARC are the mail server's job; the provider signs nothing.

A link that was emailed carries a nonce in the URL fragment. When the enrollment completes from such a link, the
account gets `email_verified: true` in the ID Token and at `/userinfo`. The nonce is never shown to the admin, so a
hand-copied link cannot produce the claim, and re-enrollment never downgrades it. A standalone verification link
(`/verify-email`) exists for accounts created before the feature or with a changed address.

The Carbonio connector can require `email_verified` before it maps the `email` claim to a mailbox.

---

## First Steps After Startup

The server starts empty — no users, no OIDC clients. Follow these steps to get your first login working.

> **Admin API is network-restricted.** nginx only allows `/admin` from `10.0.0.0/8` and `127.0.0.1`. Run the commands below from the server itself over SSH, or temporarily add your IP to the nginx allow block.

**Single instance — SSH into the server, then:**

```
sudo apt install -y jq
export ADMIN_SECRET=your-admin-secret-here
export BASE=http://127.0.0.1:3000   # bypass nginx, hit the app directly
```

**Multi-tenant (Docker) — run inside the tenant container:**

```
docker exec -it oidc-acme sh

# Inside the container:
apk add --no-cache curl jq
export ADMIN_SECRET=your-admin-secret-here
export BASE=http://localhost:3000
```

### 1. Create an OIDC client

```
curl -s -X POST $BASE/admin/clients \
  -H "Authorization: Bearer $ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My App",
    "redirect_uris": ["https://myapp.example.com/callback"],
    "post_logout_redirect_uris": ["https://myapp.example.com/"],
    "scopes": ["openid", "profile", "email"],
    "pkce": true,
    "public": false
  }' | tee client.json
```

Note the `client_id` and `client_secret` from the response — configure these in your RP (e.g. Nextcloud).

> **For the Relying Party:** treat the ID Token as trustworthy **only when it arrives as the response of `POST /token`**. The token is signed by the *user's* HSM key (there is no provider signing key — `jwks.json` lists user keys), so a JWT that merely verifies against `jwks_uri` proves who signed it, not that this provider issued it. Do not accept ID Tokens from any other channel as a credential. Signing algorithms: `EdDSA`, `ES256`, `ES384`, `ES512` (no `RS256`). Details in `SECURITY.md`.

Every client is **confidential** by default: `/token` always requires the `client_secret` (HTTP Basic or
`client_secret_post`), and PKCE is checked *in addition* when the authorization request carried a
`code_challenge`. A browser-only or native app that cannot keep a secret is registered with `"public": true`
(admin panel: *Public client*): it authenticates with PKCE alone, which the authorization endpoint then makes
mandatory for it (`token_endpoint_auth_method=none`).

### 2. Create a user

```
curl -s -X POST $BASE/admin/users \
  -H "Authorization: Bearer $ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "name": "Alice Smith",
    "email": "alice@example.com",
    "hsm_url": "https://alice.ence.do"
  }' | tee user.json
```

> `hsm_url` is the URL of the user's Encedo HSM. For `my.ence.do` cloud devices it is `https://<username>.ence.do`. For a local PPA/EPA device it is the local address shown in the HEM app (e.g. `http://192.168.1.50:2999`).

Note the `sub` (user ID) from the response.

### 3. Generate an enrollment link

```
SUB=$(jq -r .sub user.json)
curl -s -X POST $BASE/admin/users/$SUB/enrollment \
  -H "Authorization: Bearer $ADMIN_SECRET" | tee enrollment.json

jq -r .enrollment_url enrollment.json
```

Send the returned `enrollment_url` to the user. The link is valid for 24 hours.

### 4. Enroll the HSM key

The user opens the enrollment link in a browser **with their Encedo HSM connected**. The page will:

1. Connect to the HSM
2. Generate the key pair on the device (Ed25519 by default; the admin can require P-256/P-384/P-521 per user)
3. Sign a server-issued challenge (proof of key possession)
4. Attest the key: the HEM (firmware 1.3) signs a token naming the device and the new key, with a proof of possession over a server nonce
5. Submit the public key and the attestation to the server, which checks it against `ATTEST_POLICY`

After enrollment the user can log in. Point their OIDC client at `https://auth.example.com/.well-known/openid-configuration`.

---

## Backup & Restore

Redis is the **sole database** — users, enrolled public keys, clients and the audit log live nowhere else.
Losing it means every user must re-enroll their HSM, so back it up.

Two commands, both talking to `REDIS_URL` over the network (no access to the Redis container needed):

```bash
npm run backup                       # -> ./backups/redis-backup-<timestamp>.ndjson.gz
npm run restore -- <file> --dry-run  # validate a backup without writing
```

The backup is a `SCAN` + `DUMP`/`PTTL` sweep written as gzipped NDJSON. Payloads are RDB-serialised,
so `RESTORE` rebuilds every type and TTL exactly — including future schema additions, without
changing this tool.

### Backup

| Flag | Meaning |
|------|---------|
| `--url <redis-url>` | default: `$REDIS_URL`, else `redis://127.0.0.1:6379` |
| `--out <dir>` | output directory (default `./backups`) |
| `--file <path\|->` | exact path; `-` streams to stdout |
| `--match <glob>` | only keys matching the pattern |
| `--skip-ephemeral` | drop `pending:` / `code:` / `enroll_lock:` / `rl:` (in-flight auth state) |
| `--no-gzip` | plain NDJSON |

```bash
# Encrypted off-box backup
npm run backup -- --file - | age -r age1... > backup.age
```

### Docker (multi-tenant)

`redis-<tenant>` publishes no port — it is reachable only inside the tenant's internal network. So run the backup from
the `oidc-<tenant>` container, which is already on that network and already has `REDIS_URL` in its
env (no `--url` needed).

**Recommended — stream to the host over stdout (leaves nothing in the container):**

```bash
# host <- container.  --file -  writes the gzip stream to stdout; logs go to stderr.
# No -t: it must stay a raw binary stream. --skip-ephemeral drops in-flight auth state.
docker exec oidc-acme node src/cli/backup.js --skip-ephemeral --file - \
  > /var/backups/oidc-acme-$(date +%F).ndjson.gz
```

Because the backup carries client secrets, access tokens and HSM certs, prefer **encrypting on the
way out** so plaintext never touches any disk — container or host:

```bash
docker exec oidc-acme node src/cli/backup.js --skip-ephemeral --file - \
  | age -r age1yourkey... > /var/backups/oidc-acme-$(date +%F).ndjson.gz.age
```

Generate the key pair once with `age-keygen -o identity.txt` — it prints the `age1...` **public key**
(use it as `-r` above) and writes the matching `AGE-SECRET-KEY-1...` **private key** into the file.
**Keep the private key off this server** (a password manager or a separate host): if it sits next to
the backups, anyone who takes the box gets both and the encryption buys you nothing. Losing it makes
every backup unrecoverable. To restore, decrypt first, then feed the plaintext to `restore`:

```bash
age -d -i identity.txt oidc-acme-2026-07-21.ndjson.gz.age > /tmp/plain.ndjson.gz
docker cp /tmp/plain.ndjson.gz oidc-acme:/tmp/r.gz && rm /tmp/plain.ndjson.gz
docker exec oidc-acme node src/cli/restore.js /tmp/r.gz --dry-run   # then --replace / --flush --yes
docker exec oidc-acme rm -f /tmp/r.gz
```

> **Do not** use `--file /tmp/x` inside the container followed by `docker cp` — that leaves a plaintext
> copy in the container's filesystem. If you ever do, `docker exec oidc-acme rm /tmp/x` afterwards.

For scheduled backups you may instead mount a host directory (add to the tenant's `docker-compose.yml`)
and write to it — the file lands on the host, nothing extra stays in the container:

```yaml
  oidc:
    volumes:
      - /var/backups/oidc:/backups
```
```bash
docker exec oidc-acme node src/cli/backup.js --skip-ephemeral --out /backups
```

> The image must contain `src/cli/` — rebuild it (`docker build ...`) if the running container
> predates this feature. Check with `docker exec oidc-acme ls src/cli`.

**Verify a backup is actually restorable** — into a throwaway Redis, never the live one:

```bash
docker run -d --rm --name redis-verify --network oidc-acme-internal redis:7-alpine
docker cp /var/backups/oidc-acme-2026-07-13.ndjson.gz oidc-acme:/tmp/verify.gz
docker exec oidc-acme node src/cli/restore.js /tmp/verify.gz --url redis://redis-verify:6379
docker exec redis-verify redis-cli dbsize        # must match the key count reported above
docker stop redis-verify && docker exec oidc-acme rm /tmp/verify.gz
```

`restore` validates the file in a pass before writing, so it needs a **seekable file** — give it a
path (`docker cp` or a mount), do not pipe a backup into its stdin.

### Restore

Restore refuses to touch a non-empty database unless you say how:

```bash
npm run restore -- backup.ndjson.gz               # only into an empty DB
npm run restore -- backup.ndjson.gz --replace     # merge, overwriting colliding keys
npm run restore -- backup.ndjson.gz --flush --yes # wipe the target first
```

The file is fully validated *before* the first key is written — a truncated or corrupt backup is
rejected outright rather than leaving the database half-restored. TTLs are re-applied relative to the
moment of restore (a key with 10h left when dumped gets 10h from now). Both commands exit non-zero on
failure, so they are safe to drive from cron.

> **Backups contain client secrets, access tokens and HSM certificates.** Files are written `0600`,
> and `backups/` is git-ignored. Store them encrypted.
>
> `RESTORE` rejects payloads from a *newer* Redis: restore into an equal or newer version than the source.

### Scheduled backups

Single instance:

```cron
# daily 03:15, keep 14 days
15 3 * * * cd /opt/encedo-oidc && npm run backup -- --out /var/backups/oidc --quiet && \
           find /var/backups/oidc -name '*.ndjson.gz' -mtime +14 -delete
```

Multi-tenant (Docker), encrypted with [age](https://age-encryption.org) to a recipient whose identity is kept **off**
the server. Put the job in `/etc/cron.d/` (that format has a user field) — never paste a line with `root` into
`crontab -e`: the user crontab has no user field, cron runs `root …` as the command, it fails, and `age` happily
encrypts the empty stream into a ~200-byte file every night (this happened in production, 2026-07 → 2026-11).

```bash
# /usr/local/sbin/oidc-backup  (chmod 700)
#!/bin/bash
set -euo pipefail
R=age1...                       # your age recipient
D=/var/backups/oidc
day=$(date +%F)
trap 'logger -t oidc-backup -p user.err "FAILED at line $LINENO"; rm -f "${tmp:-}"' ERR
for T in prod demo test; do
  tmp=$(mktemp "$D/.oidc-$T-XXXXXX")
  docker exec "oidc-$T" node src/cli/backup.js --skip-ephemeral --file - 2>/dev/null | age -r "$R" > "$tmp"
  # an empty stream encrypts to ~200 B: that is a failed dump, not a backup
  if [ "$(stat -c %s "$tmp")" -lt 300 ]; then
    logger -t oidc-backup -p user.err "$T: dump too small, kept nothing"; rm -f "$tmp"; exit 1
  fi
  chmod 600 "$tmp"; mv "$tmp" "$D/oidc-$T-$day.ndjson.gz.age"
done
find "$D" -name "oidc-*-????-??-??.ndjson.gz.age" -mtime +14 -delete   # daily files only; manual pre-* copies stay
logger -t oidc-backup "ok: prod demo test"
```

```cron
# /etc/cron.d/oidc-backup
15 3 * * * root /usr/local/sbin/oidc-backup
```

Check it the morning after: `journalctl -t oidc-backup` and the file sizes (a real dump is kilobytes). Once in a while
decrypt one on the machine that holds the identity (`age -d -i key.txt file.age | gunzip | head`) — a backup that was
never restored is a guess.

---

## OIDC Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/.well-known/openid-configuration` | Discovery document |
| `GET` | `/jwks.json` | Public keys of every enrolled user (`EdDSA`, `ES256`, `ES384`, `ES512`). `?kid=<kid>` returns that key alone — the set changes with every enrollment, so an RP that caches it must refetch on an unknown `kid` |
| `GET` | `/authorize` | Start login flow — serves `signin.html` |
| `POST` | `/authorize/login` | Initiate signing session: claims preview, attestation challenge, required level |
| `POST` | `/authorize/attest` | The HEM login attestation (optional): checked offline, refusals (`origin_mismatch`, `insufficient_assurance`, `sso_stale`), returns the `signing_input` with `auth_time` / `amr` / `acr` |
| `POST` | `/authorize/confirm` | Submit HSM signature, get auth code |
| `POST` | `/token` | Exchange code for tokens (PKCE) |
| `GET/POST` | `/userinfo` | Return claims for access token |
| `GET`/`POST` | `/logout` | RP-initiated logout. `post_logout_redirect_uri` must exactly match one of the client's registered `post_logout_redirect_uris` (identified by `id_token_hint` and/or `client_id`); a client with none registered still gets the origin of its `redirect_uris` accepted (legacy, logged). A browser gets a page that asks whether to end the Encedo (SSO) session in that browser too, then follows the redirect; API callers get the bare 302 / JSON |
| `GET` | `/health` | Liveness check: 200 `{status:'ok', redis:'up', version, commit, issuer, mail_enabled}` only when Redis answers a PING; 503 `degraded` otherwise (the Docker image's `HEALTHCHECK` polls it) |

## Web Pages

| Path | Page |
|------|------|
| `/` | Landing page when `LANDING_PAGE=1`, otherwise the status page |
| `/status` | Status page — running indicator, issuer, discovery link, version + build (always available) |
| `/authorize` | Sign-in page (the Trusted App); opens on the account chooser when the browser holds an SSO session |
| `/logout` | Sign-out page — asks whether to end the browser's SSO session, then returns to the application |
| `/admin` | Admin panel (API calls behind `ADMIN_ALLOWED_IPS` + `ADMIN_SECRET`) |
| `/signup`, `/signup-client` | Invite flows |
| `/enrollment` | HSM key enrollment |
| `/reattest` | Re-attestation of the enrolled key (admin's link; the key does not change) |
| `/verify-email` | Standalone email verification link |

The landing page (`landing.html` + `landing.js`) is the public product page: it describes the
hardware-anchored model and demonstrates the signing flow. It is dark-themed by design — the
operator screens stay light — and it reads `issuer` and `commit` from `/health`, so a deployed
instance shows its own values. `og.png` (the social card, source `og.html`) is served at `/og.png`;
the canonical and `og:url` in `landing.html` name the public instance. Turn it on for the public
instance only:

```ini
LANDING_PAGE=1
```

Leave the variable unset on test/demo tenants so `/` keeps serving the status page.

## Admin API

All `/admin/*` endpoints require `Authorization: Bearer <ADMIN_SECRET>` and are restricted to `ADMIN_ALLOWED_IPS`.

| Method | Path | Description |
|--------|------|-------------|
| `GET/POST` | `/admin/users` | List / create users |
| `GET/PATCH/DELETE` | `/admin/users/:sub` | Read / update / delete user |
| `POST` | `/admin/users/:sub/enrollment` | Generate new enrollment link |
| `POST` | `/admin/users/:sub/enrollment/send-email` | Email the current enrollment link to the user (needs SMTP; the emailed link sets `email_verified`) |
| `POST` | `/admin/users/:sub/reattest` | Generate a re-attestation link for the enrolled key (replaces the previous one) |
| `POST` | `/admin/users/:sub/reattest/send-email` | Email the current re-attestation link to the user (needs SMTP) |
| `GET/PUT` | `/admin/users/:sub/claims` | Read / replace the user's custom claims (and `hsm_url_in_userinfo`) |
| `POST` | `/admin/users/:sub/send-verification-email` | Email a standalone verification link (needs SMTP) |
| `POST` | `/admin/invite` | Create a one-time user invite (link to `/signup`) |
| `POST` | `/admin/invite-client` | Create a one-time client invite (link to `/signup-client`) |
| `GET` | `/admin/invites` | List open user and client invites |
| `POST` | `/admin/invites/:token/send-email` | Email an invite link (needs SMTP; sets the `email_verified` nonce) |
| `DELETE` | `/admin/invites/:token`, `/admin/client-invites/:token` | Revoke an invite |
| `GET/POST` | `/admin/clients` | List / create OIDC clients |
| `GET/PATCH/DELETE` | `/admin/clients/:id` | Read / update / delete client |
| `POST` | `/admin/clients/:id/rotate-secret` | Rotate client secret |
| `GET` | `/admin/audit-log` | Security event log |

## Enrollment

New users receive a one-time enrollment link (24 h TTL). Opening it in a browser with an Encedo HSM connected:

1. Connects to HSM, generates the key pair on the device (Ed25519, or the curve the admin set for the user)
2. Signs a server-issued challenge (proof of key possession)
3. Attests the key on the HEM (firmware 1.3: `POST /api/system/config/attestation` with the server's nonce)
4. Submits public key + attestation to `/enrollment/submit`; the server verifies it and applies `ATTEST_POLICY`

### Re-attestation (the key stays)

A user enrolled before firmware 1.3, or whose attestation should be refreshed, does not need a new key. In the admin
panel, *Edit user → Re-attestation link* creates a one-time link (24 h; *Email link* sends it to the user's address).
The user opens it, approves on the module (passphrase or phone), and the HEM attests the key it already holds. The
`kid`, the public key and the JWKS stay as they are, so relying parties notice nothing. A check that does not pass keeps
the link for another try; a re-enrollment in between voids it.

---

## User Lookup

`POST /authorize/login` accepts either:
- `sub` — direct Redis O(1) lookup
- `username` — O(1) lookup via `username_index` hash

The `signin.html` Trusted App uses `sub` (embedded in the HSM key description as `btoa('ETSOIDC' + sub)`).
