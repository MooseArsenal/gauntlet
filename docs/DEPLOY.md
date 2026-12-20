# Deploying Gauntlet

Gauntlet is one Python process serving the API and the console, plus a
database. The container image and compose file in this repository are the
supported way to run it outside development.

## Quick start (Docker Compose, Postgres)

```bash
cp .env.example .env
# set GAUNTLET_SECRET_KEY (openssl rand -hex 32) and POSTGRES_PASSWORD in .env
docker compose up -d --build
docker compose logs -f app        # wait for "Application startup complete"
```

Open `http://localhost:8020/` on the host, register the first organisation, then add members
from the **Members** page. Put a TLS-terminating reverse proxy (Caddy, nginx,
Traefik) in front and keep `GAUNTLET_TRUST_PROXY=1` so lockouts and audit
entries see real client addresses.

## Published image

Every tagged release is published to GitHub Container Registry as
`ghcr.io/moosearsenal/gauntlet:<version>` (and `:latest`) with a CycloneDX
SBOM attached to the GitHub release. To run the published image instead of
building, replace the `build:` block in `docker-compose.yml` with
`image: ghcr.io/moosearsenal/gauntlet:0.4.0` (pin a version; `latest` moves).

## Air-gapped

Build the image on a connected machine, `docker save` it, move it across, and
set `GAUNTLET_AIRGAPPED=1` in `.env`. Every outbound call site (SSO discovery,
LLM assist, tracker sync, range adapters, reminder webhooks) then fails closed
and the console shows the AIR-GAPPED badge. See `docs/AIRGAPPED.md`.

## Ports and what is published

Gauntlet's port is **8020** (each MooseArsenal product has its own, so they
run side by side). The compose file publishes it on `127.0.0.1` only: reach it
through your TLS proxy on the same host. `GAUNTLET_PORT` changes the host
port; `GAUNTLET_BIND=0.0.0.0` publishes it on every interface (only do that on
a network you trust, since the container itself speaks plain HTTP). The
database is never published: the app reaches it on the compose network, and
compose refuses to start until `POSTGRES_PASSWORD` is set.

## ATT&CK data

Technique names, tactics and currency come from MITRE's Enterprise bundle. A
snapshot ships in the image; a running instance refreshes its own copy in the
background (to `GAUNTLET_DATA_DIR`, `/srv/gauntlet/data` in the image) unless
`GAUNTLET_ATTACK_OFFLINE=1` or `GAUNTLET_AIRGAPPED=1`. See `docs/ATTACK.md`.

## One worker per container

Login throttling, WebSocket tickets, OIDC login state and real-time timers are
kept in process memory. The image therefore runs **one** uvicorn worker.
Scale by running more containers behind a proxy with sticky sessions, or
move that state to a shared store first (the four modules have tiny
interfaces: `throttle.py`, `ws_ticket.py`, `oidc.py` state, `scheduler.py`).

## Production checklist

- [ ] `GAUNTLET_ENV=production` — HSTS on, insecure defaults refused at boot.
- [ ] `GAUNTLET_SECRET_KEY` is 32+ random bytes and stored in a secret manager, not the compose file.
- [ ] Postgres, not SQLite, for anything beyond a single facilitator.
- [ ] `GAUNTLET_SEED=0` — the demo organisation and its account do not exist.
- [ ] `GAUNTLET_ALLOW_REGISTRATION` left unset (off) unless strangers are meant to create organisations.
- [ ] TLS at the proxy; `GAUNTLET_TRUST_PROXY=1`; proxy overwrites `X-Forwarded-For`.
- [ ] `GAUNTLET_CORS_ORIGINS` empty (the console is same-origin) or an explicit list — the wildcard default is refused in production.
- [ ] `GAUNTLET_ENCRYPT_AT_REST=1` with an explicit `GAUNTLET_DATA_KEYS` keyring if environments hold real asset inventories.
- [ ] `GAUNTLET_RETENTION_DAYS` set to the policy value; purge is admin-initiated.
- [ ] Backups of the Postgres volume; the timeline's signed heads make restores verifiable.
- [ ] OIDC configured with a redirect URI on the public hostname; the provider must send `email_verified`.

## Upgrading

Migrations run on startup (`GAUNTLET_USE_ALEMBIC=1` in the image). Pull the new
image, `docker compose up -d`, and the schema moves forward. Downgrades are
defined for every revision but are not exercised in CI.

## Reproducible installs

`backend/requirements.lock.txt` pins the complete transitive set the image
installs (`pip install --no-deps`). Regenerate it in a clean virtualenv when
`requirements.txt` changes; the header of the file gives the command.
