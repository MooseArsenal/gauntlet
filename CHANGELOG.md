# Changelog

All notable changes to Gauntlet. The format follows Keep a Changelog; versions
follow SemVer. Container images are published as
`ghcr.io/moosearsenal/gauntlet:<version>` on each tag; the source is at
https://github.com/MooseArsenal/gauntlet.

## [Unreleased]

### Added
- **AI assist** (optional, off by default) — an after-action report draft
  grounded in timeline event ids, adaptive red-cell proposals, advisory grading
  of free-text answers and free-text environment intake, all through one
  module (`app/llm.py`) with a per-organisation daily quota, an audit entry per
  call, the operator boundary, and untrusted text framed as data. Every output
  is a draft a facilitator acts on. See `docs/AI_ASSIST.md`.

### Changed
- Model calls use the official `anthropic` SDK; the default model is
  `claude-opus-5-5` (`GAUNTLET_LLM_MODEL`). The model is only called on behalf
  of a signed-in user, so every call is metered and audited.
- A facilitator-confirmed grade for a free-text answer counts in participant
  and session decision scores; option scores are unchanged.
- **Default port is 8020** (was 8000), so Gauntlet runs beside the other
  MooseArsenal products: the image listens on 8020 and `docker compose`
  publishes `127.0.0.1:8020`. `GAUNTLET_PORT` still changes the host port;
  `GAUNTLET_BIND=0.0.0.0` publishes on every interface. **Update your proxy's
  upstream when you upgrade.**
- **ATT&CK data is live.** Technique names, tactics and currency come from an
  index built from MITRE's Enterprise bundle: a snapshot in the release
  (v20.1), refreshed in the background at start-up unless
  `GAUNTLET_ATTACK_OFFLINE=1` or air-gapped. Navigator layers state the index's
  ATT&CK version instead of a fixed "15". Revoked ids in the bundled content
  were replaced (`T1656` → `T1684.001`, `T1562` → `T1685`), and the kill-chain
  order follows MITRE's split of Defense Evasion into Stealth and Defense
  Impairment. See `docs/ATTACK.md`.
- Technique ids are checked when authored: a malformed id is refused (`422`),
  an unknown, revoked or deprecated one is accepted with a warning
  (`attack_warnings` on injects, `warnings` from scenario validation).
  Previously any text was accepted.
- Navigator layers follow the suite hand-off contract: `schema`
  `moosearsenal-layer/1` in the layer metadata and a `result` per technique
  (`planned` for scenario layers; `missed` / `partial` / `detected` for session
  detection layers).
- AI assist is switched on with `GAUNTLET_AI_ENABLED=1` and reads its key from
  `ANTHROPIC_API_KEY`. `GAUNTLET_LLM_PROVIDER=anthropic` and
  `GAUNTLET_LLM_API_KEY` still work, with a deprecation warning.
- The export accent defaults to the suite terracotta (`GAUNTLET_BRAND_ACCENT`
  `176,71,44`).

### Security
- Passwords are hashed with PBKDF2-HMAC-SHA256 at 600,000 iterations (was
  240,000). Existing hashes still verify and are re-hashed at the next
  successful sign-in.
- The console keeps its access and refresh tokens in `sessionStorage`, not
  `localStorage`: they end with the browser tab. Tokens left in `localStorage`
  by an earlier version are moved once and deleted. Open tabs of the same
  origin hand the current tokens to each other in memory, so Run day and Replay
  on a second screen keep working.
- Refresh tokens live 7 days by default (was 30; `GAUNTLET_REFRESH_TTL_DAYS`).
- Self-service registration is off by default in every environment, not only
  production (`GAUNTLET_ALLOW_REGISTRATION=1` to allow it). The first
  organisation can always be created.
- `docker compose` no longer has a working default database password
  (`POSTGRES_PASSWORD` is required) and publishes the app on `127.0.0.1` only.

## [0.4.0] — 2026-09-05

The "here to learn" release: the console opens on four doors, and anyone can
play a generated engagement against the engine for free and get a debrief.

### Added
- **Doors** — the console opens on a choice: run an exercise, join one, the
  classroom, or learn. Facilitators choose once and land on sign-in after.
- **Solo learning mode** (free) — blue, executive or red against the engine:
  an autopilot proctor, a scripted adversary, red moves with an alert meter and
  crown jewels, a scored debrief with coaching notes as a page and a PDF, run
  history, and a free workspace that comes with the bundled library. Solo runs
  are excluded from every readiness figure and the benchmark.
- **Generated engagements** — solo runs assembled from the library by type
  and difficulty: adversary pools per type, hidden per-organisation arenas on
  the library environments, and levers applied at play time (red: efficacy,
  alert threshold, move budget, foothold rule, live canaries, hints, zones;
  blue: clock, shuffle, distractors, hints, impact; both: score weight).
- **Company contact** — moosearsenal.com addresses and `security.txt`.

## [0.3.1] — 2026-09-02

The first build that carries the vendor signing key: production deployments
trust licences, revocation lists and packs signed by it, with no environment
configuration.

### Security
- **Signing keys** — vendor public keys are compiled into the release by key id
  and are the only trust anchor in production; environment keys are honoured
  outside production or with an explicit opt-in. Licences and packs carry the
  key id so keys rotate. Licences carry a serial; a signed revocation list
  degrades a revoked licence at once. The tools keep private keys in
  passphrase-encrypted files and never print them. `docs/KEY_MANAGEMENT.md`.

## [0.3.0] — 2026-09-02

The "paid surface" release: an offline licence with tiers, and the features a
programme, a classroom or an enterprise pays for around the same free engine.
Community keeps the full engine, the record and the game mode.

### Added
- **Licence and entitlements** — offline Ed25519 licences, tiers (Community,
  Team, Education, Enterprise), feature gates, facilitator seats, grace period.
- **White-label branding and partner mode** — your name, colour and logo on the
  console and every PDF; consultancies run client organisations from one login.
- **Game mode** — a free skin over the engine: cards, a d20 consistent with the
  ruling, XP, HP and quests.
- **Education edition** — cohorts, self-enrolment by code, one-click seating,
  anonymous grading, gradebook with CSV export.
- **Session replay** — the record as scenes with the roads not taken; rewind
  forks a new run from any scene without touching the original.
- **Content packs and intel feed** — signed scenario and adversary-intel packs,
  verified offline, installed from the Members page; a publisher tool.

## [0.2.0] — 2026-09-02

The "sell the number" release: the exercise produces a signed, verifiable
record, the library makes the first hour easy, and the run-day and enterprise
gaps a buyer would hit are closed.

### Added
- **Exercise certificate** — a signed one-page record per completed exercise
  (detection rate, mean time-to-detect, objectives met, techniques exercised,
  signed timeline head), publicly verifiable at `/verify.html` by serial.
- **Environment library** — six sector environments (hospital, water utility,
  discrete manufacturer, cloud SaaS, county government, research university)
  stamped in one click; a New-environment flow in the console and guided build.
- **CTEP content library** — eleven packs across eight sector groups, each
  importable into its own library environment in one call.
- **Run-day mode** — pre-brief and projector views for the room, a hotwash
  that rates objectives and logs improvement items, keyboard facilitation.
- **Telemetry loop** — record the alerts the SOC's tools raised and compare
  them with the ruling: confirmed, silent gap, surprise, missed; in reports
  and on the certificate.
- **Enterprise** — SCIM 2.0 provisioning with a per-organisation token,
  Redis-shared throttles, row-level security on by default in production,
  CycloneDX SBOM in CI, `SECURITY.md`, `docs/ENTERPRISE.md`.
- **Sector benchmark** — the organisation's figures against the library's
  modelled expectation and an opt-in, k-anonymous instance cohort.
- **Product page and tour** — `/product.html` with positioning and indicative
  pricing; a guided tour of the console for first-time facilitators.
- **Release pipeline** — tagged versions build and publish the image to GHCR
  with the SBOM attached and notes taken from this file.

### Changed
- Console files always revalidate (`Cache-Control: no-cache`), so a deploy is
  visible on the next load.
- The demo seeds three scenarios across three environments instead of one.

### Fixed
- Stale console after a deploy; single-choice environment and scenario pickers.

## [0.1.0] — 2026-08

Initial release: environment-grounded adjudication, branching MSEL engine,
tamper-evident timeline, ATT&CK-tagged inject bank, adversary catalog and
designer, purple-team scoreboard, reports for four audiences with PDF/DOCX
export, compliance crosswalks, improvement tracker adapters, intake mappers,
join-code lobby, maturity analytics, OIDC, MFA, encryption at rest, retention
and erasure, air-gapped mode, and the Exercise Control design system.
