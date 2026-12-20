# ATT&CK data

Gauntlet tags injects, adversaries, controls and rulings with MITRE ATT&CK
technique ids. Names, tactics and whether an id is still current come from one
place: a compact index built from MITRE's Enterprise STIX bundle.

## Where the index comes from

| Layer | When it is used |
|---|---|
| Disk cache, `attack-index.cache.json` in `GAUNTLET_DATA_DIR` | After the first successful sync |
| Bundled snapshot, `backend/app/data/attack_index.json` | Until then, and whenever the network is away |

At start-up, if the index in use is more than 24 hours old, a background
thread downloads
`https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json`
and reduces it. Start-up never waits for it, and a failed sync changes
nothing. The download is HTTPS only, to that host only, follows no redirects,
times out after 60 seconds and is capped at 120 MB; the result must look like
Enterprise ATT&CK (hundreds of techniques, a version, the tactics) or it is
discarded.

**No fetching at all** when either is set:

```
GAUNTLET_ATTACK_OFFLINE=1     # this feature only
GAUNTLET_AIRGAPPED=1          # every outbound connection
```

The index shape is shared across the MooseArsenal suite:

```json
{"attack_version": "20.1", "fetched_at": "2026-12-19T22:21:16Z",
 "techniques": {"T1562": {"name": "Impair Defenses", "tactics": ["stealth"],
                          "deprecated": false, "revoked": true, "revoked_by": "T1685"}},
 "tactics": [{"id": "TA0043", "shortname": "reconnaissance", "name": "Reconnaissance"}]}
```

## What uses it

- **Navigator layers** state `versions.attack` from the index (the major
  version, as Navigator expects).
- **Program coverage** groups techniques by tactic and shows their names.
- **The kill-chain progress map and proposed scenes** take the tactic order
  from it. MITRE replaced the *Defense Evasion* tactic with *Stealth* and
  *Defense Impairment*; scenarios that still say `defense-evasion` keep working.
- **Authoring** checks technique ids as they are entered (below).

`GET /api/attack/tactics` returns the tactics and phase order;
`GET /api/attack/techniques?ids=T1003.001,T1562` looks ids up (name, tactics,
`ok` / `deprecated` / `revoked` / `unknown`, and the current id for a revoked
one). Both need a signed-in user.

## Technique ids in authoring

- A **malformed** id is refused (`422`, or an error from scenario
  validation): it must be `Tnnnn` or `Tnnnn.nnn` (ATT&CK Enterprise or ICS), or
  `AML.Tnnnn` (MITRE ATLAS). A typo would otherwise become a silent detection gap.
- A **well-formed id the index does not know** is accepted, with a warning:
  the snapshot can be behind a new MITRE release.
- A **revoked or deprecated** id is accepted, with a warning naming the id
  MITRE uses now.

Warnings appear as `attack_warnings` on every inject the API returns and in the
`warnings` list of `POST /api/scenarios/validate`. Scenarios saved before this
check existed still load unchanged. ICS ids (`T0nnn`) and ATLAS ids are outside
the Enterprise bundle, so they are checked for shape only.

## Navigator layer hand-off (`moosearsenal-layer/1`)

Layers Gauntlet exports can be read by the other MooseArsenal products:

- layer `metadata` carries `generator: Gauntlet` and `schema: moosearsenal-layer/1`;
- every technique's `metadata` carries a `result`:

| Layer | `result` |
|---|---|
| Scenario layer (what the scenario exercises) | `planned` |
| Session detection layer | `missed` (detected 0 of N attempts), `partial` (some), `detected` (all) |

The `N/M detected` comment, score and colours are unchanged. Each ruled move
counts once: a red-cell move and a facilitator ruling are separate events and
no move produces both.

## For maintainers

```bash
cd backend
python -m app.attack_sync                      # fetch MITRE's bundle, rewrite the snapshot
python -m app.attack_sync --bundle FILE.json   # or reduce a bundle already downloaded
python -m app.attack_sync --check              # snapshot age + any hard-coded id that is not current
python -m app.attack_sync --check --max-age-days 180
```

The test suite fails if any technique id hard-coded in the product (inject
bank, adversary groups, CTEP library, environment library, seed, bundled
scenarios, UI examples) is revoked or unknown in the bundled snapshot, so
refresh the snapshot and fix what the test reports in the same change.
