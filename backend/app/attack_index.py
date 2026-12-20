"""MITRE ATT&CK technique index: one live source for names, tactics and currency.

Technique ids used to be scattered through the authoring content against a
literal "v15". This module is the single place that knows what a technique is
called, which tactics it sits under and whether MITRE has since revoked it.

Three layers, best first:

1. a disk cache next to the app's data, refreshed from MITRE's Enterprise STIX
   bundle in a background thread at start-up when it is older than 24 hours;
2. the snapshot bundled in the repository (``app/data/attack_index.json``),
   used until the first successful sync and whenever the network is away;
3. nothing else: an id neither layer knows is "unknown", never guessed.

Start-up never waits on the network. ``GAUNTLET_ATTACK_OFFLINE=1`` or
air-gapped mode (``GAUNTLET_AIRGAPPED=1``) disables fetching altogether.

The compact index shape is shared across the MooseArsenal suite::

    {attack_version, fetched_at,
     techniques: {ID: {name, tactics: [shortname...], deprecated, revoked, revoked_by}},
     tactics: [{id, shortname, name}]}

Maintainers refresh the bundled snapshot with ``python -m app.attack_sync``.
"""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import config, egress

log = logging.getLogger("gauntlet.attack")

BUNDLE_HOST = "raw.githubusercontent.com"
BUNDLE_URL = (f"https://{BUNDLE_HOST}/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
MAX_BUNDLE_BYTES = 120 * 1024 * 1024
FETCH_TIMEOUT_SEC = 60.0
MAX_AGE = timedelta(hours=24)

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "attack_index.json"
CACHE_NAME = "attack-index.cache.json"

_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
_SHORTNAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,60}$")

_lock = threading.Lock()
_index: dict | None = None
_refresh_thread: threading.Thread | None = None


class AttackSyncError(RuntimeError):
    """The live bundle could not be fetched or did not look like ATT&CK."""


# --------------------------------------------------------------------------- #
# configuration (read at call time so tests and late env changes are honoured)
# --------------------------------------------------------------------------- #
def offline() -> bool:
    """True when fetching is disabled: the explicit switch or air-gapped mode."""
    flag = os.environ.get("GAUNTLET_ATTACK_OFFLINE", "0")
    return flag not in ("0", "false", "False", "") or bool(config.AIRGAPPED)


def cache_path() -> Path:
    return Path(config.DATA_DIR) / CACHE_NAME


# --------------------------------------------------------------------------- #
# STIX bundle -> compact index
# --------------------------------------------------------------------------- #
def _attack_id(obj: dict) -> str:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return ""


def reduce_bundle(bundle: dict, fetched_at: str | None = None) -> dict:
    """Reduce an Enterprise STIX bundle to the compact suite index."""
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise AttackSyncError("not a STIX bundle (no objects list)")

    version = ""
    by_stix: dict[str, str] = {}       # stix id -> ATT&CK id (techniques only)
    techniques: dict[str, dict] = {}
    tactic_objs: dict[str, dict] = {}  # stix id -> tactic row
    tactic_order: list[str] = []
    revoked_by_stix: dict[str, str] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            version = str(obj.get("x_mitre_version") or version)
        elif kind == "x-mitre-matrix":
            tactic_order = [str(r) for r in (obj.get("tactic_refs") or [])]
        elif kind == "x-mitre-tactic":
            tid, short = _attack_id(obj), str(obj.get("x_mitre_shortname") or "")
            if _TACTIC_ID_RE.match(tid) and _SHORTNAME_RE.match(short):
                tactic_objs[str(obj.get("id"))] = {
                    "id": tid, "shortname": short, "name": str(obj.get("name") or short)[:120]}
        elif kind == "attack-pattern":
            aid = _attack_id(obj)
            if not _ID_RE.match(aid):
                continue
            by_stix[str(obj.get("id"))] = aid
            tactics = [str(p.get("phase_name")) for p in (obj.get("kill_chain_phases") or [])
                       if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"
                       and _SHORTNAME_RE.match(str(p.get("phase_name") or ""))]
            techniques[aid] = {
                "name": str(obj.get("name") or aid)[:200],
                "tactics": tactics,
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                "revoked": bool(obj.get("revoked", False)),
                "revoked_by": None,
            }
        elif kind == "relationship" and obj.get("relationship_type") == "revoked-by":
            revoked_by_stix[str(obj.get("source_ref"))] = str(obj.get("target_ref"))

    for src, dst in revoked_by_stix.items():
        a, b = by_stix.get(src), by_stix.get(dst)
        if a and b and techniques[a]["revoked"]:
            techniques[a]["revoked_by"] = b

    ordered = [tactic_objs[r] for r in tactic_order if r in tactic_objs]
    ordered += [t for r, t in sorted(tactic_objs.items()) if r not in tactic_order]

    index = {
        "attack_version": version,
        "fetched_at": fetched_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "techniques": dict(sorted(techniques.items())),
        "tactics": ordered,
    }
    _check(index)
    return index


def _check(index: dict) -> None:
    """Refuse an index that is not plausibly ATT&CK (a truncated download, an
    error page that parsed as JSON, a tampered cache file)."""
    if not isinstance(index, dict):
        raise AttackSyncError("index is not an object")
    techs, tactics = index.get("techniques"), index.get("tactics")
    if not isinstance(techs, dict) or len(techs) < 300:
        raise AttackSyncError("index has too few techniques to be Enterprise ATT&CK")
    if not isinstance(tactics, list) or len(tactics) < 10:
        raise AttackSyncError("index has too few tactics to be Enterprise ATT&CK")
    if not isinstance(index.get("attack_version"), str) or not index["attack_version"]:
        raise AttackSyncError("index has no ATT&CK version")
    if not isinstance(index.get("fetched_at"), str):
        raise AttackSyncError("index has no fetch time")
    for tid, row in techs.items():
        if not _ID_RE.match(str(tid)) or not isinstance(row, dict):
            raise AttackSyncError("index has a malformed technique entry")
        if not isinstance(row.get("name"), str) or not isinstance(row.get("tactics"), list):
            raise AttackSyncError("index has a malformed technique entry")
        rb = row.get("revoked_by")
        if rb is not None and not _ID_RE.match(str(rb)):
            raise AttackSyncError("index has a malformed revoked_by")
    for t in tactics:
        if not isinstance(t, dict) or not _SHORTNAME_RE.match(str(t.get("shortname") or "")):
            raise AttackSyncError("index has a malformed tactic entry")


# --------------------------------------------------------------------------- #
# network: the one place this product talks to MITRE
# --------------------------------------------------------------------------- #
def fetch_bundle(url: str = BUNDLE_URL, *, timeout: float = FETCH_TIMEOUT_SEC,
                 max_bytes: int = MAX_BUNDLE_BYTES) -> dict:
    """Download the Enterprise bundle. HTTPS only, that one host only, no
    redirects, bounded in time and size. Refused when offline or air-gapped."""
    if offline():
        egress.guard("ATT&CK sync")  # air-gapped: the usual fail-closed error
        raise AttackSyncError("ATT&CK sync is disabled (GAUNTLET_ATTACK_OFFLINE)")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != BUNDLE_HOST or parts.port not in (None, 443) \
            or parts.username or parts.password:
        raise AttackSyncError("ATT&CK sync only fetches https://" + BUNDLE_HOST)
    import httpx  # lazy: importing this module never touches the network stack

    buf = bytearray()
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            with client.stream("GET", url, headers={"Accept": "application/json",
                                                    "User-Agent": "gauntlet-attack-sync"}) as resp:
                if resp.status_code != 200:  # includes every redirect
                    raise AttackSyncError(f"ATT&CK bundle fetch returned HTTP {resp.status_code}")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise AttackSyncError("ATT&CK bundle is larger than the size cap")
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise AttackSyncError("ATT&CK bundle is larger than the size cap")
    except httpx.HTTPError as exc:
        raise AttackSyncError(f"ATT&CK bundle fetch failed: {type(exc).__name__}") from None
    try:
        return json.loads(bytes(buf).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AttackSyncError("ATT&CK bundle is not valid JSON") from None


# --------------------------------------------------------------------------- #
# load / cache / refresh
# --------------------------------------------------------------------------- #
def _read(path: Path) -> dict | None:
    try:
        if path.stat().st_size > 16 * 1024 * 1024:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        _check(data)
        return data
    except (OSError, ValueError, AttackSyncError):
        return None


def _parse_time(value: str) -> datetime:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return datetime.fromtimestamp(0, timezone.utc)


def load_bundled() -> dict:
    data = _read(SNAPSHOT_PATH)
    if data is None:
        raise AttackSyncError(f"bundled ATT&CK snapshot is missing or invalid: {SNAPSHOT_PATH.name}")
    return data


def _load() -> dict:
    bundled = load_bundled()
    cached = _read(cache_path())
    if cached and _parse_time(cached["fetched_at"]) >= _parse_time(bundled["fetched_at"]):
        return cached
    return bundled


def get_index() -> dict:
    global _index
    with _lock:
        if _index is None:
            _index = _load()
        return _index


def reset() -> None:
    """Forget the in-memory index (tests; after a manual cache change)."""
    global _index
    with _lock:
        _index = None


def write_json(path: Path, index: dict) -> None:
    """Atomic write so a crash mid-refresh never leaves a half-written file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(index, fh, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def stale(index: dict | None = None, now: datetime | None = None) -> bool:
    index = index or get_index()
    return (now or datetime.now(timezone.utc)) - _parse_time(index["fetched_at"]) > MAX_AGE


def refresh() -> bool:
    """Fetch, reduce, cache and adopt the live index. Returns True on success;
    never raises (the bundled snapshot or the previous cache stays in use)."""
    global _index
    try:
        index = reduce_bundle(fetch_bundle())
    except (AttackSyncError, egress.EgressBlocked) as exc:
        log.warning("ATT&CK refresh skipped: %s", exc)
        return False
    except Exception as exc:  # noqa: BLE001 - a refresh must never take the app down
        log.warning("ATT&CK refresh failed: %s", type(exc).__name__)
        return False
    try:
        write_json(cache_path(), index)
    except OSError as exc:
        log.warning("ATT&CK index not cached (%s); using it in memory only", type(exc).__name__)
    with _lock:
        _index = index
    log.info("ATT&CK index refreshed: v%s, %d techniques", index["attack_version"], len(index["techniques"]))
    return True


def refresh_in_background() -> threading.Thread | None:
    """Start-up hook: refresh in a daemon thread when the index is older than
    24 hours. Returns immediately; returns None when nothing was started."""
    global _refresh_thread
    if offline():
        return None
    try:
        if not stale():
            return None
    except AttackSyncError as exc:
        log.warning("%s", exc)
        return None
    if _refresh_thread is not None and _refresh_thread.is_alive():
        return _refresh_thread
    _refresh_thread = threading.Thread(target=refresh, name="attack-index-refresh", daemon=True)
    _refresh_thread.start()
    return _refresh_thread


# --------------------------------------------------------------------------- #
# lookups
# --------------------------------------------------------------------------- #
def _norm(tid: str) -> str:
    return str(tid or "").strip().upper()


def is_well_formed(tid: str) -> bool:
    return bool(_ID_RE.match(_norm(tid)))


def is_enterprise(tid: str) -> bool:
    """Enterprise ids start at T1001; T0nnn belongs to the ICS matrix, which
    this index (the Enterprise bundle) does not cover."""
    t = _norm(tid)
    return bool(_ID_RE.match(t)) and int(t[1:5]) >= 1000


def attack_version() -> str:
    return get_index()["attack_version"]


def navigator_attack_version() -> str:
    """Navigator layers carry the major ATT&CK version ("19", not "19.1")."""
    return attack_version().split(".")[0]


def technique(tid: str) -> dict | None:
    return get_index()["techniques"].get(_norm(tid))


def status(tid: str) -> str:
    """``ok`` | ``deprecated`` | ``revoked`` | ``unknown`` | ``malformed``."""
    if not is_well_formed(tid):
        return "malformed"
    row = technique(tid)
    if row is None:
        return "unknown"
    if row["revoked"]:
        return "revoked"
    return "deprecated" if row["deprecated"] else "ok"


def current_id(tid: str) -> str:
    """Follow ``revoked_by`` to the id MITRE uses today (bounded, loop-safe)."""
    cur, seen = _norm(tid), set()
    while cur not in seen:
        seen.add(cur)
        row = technique(cur)
        if not row or not row["revoked"] or not row.get("revoked_by"):
            break
        cur = row["revoked_by"]
    return cur


def name(tid: str) -> str:
    row = technique(tid)
    return row["name"] if row else ""


def tactics_of(tid: str) -> list[str]:
    """Tactic shortnames for a technique; a sub-technique unknown to the index
    falls back to its parent's."""
    row = technique(tid) or technique(_norm(tid).split(".")[0])
    return list(row["tactics"]) if row else []


def tactics() -> list[dict]:
    """Tactics in matrix order: ``[{id, shortname, name}]``."""
    return [dict(t) for t in get_index()["tactics"]]


def tactic_name(shortname: str) -> str:
    for t in get_index()["tactics"]:
        if t["shortname"] == shortname:
            return t["name"]
    return ""


def kill_chain_phases() -> list[str]:
    """Tactic shortnames in matrix order, as the product's kill-chain phases.
    Resource development happens off the defender's estate, so it is not a
    scene the exercise can stage and is left out."""
    return [t["shortname"] for t in get_index()["tactics"] if t["shortname"] != "resource-development"]


def primary_tactic(tid: str) -> str:
    """The technique's earliest tactic in matrix order (shortname), following a
    revoked id to its replacement. Empty when the index does not know it."""
    mine = set(tactics_of(current_id(tid)))
    for t in get_index()["tactics"]:
        if t["shortname"] in mine:
            return t["shortname"]
    return ""


def warnings_for(ids) -> list[str]:
    """Human-readable notes for well-formed ids that are not current. Malformed
    ids are the caller's to reject; this never raises."""
    out = []
    for raw in ids or []:
        tid = _norm(raw)
        if not is_enterprise(tid):
            continue  # ICS (T0nnn) and ATLAS ids live in other matrices
        st = status(tid)
        if st == "unknown":
            out.append(f"{tid} is not in the ATT&CK v{attack_version()} index "
                       "(new, mistyped, or the index is behind)")
        elif st == "revoked":
            new = current_id(tid)
            out.append(f"{tid} was revoked by MITRE" + (f"; use {new}" if new != tid else ""))
        elif st == "deprecated":
            out.append(f"{tid} is deprecated in ATT&CK v{attack_version()}")
    return out
