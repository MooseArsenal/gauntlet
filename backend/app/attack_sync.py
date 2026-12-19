"""Maintainer tool: refresh the bundled ATT&CK snapshot.

    python -m app.attack_sync                  # fetch MITRE's live bundle
    python -m app.attack_sync --bundle FILE    # reduce a bundle already on disk
    python -m app.attack_sync --check          # report the snapshot's age and
                                               # any hard-coded id that is not current
    python -m app.attack_sync --check --max-age-days 180   # exit 1 if older

Run from ``backend/``. Writes ``app/data/attack_index.json``; commit the result.
The running app never calls this: it refreshes its own disk cache (see
``attack_index``).
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from . import attack_index


def _check(max_age_days: int | None) -> int:
    from .attack_content import hardcoded_ids  # lazy: imports the whole catalogue

    index = attack_index.load_bundled()
    age = datetime.now(timezone.utc) - attack_index._parse_time(index["fetched_at"])
    print(f"bundled snapshot: ATT&CK v{index['attack_version']}, "
          f"{len(index['techniques'])} techniques, fetched {index['fetched_at']} ({age.days} days ago)")
    bad = 0
    for tid, places in sorted(hardcoded_ids().items()):
        if not attack_index.is_enterprise(tid):
            continue  # ICS-matrix ids (T0nnn) are outside the Enterprise bundle
        row = index["techniques"].get(tid)
        state = "unknown" if row is None else "revoked" if row["revoked"] else \
            "deprecated" if row["deprecated"] else "ok"
        if state != "ok":
            bad += 1
            hint = f" -> {row['revoked_by']}" if row and row.get("revoked_by") else ""
            print(f"  [{state}] {tid}{hint}  ({', '.join(sorted(places))})")
    if bad:
        return 1
    if max_age_days is not None and age.days > max_age_days:
        print(f"snapshot is older than {max_age_days} days; run python -m app.attack_sync")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.attack_sync", description=__doc__.split("\n")[0])
    p.add_argument("--bundle", help="reduce this STIX bundle file instead of fetching")
    p.add_argument("--check", action="store_true", help="report on the bundled snapshot; write nothing")
    p.add_argument("--max-age-days", type=int, default=None)
    args = p.parse_args(argv)

    if args.check:
        return _check(args.max_age_days)
    try:
        if args.bundle:
            with open(args.bundle, "r", encoding="utf-8") as fh:
                bundle = json.load(fh)
        else:
            print(f"fetching {attack_index.BUNDLE_URL}", file=sys.stderr)
            bundle = attack_index.fetch_bundle()
        index = attack_index.reduce_bundle(bundle)
    except (attack_index.AttackSyncError, OSError, ValueError) as exc:
        print(f"attack_sync: {exc}", file=sys.stderr)
        return 1
    attack_index.write_json(attack_index.SNAPSHOT_PATH, index)
    print(f"wrote {attack_index.SNAPSHOT_PATH.name}: ATT&CK v{index['attack_version']}, "
          f"{len(index['techniques'])} techniques, {len(index['tactics'])} tactics")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
