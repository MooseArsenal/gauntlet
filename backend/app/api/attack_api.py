"""MITRE ATT&CK Navigator layer export endpoints (D1)."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from fastapi import HTTPException, Query

from .. import attack_index, attack_layer, audit, models
from ..database import get_db
from ..engine import technique
from ..security import get_current_user, require_staff, require_evaluator, scope_or_404

router = APIRouter(tags=["attack-navigator"])


def _json_attach(payload: dict, filename: str) -> Response:
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/attack/tactics")
def attack_tactics(user: models.User = Depends(get_current_user)):
    """ATT&CK tactics in matrix order plus the kill-chain phase order the
    console draws, from the live index. Read-only; public MITRE data."""
    return {
        "attack_version": attack_index.attack_version(),
        "fetched_at": attack_index.get_index()["fetched_at"],
        "tactics": attack_index.tactics(),
        "phases": attack_index.kill_chain_phases(),
    }


@router.get("/api/attack/techniques")
def attack_techniques(ids: str = Query(default="", max_length=4000),
                      user: models.User = Depends(get_current_user)):
    """Look up technique ids (comma-separated, at most 200): name, tactics and
    whether MITRE still uses the id. Malformed ids are a 422."""
    wanted = [technique.normalize(x) for x in ids.split(",") if x.strip()][:200]
    out = []
    for tid in dict.fromkeys(wanted):
        state = attack_index.status(tid)
        if state == "malformed":
            raise HTTPException(422, f"'{tid[:40]}' is not an ATT&CK technique id (expected Tnnnn or Tnnnn.nnn)")
        cur = attack_index.current_id(tid)
        out.append({"id": tid, "status": state, "name": attack_index.name(tid),
                    "tactics": attack_index.tactics_of(tid),
                    "current_id": cur if cur != tid else None})
    return {"attack_version": attack_index.attack_version(), "techniques": out}


@router.get("/api/scenarios/{scenario_id}/attack-layer.json")
def scenario_attack_layer(
    scenario_id: int,
    request: Request,
    user: models.User = Depends(require_staff),
    db: Session = Depends(get_db),
):
    """The scenario's ATT&CK technique spread as a Navigator layer."""
    scenario = scope_or_404(db.get(models.Scenario, scenario_id), user)
    audit.record(db, "attack.layer.export", request=request, user=user,
                 detail={"scenario_id": scenario.id, "kind": "scenario"})
    return _json_attach(attack_layer.scenario_layer(scenario),
                        f"attack-scenario-{scenario.id}.json")


@router.get("/api/sessions/{session_id}/attack-layer.json")
def session_attack_layer(
    session_id: int,
    request: Request,
    user: models.User = Depends(require_evaluator),
    db: Session = Depends(get_db),
):
    """The session's live detection coverage as a Navigator layer."""
    s = scope_or_404(db.get(models.Session, session_id), user)
    scenario = db.get(models.Scenario, s.scenario_id)
    audit.record(db, "attack.layer.export", request=request, user=user,
                 detail={"session_id": s.id, "kind": "session-detection"})
    return _json_attach(attack_layer.session_layer(s, scenario),
                        f"attack-session-{s.id}.json")
