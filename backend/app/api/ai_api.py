"""AI assist: after-action draft, adaptive red cell, answer grading, intake.

Every endpoint here is advisory. Each returns a draft or a suggestion for a
facilitator to read; the only writes are the stored AAR draft (inert JSON) and
``grade/confirm``, which records a score a facilitator typed or accepted.

Access: facilitators and admins generate; staff may read stored drafts.
Participants have no route here. Every object is resolved through
``scope_or_404`` against the caller's organisation before anything is read
from it, and prompts are built only from that object's own rows.

The deployment's model key belongs to the operator: ``llm.complete`` refuses
other tenants via ``instance.require_integrations`` unless
``GAUNTLET_SHARE_INTEGRATIONS`` is on. Endpoints with a deterministic
equivalent (red cell, grading) fall back to it and say so; the others
(AAR, intake) fail closed with the reason.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, config, instance, llm, models, schemas, ws
from ..ai import aar, grading, intake_ai, redcell
from ..authoring import assist
from ..database import get_db
from ..security import require_facilitator, require_staff, scope_or_404
from ..timeline import append_event
from .sessions import ACTIVE, _current_inject, require_status

router = APIRouter(prefix="/api/ai", tags=["ai-assist"])

WHAT = "AI assist"


# --------------------------------------------------------------------------- #
# request / response shapes (every free-text field is bounded; over-long input
# is a 422, never a silent cut)
# --------------------------------------------------------------------------- #
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ClaimIn(_Strict):
    text: str = Field(min_length=1, max_length=2000)
    event_ids: list[int] = Field(default_factory=list, max_length=aar.MAX_EVENT_IDS)


class RecommendationIn(ClaimIn):
    priority: Literal["low", "medium", "high"] = "medium"


class AarContentIn(_Strict):
    summary: list[ClaimIn] = Field(default_factory=list, max_length=30)
    went_well: list[ClaimIn] = Field(default_factory=list, max_length=30)
    gaps: list[ClaimIn] = Field(default_factory=list, max_length=30)
    recommendations: list[RecommendationIn] = Field(default_factory=list, max_length=30)


class AarEditIn(_Strict):
    content: AarContentIn


class RedCellIn(_Strict):
    brief: str = Field(default="", max_length=redcell.MAX_BRIEF_CHARS)
    visible_to: list[str] | None = Field(default=None, max_length=20)
    use_ai: bool = True


class GradeIn(_Strict):
    response_seq: int = Field(ge=1)
    use_ai: bool = True


class GradeConfirmIn(_Strict):
    response_seq: int = Field(ge=1)
    score: float = Field(ge=grading.SCORE_MIN, le=grading.SCORE_MAX)
    note: str = Field(default="", max_length=2000)
    source: Literal["manual", "ai", "deterministic"] = "manual"


class IntakeIn(_Strict):
    text: str = Field(max_length=intake_ai.MAX_TEXT_CHARS)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _session(db: Session, session_id: int, user: models.User) -> models.Session:
    return scope_or_404(db.get(models.Session, session_id), user)


def _scenario(db: Session, s: models.Session, user: models.User) -> models.Scenario:
    # A session's scenario is in the same organisation by construction; check
    # anyway, so a bad row can never pull another tenant's text into a prompt.
    return scope_or_404(db.get(models.Scenario, s.scenario_id), user)


def _draft_out(d: models.AiDraft) -> dict:
    return {"id": d.id, "session_id": d.session_id, "kind": d.kind, "status": d.status,
            "content": d.content, "model": d.model, "dropped_claims": d.dropped_claims,
            "ai_drafted": True, "label": aar.LABEL,
            "created_at": d.created_at, "updated_at": d.updated_at}


def _free_text_response(s: models.Session, seq: int) -> models.TimelineEvent:
    ev = next((e for e in s.events if e.seq == seq and e.kind == "response"), None)
    if ev is None:
        raise HTTPException(404, "no such response in this session")
    if not str((ev.payload or {}).get("text") or "").strip():
        raise HTTPException(409, "that response has no free-text answer to grade")
    return ev


def _inject(db: Session, s: models.Session, code: str | None) -> models.Inject:
    inject = db.execute(select(models.Inject).where(
        models.Inject.scenario_id == s.scenario_id, models.Inject.code == code)).scalar_one_or_none()
    if inject is None:
        raise HTTPException(404, "the inject this response answers no longer exists")
    return inject


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #
@router.get("/status")
def status(user: models.User = Depends(require_staff), db: Session = Depends(get_db)):
    """Whether AI assist can be used by the caller's organisation, and how much
    of today's quota is left. No secrets: the key is never reported."""
    permitted = instance.may_use_integrations(db, user)
    reason = ""
    if not llm.enabled():
        reason = str(llm.NotConfigured())
    elif config.AIRGAPPED:
        reason = str(llm.EgressDenied())
    elif not permitted:
        reason = str(llm.NotPermitted())
    return {"configured": llm.enabled(), "permitted": permitted, "airgapped": bool(config.AIRGAPPED),
            "available": llm.available(db, user), "reason": reason,
            "model": llm.model() if llm.available(db, user) else "",
            "usage": llm.usage_today(db, user.org_id)}


# --------------------------------------------------------------------------- #
# after-action report
# --------------------------------------------------------------------------- #
@router.post("/sessions/{session_id}/aar", status_code=201)
def draft_aar(session_id: int, request: Request,
              user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """Draft an AAR from this exercise's timeline and store it as a draft."""
    s = _session(db, session_id, user)
    scenario = _scenario(db, s, user)
    instance.require_integrations(db, user, WHAT)
    if not s.events:
        raise HTTPException(409, "this exercise has no timeline yet; start it first")
    try:
        content, dropped = aar.generate(db, user, s, scenario, request=request)
    except llm.LLMError as exc:
        raise llm.http_error(exc)
    draft = models.AiDraft(org_id=user.org_id, session_id=s.id, kind="aar", status="draft",
                           content=content, model=llm.model(), dropped_claims=dropped,
                           created_by=user.id)
    db.add(draft)
    db.flush()
    audit.record(db, "ai.aar.draft", request=request, user=user,
                 detail={"session_id": s.id, "draft_id": draft.id, "dropped_claims": dropped}, commit=False)
    db.commit()
    db.refresh(draft)
    return _draft_out(draft)


@router.get("/sessions/{session_id}/aar")
def list_aar(session_id: int, user: models.User = Depends(require_staff), db: Session = Depends(get_db)):
    """Stored AAR drafts for this exercise, newest first."""
    s = _session(db, session_id, user)
    rows = db.execute(
        select(models.AiDraft)
        .where(models.AiDraft.org_id == user.org_id, models.AiDraft.session_id == s.id,
               models.AiDraft.kind == "aar")
        .order_by(models.AiDraft.id.desc())
    ).scalars().all()
    return [_draft_out(d) for d in rows]


@router.patch("/aar/{draft_id}")
def edit_aar(draft_id: int, payload: AarEditIn, request: Request,
             user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """Save the facilitator's edits. Event ids, where given, must be real events
    of the draft's exercise; a human-written claim may cite none."""
    draft = scope_or_404(db.get(models.AiDraft, draft_id), user)
    s = _session(db, draft.session_id, user)
    valid = {e.seq for e in s.events}
    content = payload.content.model_dump()
    for section in aar.SECTIONS:
        for claim in content[section]:
            bad = [i for i in claim["event_ids"] if i not in valid]
            if bad:
                raise HTTPException(422, f"event id(s) {bad} are not events of this exercise")
            claim["event_ids"] = list(dict.fromkeys(claim["event_ids"]))
    draft.content = content
    draft.status = "edited"
    draft.updated_by = user.id
    audit.record(db, "ai.aar.edit", request=request, user=user,
                 detail={"session_id": s.id, "draft_id": draft.id}, commit=False)
    db.commit()
    db.refresh(draft)
    return _draft_out(draft)


@router.delete("/aar/{draft_id}", status_code=204)
def delete_aar(draft_id: int, request: Request,
               user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    draft = scope_or_404(db.get(models.AiDraft, draft_id), user)
    audit.record(db, "ai.aar.delete", request=request, user=user,
                 detail={"session_id": draft.session_id, "draft_id": draft.id}, commit=False)
    db.delete(draft)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- #
# adaptive red cell
# --------------------------------------------------------------------------- #
@router.post("/sessions/{session_id}/red-cell")
def propose_red_cell(session_id: int, payload: RedCellIn, request: Request,
                     user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """Propose the next red-cell inject. Nothing is saved or fired: to use it,
    the facilitator submits the (edited) inject to ``/propose/accept``."""
    s = _session(db, session_id, user)
    require_status(s, *ACTIVE)
    scenario = _scenario(db, s, user)
    env = scope_or_404(db.get(models.Environment, scenario.environment_id), user)
    current = _current_inject(db, s)
    try:
        assist.guard_brief(payload.brief)
        audience = redcell.resolve_audience(scenario, payload.visible_to, current)
        out = redcell.propose_next(db, user, s, scenario, env, current, audience,
                                   brief=payload.brief, use_ai=payload.use_ai, request=request)
    except (assist.GuardrailError, ValueError) as exc:
        raise HTTPException(422, str(exc))
    except llm.LLMError as exc:
        raise llm.http_error(exc)
    audit.record(db, "ai.red_cell.propose", request=request, user=user,
                 detail={"session_id": s.id, "generator": out["generator"], "audience": out["context"]["audience"]})
    return out


# --------------------------------------------------------------------------- #
# free-text answer grading
# --------------------------------------------------------------------------- #
@router.post("/sessions/{session_id}/grade")
def suggest_grade(session_id: int, payload: GradeIn, request: Request,
                  user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """Suggest a score for one free-text answer. Advisory: nothing is stored
    and no score changes until a facilitator confirms one."""
    s = _session(db, session_id, user)
    ev = _free_text_response(s, payload.response_seq)
    p = ev.payload or {}
    inject = _inject(db, s, p.get("inject_code"))
    try:
        out = grading.suggest(db, user, inject, str(p.get("text") or ""), use_ai=payload.use_ai, request=request)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    except llm.LLMError as exc:
        raise llm.http_error(exc)
    audit.record(db, "ai.grade.suggest", request=request, user=user,
                 detail={"session_id": s.id, "response_seq": ev.seq, "generator": out["generator"]})
    return {"response_seq": ev.seq, "inject_code": inject.code, "cell": p.get("cell"),
            "existing_score": p.get("score"), **out}


@router.post("/sessions/{session_id}/grade/confirm", response_model=schemas.TimelineEventOut, status_code=201)
def confirm_grade(session_id: int, payload: GradeConfirmIn, request: Request,
                  user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """The human step: record the score the facilitator settled on for a
    free-text answer, as a ``grade`` event on the signed timeline. An answer
    that already has a deterministic option score cannot be re-graded here."""
    s = _session(db, session_id, user)
    require_status(s, *ACTIVE)
    ev = _free_text_response(s, payload.response_seq)
    p = ev.payload or {}
    if p.get("score") is not None:
        raise HTTPException(409, "that answer was scored by the option chosen; it is not re-graded")
    grade = append_event(db, s.id, kind="grade", ref=str(p.get("inject_code") or ""), game_clock=ev.game_clock or "",
                         payload={"response_seq": ev.seq, "inject_code": p.get("inject_code"),
                                  "score": round(payload.score, 2), "source": payload.source,
                                  "note": payload.note, "graded_by": user.id})
    audit.record(db, "session.grade.confirm", request=request, user=user,
                 detail={"session_id": s.id, "response_seq": ev.seq, "source": payload.source}, commit=False)
    db.commit()
    db.refresh(grade)
    ws.manager.notify(s.id)
    return grade


# --------------------------------------------------------------------------- #
# environment intake
# --------------------------------------------------------------------------- #
@router.post("/environment/normalise")
def normalise_environment(payload: IntakeIn, request: Request,
                          user: models.User = Depends(require_facilitator), db: Session = Depends(get_db)):
    """Turn pasted free text into an environment draft for review. Nothing is
    saved: the facilitator edits it and posts it to ``/api/environments``."""
    instance.require_integrations(db, user, WHAT)
    try:
        out = intake_ai.draft_environment(db, user, payload.text, request=request)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except llm.LLMError as exc:
        raise llm.http_error(exc)
    env = out["environment"]
    audit.record(db, "ai.intake.draft", request=request, user=user,
                 detail={"assets": len(env["assets"]), "controls": len(env["controls"]),
                         "detections": len(env["detections"])})
    return out
