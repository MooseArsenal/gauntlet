"""Adaptive red cell: propose the adversary's next move from what blue did.

A *proposal*. The facilitator reads it, edits it and — if they want it — adds
it through the existing ``/propose/accept`` endpoint. Nothing here writes to
the scenario or fires an inject.

**Fog of war.** A proposed inject is written for an audience (``visible_to``),
and whatever the model is shown can surface in what it writes. So the prompt
is built from the audience's point of view: an event is included only if
*every* non-control cell in the audience may already see it under
:func:`app.engine.visibility.filter_timeline` — the injects delivered to that
cell and that cell's own answers. Never included, for any audience: option
scores and proctor notes, the decision spec, branches and unfired injects,
adjudication rulings and their reasoning, evaluator observations, facilitator
notes, the scenario's master narrative, and — unless the audience is that one
cell — another cell's answers. Environment detail is limited the same way,
through :func:`app.engine.visibility.filter_environment`.

Participants appear by cell only; names, e-mail addresses and user ids are
never sent.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from .. import llm, membership, models, propose
from ..engine import technique, visibility

CHANNELS = ("briefing", "email", "phone", "ticket", "siem_alert", "edr_alert", "intel", "app")

MAX_BRIEF_CHARS = 4000
MAX_CONTEXT_CHARS = 60_000
RECENT_EVENTS = 60      # the window of visible events the model is shown
MAX_ASSETS = 80

SYSTEM = """\
Task: you are the red cell's planner in a defensive tabletop exercise. From \
the scenes delivered so far and the defending team's answers, propose ONE \
next inject: the adversary's next move as the named audience would observe \
it. The facilitator decides whether it is used.

The user turn has data blocks: "exercise" (threat actor, the kill-chain phase \
to write for, the audience), "environment" (assets the audience knows about), \
"so_far" (scenes and answers, oldest first) and "facilitator_brief" (an \
optional steer on what to write about).

Adapt to what the defenders did: if they contained something, the adversary \
shifts; if they left a gap, the adversary uses it. Stay consistent with the \
scenes so far and use only assets listed in the environment block.

Fields: title; channel (how the event reaches the audience); narrative (what \
the audience observes — symptoms, alerts, messages — not the adversary's \
method in operational detail); expected_actions (up to 6 defensive actions a \
strong team would take); attack_techniques (MITRE ATT&CK ids such as \
T1021.002 for the behaviour depicted); rationale (two sentences for the \
facilitator on why this move follows from the defenders' actions).

Write only what the audience could plausibly observe. Do not reveal \
adversary intent, future plot, or anything the so_far block does not support.
"""


class RedInject(BaseModel):
    """The structure the model must return."""
    model_config = ConfigDict(extra="forbid")
    title: str
    channel: Literal["briefing", "email", "phone", "ticket", "siem_alert", "edr_alert", "intel", "app"]
    narrative: str
    expected_actions: list[str]
    attack_techniques: list[str]
    rationale: str


def resolve_audience(scenario: models.Scenario, requested: list[str] | None, current) -> list[str]:
    """The cells the proposal is written for; each must exist in the scenario."""
    audience = list(requested or getattr(current, "visible_to", None) or ["blue_cell", "white_cell"])
    known = set(membership.scenario_cell_keys(scenario)) | {"white_cell", "control"}
    unknown = [c for c in audience if c not in known]
    if unknown:
        raise ValueError(f"unknown cell(s) {unknown}; choose from {sorted(known)}")
    return list(dict.fromkeys(audience))


def _participant_cells(scenario: models.Scenario, audience: list[str]) -> list[str]:
    return [c for c in audience if not visibility.is_control_cell(scenario, c)]


def visible_events(session: models.Session, scenario: models.Scenario, audience: list[str]) -> list:
    """Timeline events every non-control audience cell is already allowed to
    see. With a control-only audience, everything the control cell sees — still
    rendered through :func:`_render`, which strips the proctor's machinery."""
    events = list(session.events)
    for cell in _participant_cells(scenario, audience):
        allowed = {e.seq for e in visibility.filter_timeline(events, scenario, cell)}
        events = [e for e in events if e.seq in allowed]
    return [e for e in events if e.kind in ("inject_fired", "response")]


def _render(e) -> str:
    p = e.payload or {}
    if e.kind == "inject_fired":
        return f"[scene {e.ref}] {p.get('title', '')} ({p.get('channel', '')}): {p.get('narrative', '')}"
    # A response: the cell, what it chose and what it wrote. Not the score, not
    # who wrote it.
    said = "; ".join(x for x in (
        f"chose \"{p.get('label')}\"" if p.get("label") else "",
        f"wrote: {p.get('text')}" if p.get("text") else "") if x)
    return f"[answer to {p.get('inject_code') or e.ref} from {p.get('cell') or 'a cell'}] {said}"


def visible_assets(env: models.Environment, scenario: models.Scenario, audience: list[str]) -> list[dict]:
    """Assets every non-control audience cell may see (all of them for a
    control-only audience)."""
    cells = _participant_cells(scenario, audience)
    if not cells:
        return list(env.assets or [])
    for cell in cells:
        if not visibility.filter_environment(env, scenario, cell)["assets"]:
            return []  # the section is redacted for at least one audience cell
    return list(env.assets or [])


def build_prompt(session, scenario, env, current, audience: list[str], brief: str) -> tuple[str, dict]:
    llm.check_size("The brief", brief, MAX_BRIEF_CHARS)
    seen = visible_events(session, scenario, audience)
    window = seen[-RECENT_EVENTS:]
    phase = propose.next_phase(propose.phase_of(current) if current else "")
    assets = visible_assets(env, scenario, audience)
    if len(assets) > MAX_ASSETS:
        raise llm.InputTooLarge(f"This environment has more than {MAX_ASSETS} assets visible to the "
                                "audience; narrow the audience or trim the environment to use AI assist")
    exercise = "\n".join([
        f"Threat actor: {scenario.threat_actor or 'unspecified'}",
        f"Exercise type: {scenario.exercise_type}",
        f"Write for kill-chain phase: {phase}",
        f"Audience cells: {', '.join(audience)}",
    ])
    environment = "\n".join(
        f"{a.get('code', '')}: {a.get('name', '')} ({a.get('zone') or a.get('type') or 'asset'})"
        for a in assets if isinstance(a, dict)) or "(no asset detail is visible to this audience)"
    so_far = "\n".join(_render(e) for e in window) or "(nothing has been delivered to this audience yet)"
    prompt = "\n".join([
        "Propose the next red-cell inject for this exercise.",
        llm.data_block("exercise", exercise),
        llm.data_block("environment", environment),
        llm.data_block("so_far", so_far),
        llm.data_block("facilitator_brief", brief or "(none)"),
    ])
    llm.check_size("The exercise context", prompt, MAX_CONTEXT_CHARS)
    meta = {"phase": phase, "audience": audience, "events_used": len(window),
            "events_visible": len(seen), "assets_used": len(assets)}
    return prompt, meta


def _next_code(scenario: models.Scenario) -> str:
    codes = {i.code for i in scenario.injects}
    n = 1
    while f"INJ-P{n:02d}" in codes:
        n += 1
    return f"INJ-P{n:02d}"


def normalise(out: RedInject, scenario: models.Scenario, audience: list[str]) -> dict:
    """Bound the model's reply and fit it to the inject shape ``/propose/accept`` takes."""
    techniques = []
    for t in list(out.attack_techniques)[:20]:
        t = technique.normalize(t)
        if technique.is_valid(t) and t not in techniques:
            techniques.append(t)  # malformed ids are dropped, not passed on
    return {
        "code": _next_code(scenario),
        "title": (str(out.title or "").strip() or "Proposed red-cell move")[:240],
        "channel": out.channel if out.channel in CHANNELS else "briefing",
        "narrative": str(out.narrative or "").strip()[:8000],
        "expected_actions": [str(a).strip()[:300] for a in out.expected_actions if str(a).strip()][:6],
        "attack_techniques": techniques[:8],
        "target_asset": "",
        "visible_to": list(audience),
        "clock": "",
        "generator": llm.provider(),
    }


def propose_next(db, user, session, scenario, env, current, audience: list[str], brief: str = "",
                 use_ai: bool = True, request=None) -> dict:
    """A proposed next red-cell inject for the facilitator to review.

    From the model when it is available; otherwise the deterministic template
    proposal (:func:`app.propose.draft`), with a notice saying why."""
    prompt, meta = build_prompt(session, scenario, env, current, audience, brief)
    notice = ""
    if use_ai:
        try:
            out = llm.complete(db, user, feature="red_cell", system=SYSTEM, content=prompt,
                               schema=RedInject, max_tokens=6000, request=request)
            inject = normalise(out, scenario, audience)
            if inject["narrative"]:
                return {"inject": inject, "generator": inject["generator"], "context": meta,
                        "rationale": str(out.rationale or "").strip()[:1000], "notice": "",
                        "ai_drafted": True, "requires_approval": True}
            notice = "The model returned an empty scene. Showing the template proposal instead."
        except llm.InputTooLarge:
            raise
        except llm.LLMError as exc:
            notice = f"{exc} Showing the template proposal instead."
    fallback = propose.draft(db, session, scenario, env, current, brief=brief, allow_llm=False)
    inject = dict(fallback["inject"])
    inject["visible_to"] = list(audience)
    inject["generator"] = "template"
    return {"inject": inject, "generator": "template", "context": meta, "rationale": "",
            "notice": notice, "ai_drafted": False, "requires_approval": True}
