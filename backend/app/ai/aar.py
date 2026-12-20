"""AI-drafted after-action report.

The model is shown one exercise's timeline — every event tagged with its
sequence number — and asked for a structured AAR in which **each claim names
the events it rests on**. Citations cannot be combined with schema-constrained
output, so grounding is enforced here instead: a claim survives only if it
cites at least one event and every id it cites is a real event of *this*
exercise that was in the prompt. Anything else is dropped and counted.

People appear in the prompt as ``P1``, ``P2``… with their cell; names, e-mail
addresses and user ids never leave the database. Payload fields are taken from
a per-kind allow-list, so fields added to the timeline later (uploader
addresses, file names, authorisation details) are not sent by default.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from .. import llm, models

LABEL = "AI-drafted — review and edit before use. Not part of the signed exercise record."

MAX_TIMELINE_CHARS = 200_000
MAX_CLAIMS = 12            # per section
MAX_CLAIM_CHARS = 1200
MAX_EVENT_IDS = 20         # per claim

SECTIONS = ("summary", "went_well", "gaps", "recommendations")

# What each kind of timeline event contributes to the prompt. Anything not
# listed (actor/uploader e-mail addresses, file names, hashes, authorisation
# scope, user ids, display names) is never sent.
_FIELDS = {
    "inject_fired": ("title", "channel", "narrative", "objective_code", "expected_actions", "techniques"),
    "response": ("kind", "label", "text", "score", "latency_sec"),
    "decision": ("when", "label", "note", "goto"),
    "adjudication": ("description", "detected", "probability", "rationale"),
    "red_action": ("action", "detected", "probability", "rationale"),
    "live_inject": ("action", "technique", "target"),
    "observation": ("rating", "note"),
    "note": ("text",),
    "status": ("status",),
    "grade": ("response_seq", "score", "source"),
}

SYSTEM = """\
Task: draft an after-action report (AAR) for one completed or in-progress \
security exercise, for the facilitator to edit.

The user turn holds the exercise header and its timeline inside one data \
block. Each timeline line starts with an event id in square brackets, for \
example [E12]; the number is the id. Participants are pseudonymised as P1, \
P2, ... with their cell.

Write four sections, each a list of separate claims:
- summary: what happened, in order, in a few claims.
- went_well: things the team did effectively.
- gaps: shortfalls, delays, missed detections or unclear ownership.
- recommendations: concrete improvements, each with a priority.

Every claim must carry event_ids: the ids of the timeline events that claim \
is based on. Use only ids that appear in the timeline. A claim with no ids, \
or with an id that is not in the timeline, is discarded by the platform, so \
do not make claims you cannot tie to events. Recommendations cite the events \
that show the need for them.

Keep each claim to one or two sentences. Write in plain, neutral language. \
Do not grade or rank individual participants; describe the team's actions.
"""


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str
    event_ids: list[int]


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str
    priority: Literal["low", "medium", "high"]
    event_ids: list[int]


class AarDraft(BaseModel):
    """The structure the model must return."""
    model_config = ConfigDict(extra="forbid")
    summary: list[Claim]
    went_well: list[Claim]
    gaps: list[Claim]
    recommendations: list[Recommendation]


# --------------------------------------------------------------------------- #
# prompt
# --------------------------------------------------------------------------- #
def _value(v) -> str:
    if isinstance(v, (list, tuple)):
        return "; ".join(str(x) for x in v)
    return str(v)


def render_timeline(session: models.Session) -> tuple[str, set[int]]:
    """The timeline as prompt text, and the set of event ids it contains.

    Reads only ``session.events`` — the caller has already scoped ``session``
    to the user's organisation — so no other exercise can contribute a line."""
    pseudonyms: dict = {}
    lines, ids = [], set()
    for e in session.events:
        p = e.payload or {}
        parts = [f"[E{e.seq}]", e.game_clock or "-", e.kind]
        if e.ref:
            parts.append(f"ref={e.ref}")
        if e.kind == "response":
            who = pseudonyms.setdefault(p.get("user_id"), f"P{len(pseudonyms) + 1}")
            parts.append(f"by={who} ({p.get('cell') or 'unknown cell'})")
        for key in _FIELDS.get(e.kind, ()):
            if p.get(key) not in (None, "", [], {}):
                parts.append(f"{key}={_value(p[key])}")
        lines.append(" | ".join(parts))
        ids.add(e.seq)
    return "\n".join(lines), ids


def build_prompt(session: models.Session, scenario: models.Scenario) -> tuple[str, set[int]]:
    timeline, ids = render_timeline(session)
    header = "\n".join([
        f"Exercise: {session.name}",
        f"Scenario: {scenario.name}",
        f"Exercise type: {scenario.exercise_type}",
        f"Threat actor: {scenario.threat_actor}",
        f"Status: {session.status}",
        "Objectives: " + "; ".join(f"{o.code} {o.title}" for o in scenario.objectives),
    ])
    body = header + "\n\nTimeline:\n" + timeline
    llm.check_size("This exercise's timeline", body, MAX_TIMELINE_CHARS)
    return ("Draft the after-action report for the exercise below.\n"
            + llm.data_block("exercise_record", body)), ids


# --------------------------------------------------------------------------- #
# validation of what came back
# --------------------------------------------------------------------------- #
def _clean_ids(raw, valid: set[int]) -> list[int] | None:
    """The claim's ids if they are all real events of this exercise, else None."""
    out = []
    for v in list(raw or [])[:MAX_EVENT_IDS + 1]:
        if isinstance(v, bool) or not isinstance(v, int) or v not in valid:
            return None
        if v not in out:
            out.append(v)
    if not out or len(out) > MAX_EVENT_IDS:
        return None
    return out


def ground(draft: AarDraft, valid: set[int]) -> tuple[dict, int]:
    """Keep only claims whose every cited id is a real event of this exercise.

    Returns ``(content, dropped)``. Text is bounded here too: the model's
    lengths are not trusted any more than its ids are."""
    content, dropped = {}, 0
    for section in SECTIONS:
        kept = []
        for claim in getattr(draft, section):
            ids = _clean_ids(claim.event_ids, valid)
            text = (claim.text or "").strip()
            if ids is None or not text or len(kept) >= MAX_CLAIMS:
                dropped += 1
                continue
            item = {"text": text[:MAX_CLAIM_CHARS], "event_ids": ids}
            if section == "recommendations":
                item["priority"] = claim.priority if claim.priority in ("low", "medium", "high") else "medium"
            kept.append(item)
        content[section] = kept
    return content, dropped


def generate(db, user, session: models.Session, scenario: models.Scenario, request=None) -> tuple[dict, int]:
    """Draft and ground an AAR. Raises :class:`app.llm.LLMError` on failure."""
    prompt, valid = build_prompt(session, scenario)
    draft = llm.complete(db, user, feature="aar", system=SYSTEM, content=prompt,
                         schema=AarDraft, max_tokens=16000, request=request)
    content, dropped = ground(draft, valid)
    if not any(content[s] for s in SECTIONS):
        raise llm.BadOutput("The AI draft cited no real events of this exercise; nothing was saved.")
    return content, dropped
