"""Environment intake from free text.

A facilitator pastes a description of the organisation's estate — tools,
network, what matters most — and gets back a draft in the same shape
``POST /api/environments`` accepts, to review and edit before saving. Nothing
is saved here.

The pasted text is untrusted and may be sensitive, so before anything is sent:
text that looks like it carries a credential is refused outright, and e-mail
addresses are replaced with a placeholder (in :func:`app.llm.data_block`).
People are not extracted at all — the ``personnel`` section stays empty.

What comes back is rebuilt field by field: enums and identifier shapes are
enforced, ATT&CK ids that are not well-formed are dropped, references to
assets that are not in the draft are dropped, and the numeric detection
parameters (efficacy, latency) are the product's defaults rather than numbers
a model made up.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .. import llm
from ..engine import technique

MIN_TEXT_CHARS = 20
MAX_TEXT_CHARS = 20000
MAX_ASSETS = 200
MAX_CONTROLS = 100
MAX_NAME = 200

DEFAULT_CONTROL = {"efficacy": 0.6, "latency_min": 15}
DEFAULT_DETECTION = {"efficacy": 0.5, "latency_min": 20}

NOTICE = ("AI-drafted from your text — review every line before saving. Efficacy and latency "
          "are product defaults, not measurements; people were not extracted.")

# Refuse rather than forward anything that looks like a live secret.
_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"),
    # "password: Hunter2-Hunter2" — a labelled value containing a digit. Prose
    # such as "password: rotated quarterly" is not a credential and passes.
    re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_\- ]?key|token|bearer)\b\s*[:=]\s*(?=\S*\d)\S{6,}"),
]

SYSTEM = """\
Task: turn a pasted free-text description of an organisation's IT environment \
into structured data for a security exercise platform. The facilitator will \
review and correct it before saving.

The user turn has one data block, "environment_description". Extract only \
what it states; leave lists empty rather than guessing.

- name: a short name for the environment. sector: the industry, if stated.
- description: two or three neutral sentences summarising the estate.
- assets: systems, hosts, applications and services. code is a short \
upper-case identifier you derive from the name (letters, digits, hyphens, for \
example FIN-APP-01). zone is where it sits. criticality reflects how the text \
describes its importance; use medium when it does not say.
- controls: preventive or responsive security tools (EDR, e-mail filtering, \
MFA, backups, firewalls). covers lists MITRE ATT&CK technique ids only when \
the text names them or the tool's purpose makes them unambiguous; otherwise \
leave it empty. assets lists the asset codes it protects, or "*" for all.
- detections: monitoring and alerting sources (SIEM rules, logging, NDR), \
same fields.
- crown_jewels: codes of the assets the text identifies as most critical.

Do not extract people, names, e-mail addresses, phone numbers, IP addresses \
of individuals, passwords, keys or tokens, even if present.
"""


class AssetDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str
    name: str
    zone: Literal["user", "perimeter", "app", "core", "cloud", "ot", "other"]
    criticality: Literal["low", "medium", "high", "critical"]


class ControlDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    type: Literal["edr", "email", "identity", "network", "resilience", "cloud", "siem", "log", "ndr", "other"]
    covers: list[str]
    assets: list[str]


class EnvironmentDraft(BaseModel):
    """The structure the model must return."""
    model_config = ConfigDict(extra="forbid")
    name: str
    sector: str
    description: str
    assets: list[AssetDraft]
    controls: list[ControlDraft]
    detections: list[ControlDraft]
    crown_jewels: list[str]


_CODE = re.compile(r"[^A-Z0-9]+")


def check_text(text: str) -> None:
    """Size and content gates on the pasted text. Raises ``ValueError`` (shown
    to the user) or :class:`app.llm.InputTooLarge`."""
    llm.check_size("The description", text, MAX_TEXT_CHARS)
    if len(text.strip()) < MIN_TEXT_CHARS:
        raise ValueError(f"describe the environment in at least {MIN_TEXT_CHARS} characters")
    if any(p.search(text) for p in _SECRETS):
        raise ValueError("this text looks like it contains a password, key or token — "
                         "remove credentials before using AI intake; nothing was sent")


def _code(raw: str) -> str:
    return _CODE.sub("-", str(raw or "").upper()).strip("-")[:40]


def _controls(items, codes: set[str], defaults: dict) -> list[dict]:
    out = []
    for c in list(items)[:MAX_CONTROLS]:
        name = str(c.name or "").strip()[:MAX_NAME]
        if not name:
            continue
        covers = []
        for t in list(c.covers)[:40]:
            t = technique.normalize(t)
            if (t == "*" or technique.is_valid(t)) and t not in covers:
                covers.append(t)
        assets = []
        for a in list(c.assets)[:MAX_ASSETS]:
            a = "*" if str(a).strip() == "*" else _code(a)
            if (a == "*" or a in codes) and a not in assets:
                assets.append(a)  # only assets that exist in this draft
        out.append({"name": name, "type": c.type, "covers": covers, "assets": assets or ["*"], **defaults})
    return out


def normalise(draft: EnvironmentDraft) -> dict:
    """Rebuild the model's reply as an ``EnvironmentCreate``-shaped dict."""
    assets, codes = [], set()
    for a in list(draft.assets)[:MAX_ASSETS]:
        code, name = _code(a.code), str(a.name or "").strip()[:MAX_NAME]
        if not code or not name or code in codes:
            continue
        codes.add(code)
        assets.append({"code": code, "name": name, "zone": a.zone, "criticality": a.criticality})
    jewels = []
    for j in list(draft.crown_jewels)[:MAX_ASSETS]:
        j = _code(j)
        if j in codes and j not in jewels:
            jewels.append(j)
    return {
        "name": (str(draft.name or "").strip() or "Imported environment")[:MAX_NAME],
        "sector": str(draft.sector or "").strip()[:120],
        "description": str(draft.description or "").strip()[:4000],
        "box_type": "grey",
        "assets": assets,
        "controls": _controls(draft.controls, codes, DEFAULT_CONTROL),
        "detections": _controls(draft.detections, codes, DEFAULT_DETECTION),
        "playbooks": [], "policies": [], "personnel": [], "deception_assets": [],
        "crown_jewels": jewels,
        "visibility": {},
    }


def draft_environment(db, user, text: str, request=None) -> dict:
    """Normalise pasted text into an environment draft. Not saved.

    Raises ``ValueError`` for text that fails the gates and
    :class:`app.llm.LLMError` when the model cannot be used — there is no
    offline equivalent for free text (use the CSV/JSON import instead)."""
    check_text(text)
    out = llm.complete(db, user, feature="intake", system=SYSTEM,
                       content="Structure this environment description.\n"
                               + llm.data_block("environment_description", text),
                       schema=EnvironmentDraft, max_tokens=16000, request=request)
    return {"environment": normalise(out), "generator": llm.provider(), "ai_drafted": True,
            "notice": NOTICE, "emails_redacted": llm.count_emails(text)}
