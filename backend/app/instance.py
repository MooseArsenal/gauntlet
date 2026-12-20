"""Instance-level trust: who operates this deployment.

Tenants (organisations) are isolated from each other, but some resources belong
to the *deployment*, not to a tenant: the licence, the outbound mail/chat
senders, the LLM key, the tracker credentials and any real cyber-range adapter.
A tenant admin must not be able to use or change those just because they are an
admin of their own organisation — on an instance where strangers can register,
"org admin" means "anyone".

The operator's organisation is the one named in ``GAUNTLET_OPERATOR_ORGS``
(comma-separated ids or slugs) or, when that is unset, the first organisation
created on the instance. A single-tenant deployment therefore behaves exactly
as before. To extend the shared integrations to every tenant on a deployment
whose tenants are all trusted, set ``GAUNTLET_SHARE_INTEGRATIONS=1``.
"""
from __future__ import annotations

import os

from fastapi import Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import models
from .database import get_db
from .security import require_role


def _configured() -> list[str]:
    return [v.strip().lower() for v in os.environ.get("GAUNTLET_OPERATOR_ORGS", "").split(",") if v.strip()]


def share_integrations() -> bool:
    return os.environ.get("GAUNTLET_SHARE_INTEGRATIONS", "0") not in ("0", "false", "False", "")


def is_operator_org(db: Session, org_id: int | None) -> bool:
    if org_id is None:
        return False
    wanted = _configured()
    if wanted:
        org = db.get(models.Organization, org_id)
        return org is not None and (str(org.id) in wanted or (org.slug or "").lower() in wanted)
    first = db.execute(select(func.min(models.Organization.id))).scalar()
    return first is not None and org_id == first


def may_use_integrations(db: Session, user: models.User) -> bool:
    """May this user's organisation use the deployment-wide senders, LLM key,
    tracker and range adapter?"""
    return share_integrations() or is_operator_org(db, user.org_id)


def require_integrations(db: Session, user: models.User, what: str) -> None:
    if not may_use_integrations(db, user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{what} is configured for this deployment's operator organisation only",
        )


def require_operator_admin(admin: models.User = Depends(require_role("admin")),
                           db: Session = Depends(get_db)) -> models.User:
    """An admin of the operator organisation — for deployment-wide settings."""
    if not is_operator_org(db, admin.org_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "only the deployment's operator organisation can change this")
    return admin
