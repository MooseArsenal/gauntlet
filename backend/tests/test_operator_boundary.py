"""Deployment-wide resources belong to the operator organisation, not to every
tenant admin: the licence, the outbound senders, real range adapters. Also the
registration switch, partner shadow accounts ending with their owner's access,
and a few smaller hardening points."""
import importlib
import uuid

from fastapi.testclient import TestClient

from app import delivery, entitlements
from app.main import app
from tests.conftest import TEST_PRIV

PW = "Str0ngPass!9"


def _h(t):
    return {"Authorization": f"Bearer {t}"}


def _org(client, name=None):
    o = uuid.uuid4().hex[:8]
    t = client.post("/api/auth/register", json={
        "org_name": name or f"O{o}", "email": f"a{o}@ex.com", "password": PW}).json()["access_token"]
    return o, t


def _session(client, ha):
    env = client.post("/api/environments", headers=ha, json={"name": "e", "assets": [{"code": "A", "name": "a"}]}).json()["id"]
    scn = client.post("/api/scenarios", headers=ha, json={
        "environment_id": env, "name": "s",
        "cells": [{"key": "blue_cell", "name": "Blue", "kind": "participant"}],
        "injects": [{"code": "INJ-01", "title": "t", "narrative": "n", "is_start": True,
                     "channel": "email", "visible_to": ["blue_cell"]}]}).json()["id"]
    return client.post("/api/sessions", headers=ha, json={"scenario_id": scn, "name": "run"}).json()["id"]


def test_a_tenant_admin_cannot_touch_the_instance_licence():
    """A freshly registered organisation is not the operator (the seeded first
    organisation is), so it can read but not replace or remove the licence."""
    with TestClient(app) as c:
        _, admin = _org(c); ha = _h(admin)
        assert c.get("/api/license", headers=ha).status_code == 200
        tok = entitlements.issue(TEST_PRIV, tier="team", customer="Evil", exp="2999-06-30")
        assert c.post("/api/admin/license", headers=ha, json={"token": tok}).status_code == 403
        assert c.delete("/api/admin/license", headers=ha).status_code == 403
        assert c.delete("/api/admin/license/revocations", headers=ha).status_code == 403
        assert c.get("/api/license", headers=ha).json()["tier"] == "enterprise"  # unchanged


def test_a_tenant_cannot_send_through_the_operators_senders(monkeypatch):
    sent = []
    monkeypatch.setenv("GAUNTLET_SMTP_HOST", "smtp.example")
    monkeypatch.setattr(delivery, "send_email", lambda r, s, t: sent.append((r, s)) or "")
    monkeypatch.delenv("GAUNTLET_SHARE_INTEGRATIONS", raising=False)
    with TestClient(app) as c:
        _, admin = _org(c); ha = _h(admin)
        sid = _session(c, ha)
        c.post(f"/api/sessions/{sid}/join-code", headers=ha)
        r = c.post(f"/api/sessions/{sid}/invite", headers=ha, json={
            "channels": ["email"], "emails": ["victim@elsewhere.example"], "message": "click here"})
        assert r.status_code == 403
        assert c.get("/api/delivery/channels", headers=ha).json()["channels"] == {}
        assert sent == []


def test_registration_can_be_closed_but_bootstrap_still_works(monkeypatch):
    from app.api import auth as auth_api
    monkeypatch.setattr(auth_api, "ALLOW_REGISTRATION", False)
    with TestClient(app) as c:
        o = uuid.uuid4().hex[:8]
        r = c.post("/api/auth/register", json={"org_name": f"O{o}", "email": f"a{o}@ex.com", "password": PW})
        assert r.status_code == 403  # an organisation already exists (the seeded one)


def test_unknown_environment_names_are_treated_as_production(monkeypatch):
    from app import config
    monkeypatch.setenv("GAUNTLET_ENV", "staging")
    try:
        assert importlib.reload(config).IS_PROD is True
    finally:
        monkeypatch.setenv("GAUNTLET_ENV", "dev")
        assert importlib.reload(config).IS_PROD is False


def test_forwarded_for_uses_the_trusted_hop_not_the_client_value(monkeypatch):
    from app import audit

    class Req:
        headers = {"x-forwarded-for": "6.6.6.6, 203.0.113.9"}
        class client:  # noqa: N801
            host = "10.0.0.2"

    monkeypatch.setattr(audit, "TRUST_PROXY", True)
    assert audit.client_ip(Req) == "203.0.113.9"      # appended by our proxy
    monkeypatch.setattr(audit, "TRUST_PROXY", False)
    assert audit.client_ip(Req) == "10.0.0.2"


def test_deactivating_a_partner_user_ends_their_client_access():
    with TestClient(app) as c:
        o, admin = _org(c, "Acme Consulting"); ha = _h(admin)
        # a second partner admin — the consultant who will leave
        em = f"consultant{o}@ex.com"
        c.post("/api/auth/users", headers=ha, json={"email": em, "password": PW, "role": "admin"})
        tc = c.post("/api/auth/login", json={"email": em, "password": PW}).json()["access_token"]
        cl = c.post("/api/partner/clients", headers=ha, json={"name": "Bright Bank"}).json()
        tok = c.post(f"/api/partner/clients/{cl['id']}/enter", headers=_h(tc)).json()
        assert c.get("/api/auth/me", headers=_h(tok["access_token"])).status_code == 200
        # the partner deactivates the consultant
        uid = c.get("/api/auth/me", headers=_h(tc)).json()["id"]
        assert c.patch(f"/api/members/{uid}", headers=ha, json={"is_active": False}).status_code == 200
        # their shadow admin inside the client is dead too: no access, no refresh
        assert c.get("/api/auth/me", headers=_h(tok["access_token"])).status_code == 401
        if tok.get("refresh_token"):
            assert c.post("/api/auth/refresh", json={"refresh_token": tok["refresh_token"]}).status_code == 401


def test_certificate_serials_are_long_enough_to_resist_enumeration():
    from app import certificates
    s = certificates.new_serial()
    assert len(s.split("-")[-1]) >= 20 and len(s) <= 32


def test_oidc_state_is_bound_to_the_initiating_browser():
    from app import oidc
    oidc._remember_state("st1", "nonce1", "binder-abc")
    assert oidc._take_state("st1", None) is None            # another browser: no cookie
    oidc._remember_state("st2", "nonce2", "binder-abc")
    assert oidc._take_state("st2", "wrong") is None
    oidc._remember_state("st3", "nonce3", "binder-abc")
    assert oidc._take_state("st3", "binder-abc") == "nonce3"
