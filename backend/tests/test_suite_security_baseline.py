"""Suite security baseline: PBKDF2 at 600,000 iterations with transparent
re-hash of older hashes, a 7-day refresh token, registration off by default,
and the suite accent as the export default."""
import hashlib
import importlib
import os
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app import config, models, security
from app.database import SessionLocal
from app.main import app

PW = "Str0ngPass!9"


def _old_hash(password: str, rounds: int = 240_000) -> str:
    """A hash exactly as the previous release stored it."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${salt.hex()}${dk.hex()}"


# --------------------------------------------------------------------------- #
# password hashing
# --------------------------------------------------------------------------- #
def test_new_hashes_use_600k_iterations_and_carry_the_count():
    stored = security.hash_password(PW)
    algo, rounds, salt, digest = stored.split("$")
    assert algo == "pbkdf2_sha256" and int(rounds) == 600_000 == security._PBKDF2_ROUNDS
    assert len(bytes.fromhex(salt)) == 16 and len(bytes.fromhex(digest)) == 32
    assert security.verify_password(PW, stored) and not security.verify_password(PW + "x", stored)
    assert security.hash_password(PW) != stored            # per-user salt
    assert security.needs_rehash(stored) is False


def test_older_hashes_still_verify_and_are_flagged():
    old = _old_hash(PW)
    assert security.verify_password(PW, old) and not security.verify_password("wrong-password", old)
    assert security.needs_rehash(old) is True


def test_malformed_or_absurd_stored_values_never_verify():
    for bad in ("", "plain", "md5$1$aa$bb", "pbkdf2_sha256$0$aa$bb", "pbkdf2_sha256$-5$aa$bb",
                "pbkdf2_sha256$99999999999$aa$bb", "pbkdf2_sha256$x$aa$bb", "pbkdf2_sha256$1000$zz$bb", None):
        assert security.verify_password(PW, bad) is False
        if bad != "pbkdf2_sha256$1000$zz$bb":   # a real (low) count with a bad salt is still "old"
            assert security.needs_rehash(bad) is False


def _user_hash(email: str) -> str:
    with SessionLocal() as db:
        return db.execute(select(models.User).where(models.User.email == email)).scalar_one().password_hash


def _set_hash(email: str, value: str) -> None:
    with SessionLocal() as db:
        u = db.execute(select(models.User).where(models.User.email == email)).scalar_one()
        u.password_hash = value
        db.commit()


def test_login_rehashes_an_old_hash_once_and_only_on_success():
    o = uuid.uuid4().hex[:8]
    email = f"rehash{o}@ex.com"
    with TestClient(app) as c:
        r = c.post("/api/auth/register", json={"org_name": f"O{o}", "email": email, "password": PW})
        assert r.status_code == 201
        old = _old_hash(PW)
        _set_hash(email, old)

        # a wrong password must not touch the stored hash
        assert c.post("/api/auth/login", json={"email": email, "password": "not-the-password"}).status_code == 401
        assert _user_hash(email) == old

        assert c.post("/api/auth/login", json={"email": email, "password": PW}).status_code == 200
        upgraded = _user_hash(email)
        assert upgraded != old and upgraded.split("$")[1] == "600000"
        assert security.verify_password(PW, upgraded)

        # already current: the next sign-in leaves it alone
        assert c.post("/api/auth/login", json={"email": email, "password": PW}).status_code == 200
        assert _user_hash(email) == upgraded
        with SessionLocal() as db:
            n = len(db.execute(select(models.AuditLog).where(
                models.AuditLog.action == "auth.password.rehash", models.AuditLog.actor_email == email)).all())
        assert n == 1


def test_login_rehashes_before_the_mfa_step():
    """The password is only known at the first factor, so the upgrade happens
    there even when a second factor is still to come."""
    o = uuid.uuid4().hex[:8]
    email = f"mfa{o}@ex.com"
    with TestClient(app) as c:
        c.post("/api/auth/register", json={"org_name": f"O{o}", "email": email, "password": PW})
        with SessionLocal() as db:
            u = db.execute(select(models.User).where(models.User.email == email)).scalar_one()
            u.password_hash, u.mfa_enabled, u.mfa_secret = _old_hash(PW), True, security.new_totp_secret()
            db.commit()
        r = c.post("/api/auth/login", json={"email": email, "password": PW})
        assert r.status_code == 200 and r.json()["mfa_required"] is True
        assert _user_hash(email).split("$")[1] == "600000"


# --------------------------------------------------------------------------- #
# refresh-token lifetime
# --------------------------------------------------------------------------- #
def _reload_config(monkeypatch, **env):
    for k, v in env.items():
        if v is None:
            monkeypatch.delenv(k, raising=False)
        else:
            monkeypatch.setenv(k, v)
    try:
        return {name: getattr(importlib.reload(config), name)
                for name in ("REFRESH_TTL_DAYS", "ALLOW_REGISTRATION", "BRAND_ACCENT", "IS_PROD")}
    finally:
        monkeypatch.undo()
        importlib.reload(config)


def test_refresh_token_default_is_seven_days_and_configurable(monkeypatch):
    assert _reload_config(monkeypatch, GAUNTLET_REFRESH_TTL_DAYS=None)["REFRESH_TTL_DAYS"] == 7
    assert _reload_config(monkeypatch, GAUNTLET_REFRESH_TTL_DAYS="2")["REFRESH_TTL_DAYS"] == 2


def test_issued_refresh_tokens_expire_in_seven_days():
    assert security.REFRESH_TTL_DAYS == 7
    o = uuid.uuid4().hex[:8]
    with TestClient(app) as c:
        c.post("/api/auth/register", json={"org_name": f"O{o}", "email": f"rt{o}@ex.com", "password": PW})
    with SessionLocal() as db:
        u = db.execute(select(models.User).where(models.User.email == f"rt{o}@ex.com")).scalar_one()
        rec = db.execute(select(models.RefreshToken).where(models.RefreshToken.user_id == u.id)).scalars().first()
        exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=timezone.utc)
    left = exp - datetime.now(timezone.utc)
    assert timedelta(days=6, hours=23) < left <= timedelta(days=7)


# --------------------------------------------------------------------------- #
# registration and branding defaults
# --------------------------------------------------------------------------- #
def test_registration_is_off_by_default_in_every_environment(monkeypatch):
    for env in ("dev", "test", "production", "staging"):
        got = _reload_config(monkeypatch, GAUNTLET_ENV=env, GAUNTLET_ALLOW_REGISTRATION=None)
        assert got["ALLOW_REGISTRATION"] is False, env
        got = _reload_config(monkeypatch, GAUNTLET_ENV=env, GAUNTLET_ALLOW_REGISTRATION="1")
        assert got["ALLOW_REGISTRATION"] is True, env


def test_closed_registration_refuses_a_second_org_with_a_clear_message(monkeypatch):
    from app.api import auth as auth_api
    monkeypatch.setattr(auth_api, "ALLOW_REGISTRATION", False)
    o = uuid.uuid4().hex[:8]
    with TestClient(app) as c:
        r = c.post("/api/auth/register", json={"org_name": f"O{o}", "email": f"a{o}@ex.com", "password": PW})
        assert r.status_code == 403 and "registration is disabled" in r.json()["detail"]
        # the seeded demo admin (the documented quick start) still signs in
        demo = os.environ.get("GAUNTLET_DEMO_PASSWORD", "gauntlet-admin")
        assert c.post("/api/auth/login", json={"email": "admin@demo.gauntlet", "password": demo}).status_code == 200


def test_brand_accent_default_is_the_suite_terracotta(monkeypatch):
    assert _reload_config(monkeypatch, GAUNTLET_BRAND_ACCENT=None)["BRAND_ACCENT"] == "176,71,44"
    assert tuple(int(x) for x in "176,71,44".split(",")) == (0xB0, 0x47, 0x2C)
