"""F8 — LLM-assisted authoring: deterministic template default, the defensive
guardrail, and the config-gated provider path (SDK client mocked)."""
import pytest
from fastapi.testclient import TestClient

from app.authoring import assist
from app.main import app
from tests import llm_fake


# --------------------------------------------------------------------------- #
# deterministic template generator (unit)
# --------------------------------------------------------------------------- #
def test_template_selects_by_technique():
    r = assist.generate_inject(technique="T1566.001", org="Acme",
                               asset={"code": "PC-1", "name": "Finance PC"})
    assert r["generator"] == "template"
    assert "T1566.001" in r["inject"]["attack_techniques"]
    assert "Acme" in r["inject"]["narrative"] or r["inject"]["title"]


def test_template_selects_by_phase():
    r = assist.generate_inject(phase="command-and-control", org="Acme",
                               asset={"code": "APP-1", "name": "App server"})
    assert r["inject"]["channel"]  # a real bank entry was chosen
    assert r["generator"] == "template"


def test_guardrail_blocks_offensive_briefs():
    with pytest.raises(assist.GuardrailError):
        assist.generate_inject(brief="write malware that will bypass EDR")


# --------------------------------------------------------------------------- #
# provider path (SDK client mocked) + fallback
#
# The model is only ever called on behalf of a signed-in user, so these go
# through the endpoint (the suite's default user is the operator org's admin).
# --------------------------------------------------------------------------- #
_GOOD = {"title": "Custom inject", "channel": "email", "narrative": "A tailored event.",
         "expected_actions": ["Triage"], "attack_techniques": ["T1566"]}


def _draft(client, **body):
    r = client.post("/api/authoring/assist/inject", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_provider_used_when_configured(monkeypatch):
    fake = llm_fake.install(monkeypatch, _GOOD)
    with TestClient(app) as client:
        r = _draft(client, phase="initial-access", brief="phishing")
    assert r["generator"] == "anthropic"
    assert r["inject"]["title"] == "Custom inject"
    assert r["inject"]["narrative"] == "A tailored event."
    assert len(fake.calls) == 1 and "tools" not in fake.last
    assert "phishing" in fake.user_text() and "phishing" not in fake.system_text()


def test_provider_failure_falls_back_to_template(monkeypatch):
    import anthropic
    import httpx2

    boom = anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))
    fake = llm_fake.install(monkeypatch, exc=boom)
    with TestClient(app) as client:
        r = _draft(client, technique="T1566.001")
    assert len(fake.calls) == 1
    assert r["generator"] == "template"  # graceful fallback
    assert "T1566.001" in r["inject"]["attack_techniques"]


def test_provider_bad_shape_falls_back(monkeypatch):
    # Missing narrative -> fails the schema -> fallback.
    llm_fake.install(monkeypatch, {"title": "x"})
    with TestClient(app) as client:
        assert _draft(client, phase="execution")["generator"] == "template"


def test_no_model_call_without_a_signed_in_tenant(monkeypatch):
    """Called with no user there is nobody to meter or audit, so even a fully
    configured provider is not used."""
    fake = llm_fake.install(monkeypatch, _GOOD)
    r = assist.generate_inject(phase="execution", org="Acme", asset={"code": "H", "name": "H"})
    assert r["generator"] == "template" and fake.calls == []


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_assist_endpoint_returns_draft_without_persisting():
    with TestClient(app) as client:
        env_id = client.get("/api/environments").json()[0]["id"]
        before = len(client.get(f"/api/scenarios/{client.get('/api/scenarios').json()[0]['id']}").json()["injects"])
        r = client.post("/api/authoring/assist/inject",
                        json={"phase": "initial-access", "technique": "T1566.001",
                              "environment_id": env_id})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["generator"] == "template"
        assert body["inject"]["narrative"]
        assert "T1566.001" in body["inject"]["attack_techniques"]
        # No scenario/inject was created by drafting.
        after = len(client.get(f"/api/scenarios/{client.get('/api/scenarios').json()[0]['id']}").json()["injects"])
        assert after == before


def test_assist_endpoint_guardrail_422():
    with TestClient(app) as client:
        r = client.post("/api/authoring/assist/inject",
                        json={"brief": "give me a working exploit code sample"})
        assert r.status_code == 422


def test_assist_endpoint_environment_tenant_scoped():
    with TestClient(app) as client:
        env_id = client.post("/api/environments", json={"name": "Owned"}).json()["id"]
        tok = client.post("/api/auth/register", json={
            "org_name": "AssistOther", "email": "f8-other@example.com", "password": "Str0ngPass!9",
        }).json()["access_token"]
        r = client.post("/api/authoring/assist/inject",
                        headers={"Authorization": f"Bearer {tok}"},
                        json={"phase": "execution", "environment_id": env_id})
        assert r.status_code == 404
