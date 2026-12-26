"""The home screen's "Load the examples" button, for installs that start empty.

A Docker install runs with GAUNTLET_SEED=0, so a newly registered organisation
has no scenarios. One call gives it the bundled library; it cannot be repeated.
"""
from fastapi.testclient import TestClient

from app.main import app


def _register(client, org, email):
    r = client.post("/api/auth/register",
                    json={"org_name": org, "email": email, "password": "Str0ngPass!9"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_new_org_starts_empty_and_can_load_the_examples():
    with TestClient(app) as client:
        h = _register(client, "ex-load", "ex-load@example.com")
        assert client.get("/api/scenarios", headers=h).json() == []

        r = client.post("/api/scenarios/examples", headers=h)
        assert r.status_code == 201, r.text
        made = r.json()
        assert len(made) == 3
        assert any("Frostbite" in s["name"] for s in made)

        listed = client.get("/api/scenarios", headers=h).json()
        assert [s["id"] for s in listed] == [s["id"] for s in made]
        assert len(client.get("/api/environments", headers=h).json()) == 4

        # Each one is runnable: a session starts and the first inject fires.
        for s in made:
            sid = client.post("/api/sessions", headers=h,
                              json={"scenario_id": s["id"], "name": "try"}).json()["id"]
            state = client.post(f"/api/sessions/{sid}/start", headers=h).json()
            assert state["session"]["status"] == "running"
            assert state["current_inject"]


def test_examples_load_once_only_even_after_archiving():
    with TestClient(app) as client:
        h = _register(client, "ex-once", "ex-once@example.com")
        made = client.post("/api/scenarios/examples", headers=h).json()
        assert client.post("/api/scenarios/examples", headers=h).status_code == 409

        for s in made:
            assert client.post(f"/api/scenarios/{s['id']}/archive", headers=h).status_code < 300
        assert client.get("/api/scenarios", headers=h).json() == []
        assert client.post("/api/scenarios/examples", headers=h).status_code == 409
        assert len(client.get("/api/scenarios?include_archived=1", headers=h).json()) == 3


def test_examples_refused_when_org_has_its_own_scenario():
    with TestClient(app) as client:
        h = _register(client, "ex-own", "ex-own@example.com")
        env = client.post("/api/environments", headers=h, json={"name": "env"}).json()["id"]
        client.post("/api/scenarios", headers=h, json={"environment_id": env, "name": "mine"})
        assert client.post("/api/scenarios/examples", headers=h).status_code == 409
        assert len(client.get("/api/scenarios", headers=h).json()) == 1


def test_examples_stay_inside_the_org():
    with TestClient(app) as client:
        a = _register(client, "ex-a", "ex-a@example.com")
        b = _register(client, "ex-b", "ex-b@example.com")
        client.post("/api/scenarios/examples", headers=a)
        assert client.get("/api/scenarios", headers=b).json() == []
