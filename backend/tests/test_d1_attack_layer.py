"""D1 — MITRE ATT&CK Navigator layer export."""
from fastapi.testclient import TestClient

from app.main import app


def _auth(t):
    return {"Authorization": f"Bearer {t}"}


def _scenario_with_techniques(client, headers=None):
    h = headers or {}
    env = client.post("/api/environments", headers=h, json={
        "name": "e", "sector": "financial",
        "detections": [{"name": "EDR", "covers": ["T1003.001"], "assets": ["*"],
                        "efficacy": 0.9, "latency_min": 7}],
    }).json()["id"]
    scn = client.post("/api/scenarios", headers=h, json={
        "environment_id": env, "name": "layer scn",
        "injects": [
            {"code": "INJ-01", "title": "a", "is_start": True,
             "attack_techniques": ["T1003.001", "T1021.002"], "target_asset": "FIN-APP-02"},
            {"code": "INJ-02", "title": "b", "attack_techniques": ["T1003.001"]},
        ],
    }).json()["id"]
    return env, scn


def test_scenario_layer_is_a_valid_navigator_layer():
    with TestClient(app) as client:
        _, scn = _scenario_with_techniques(client)
        r = client.get(f"/api/scenarios/{scn}/attack-layer.json")
        assert r.status_code == 200
        assert "attachment" in r.headers["content-disposition"]
        layer = r.json()
        assert layer["domain"] == "enterprise-attack"
        assert layer["versions"]["attack"] and layer["versions"]["layer"]
        by_id = {t["techniqueID"]: t for t in layer["techniques"]}
        assert set(by_id) == {"T1003.001", "T1021.002"}
        assert by_id["T1003.001"]["score"] == 2  # used in two injects
        assert by_id["T1021.002"]["score"] == 1


def test_session_layer_reflects_detection():
    with TestClient(app) as client:
        _, scn = _scenario_with_techniques(client)
        sid = client.post("/api/sessions", json={"scenario_id": scn, "name": "s"}).json()["id"]
        client.post(f"/api/sessions/{sid}/start")
        # detected (matches EDR) and missed
        client.post(f"/api/sessions/{sid}/adjudicate",
                    json={"techniques": ["T1003.001"], "target_asset": "FIN-APP-02"})
        client.post(f"/api/sessions/{sid}/adjudicate",
                    json={"techniques": ["T1021.002"], "target_asset": "OTHER"})
        layer = client.get(f"/api/sessions/{sid}/attack-layer.json").json()
        by_id = {t["techniqueID"]: t for t in layer["techniques"]}
        assert by_id["T1003.001"]["score"] == 100 and by_id["T1003.001"]["color"] == "#3DD68C"
        assert by_id["T1021.002"]["score"] == 0 and by_id["T1021.002"]["color"] == "#FF4D6D"


def test_session_layer_requires_evaluator():
    """A participant can't pull detection coverage (same gate as other exports)."""
    import uuid
    o = uuid.uuid4().hex[:8]
    with TestClient(app) as client:
        admin = client.post("/api/auth/register", json={
            "org_name": f"O{o}", "email": f"a{o}@ex.com", "password": "Str0ngPass!9"}).json()["access_token"]
        client.post("/api/auth/users", headers=_auth(admin), json={
            "email": f"p{o}@ex.com", "password": "Str0ngPass!9", "role": "participant"})
        part = client.post("/api/auth/login", json={
            "email": f"p{o}@ex.com", "password": "Str0ngPass!9"}).json()["access_token"]
        _, scn = _scenario_with_techniques(client, _auth(admin))
        sid = client.post("/api/sessions", headers=_auth(admin),
                          json={"scenario_id": scn, "name": "s"}).json()["id"]
        assert client.get(f"/api/sessions/{sid}/attack-layer.json", headers=_auth(part)).status_code == 403
        assert client.get(f"/api/sessions/{sid}/attack-layer.json", headers=_auth(admin)).status_code == 200


# --------------------------------------------------------------------------- #
# suite hand-off contract (moosearsenal-layer/1) and index-sourced version
# --------------------------------------------------------------------------- #
def _meta(entries):
    return {m["name"]: m["value"] for m in entries}


def test_layers_carry_generator_schema_and_index_attack_version():
    from app import attack_index
    with TestClient(app) as client:
        _, scn = _scenario_with_techniques(client)
        sid = client.post("/api/sessions", json={"scenario_id": scn, "name": "s"}).json()["id"]
        for url in (f"/api/scenarios/{scn}/attack-layer.json", f"/api/sessions/{sid}/attack-layer.json"):
            layer = client.get(url).json()
            assert _meta(layer["metadata"]) == {"generator": "Gauntlet", "schema": "moosearsenal-layer/1"}
            assert layer["versions"]["attack"] == attack_index.attack_version().split(".")[0]
            assert layer["versions"]["attack"] != "15"
        scen = client.get(f"/api/scenarios/{scn}/attack-layer.json").json()
        assert all(_meta(t["metadata"]) == {"result": "planned"} for t in scen["techniques"])


def test_attack_version_follows_the_index(monkeypatch):
    from app import attack_index, attack_layer
    monkeypatch.setattr(attack_index, "attack_version", lambda: "42.7")
    assert attack_layer._base("n", "d", [], ["#000000"], 1)["versions"]["attack"] == "42"


def test_session_layer_result_missed_partial_detected():
    with TestClient(app) as client:
        _, scn = _scenario_with_techniques(client)
        sid = client.post("/api/sessions", json={"scenario_id": scn, "name": "s"}).json()["id"]
        client.post(f"/api/sessions/{sid}/start")
        hit = {"techniques": ["T1003.001"], "target_asset": "FIN-APP-02"}
        # T1003.001: detected 2 of 2; T1059.001: detected 0 of 2;
        # T1021.002: once alongside a detected move, once on its own and missed.
        client.post(f"/api/sessions/{sid}/adjudicate", json=hit)
        client.post(f"/api/sessions/{sid}/adjudicate",
                    json={"techniques": ["T1003.001", "T1021.002"], "target_asset": "FIN-APP-02"})
        client.post(f"/api/sessions/{sid}/adjudicate", json={"techniques": ["T1021.002"], "target_asset": "OTHER"})
        for _ in range(2):
            client.post(f"/api/sessions/{sid}/adjudicate", json={"techniques": ["T1059.001"], "target_asset": "OTHER"})
        by_id = {t["techniqueID"]: t for t in client.get(f"/api/sessions/{sid}/attack-layer.json").json()["techniques"]}
        assert _meta(by_id["T1003.001"]["metadata"]) == {"result": "detected"}
        assert by_id["T1003.001"]["comment"] == "2/2 detected"
        assert _meta(by_id["T1021.002"]["metadata"]) == {"result": "partial"}
        assert by_id["T1021.002"]["comment"] == "1/2 detected" and by_id["T1021.002"]["score"] == 50
        assert _meta(by_id["T1059.001"]["metadata"]) == {"result": "missed"}
        assert by_id["T1059.001"]["comment"] == "0/2 detected"


def test_detection_result_boundaries():
    from app.attack_layer import detection_result
    assert detection_result(0, 3) == "missed" and detection_result(1, 3) == "partial"
    assert detection_result(3, 3) == "detected" and detection_result(0, 0) == "missed"


def test_each_move_is_counted_once():
    """A red-cell move writes one ``red_action`` event and a facilitator ruling
    one ``adjudication`` event: never both for the same move, so two moves are
    two attempts (not four), and a technique named twice in one move is one."""
    with TestClient(app) as client:
        _, scn = _scenario_with_techniques(client)
        sid = client.post("/api/sessions", json={"scenario_id": scn, "name": "s"}).json()["id"]
        client.post(f"/api/sessions/{sid}/start")
        r = client.post(f"/api/sessions/{sid}/red-actions",
                        json={"techniques": ["T1003.001", "T1003.001"], "target": "FIN-APP-02", "action": "dump"})
        assert r.status_code == 201
        client.post(f"/api/sessions/{sid}/adjudicate",
                    json={"techniques": ["T1003.001"], "target_asset": "FIN-APP-02"})
        events = client.get(f"/api/sessions/{sid}").json()["timeline"]
        kinds = [e["kind"] for e in events if e["kind"] in ("red_action", "adjudication")]
        assert sorted(kinds) == ["adjudication", "red_action"]
        layer = client.get(f"/api/sessions/{sid}/attack-layer.json").json()
        assert {t["techniqueID"]: t["comment"] for t in layer["techniques"]} == {"T1003.001": "2/2 detected"}
