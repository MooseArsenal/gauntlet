"""ATT&CK technique index: reducer, fetch guards, cache, offline, currency of
every hard-coded id, authoring validation and the read-only lookup API.

No test touches the network: the fetch tests replace ``httpx.Client``."""
import json
import threading

import pytest
from fastapi.testclient import TestClient

from app import attack_content, attack_index, attack_sync, config, egress, propose, scenario_io
from app.engine import program, technique
from app.main import app


def _stix(tid, name, tactics, sid, **extra):
    return {"type": "attack-pattern", "id": sid, "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
            **extra}


def _bundle(n_filler=300):
    tactics = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
               "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
               "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]
    objs = [{"type": "x-mitre-collection", "x_mitre_version": "99.2"}]
    refs = []
    for n, short in enumerate(tactics):
        sid = f"x-mitre-tactic--{n}"
        refs.append(sid)
        objs.append({"type": "x-mitre-tactic", "id": sid, "name": short.replace("-", " ").title(),
                     "x_mitre_shortname": short,
                     "external_references": [{"source_name": "mitre-attack", "external_id": f"TA{n:04d}"}]})
    objs.append({"type": "x-mitre-matrix", "tactic_refs": refs})
    objs.append(_stix("T9001", "Old Name", ["stealth"], "attack-pattern--old", revoked=True))
    objs.append(_stix("T9002", "New Name", ["defense-impairment"], "attack-pattern--new"))
    objs.append(_stix("T9003", "Retired", ["impact"], "attack-pattern--dep", x_mitre_deprecated=True))
    objs.append({"type": "relationship", "relationship_type": "revoked-by",
                 "source_ref": "attack-pattern--old", "target_ref": "attack-pattern--new"})
    # an entry that is not an ATT&CK id, and one from another kill chain
    objs.append(_stix("CAPEC-1", "Not ATT&CK", ["impact"], "attack-pattern--capec"))
    for n in range(n_filler):
        objs.append(_stix(f"T{2000 + n}", f"Filler {n}", ["execution"], f"attack-pattern--f{n}"))
    return {"type": "bundle", "objects": objs}


@pytest.fixture
def fresh_index(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    attack_index.reset()
    yield tmp_path
    attack_index.reset()


# --------------------------------------------------------------------------- #
# reducer
# --------------------------------------------------------------------------- #
def test_reduce_bundle_builds_the_compact_index():
    idx = attack_index.reduce_bundle(_bundle(), fetched_at="2026-01-01T00:00:00Z")
    assert idx["attack_version"] == "99.2" and idx["fetched_at"] == "2026-01-01T00:00:00Z"
    assert set(idx) == {"attack_version", "fetched_at", "techniques", "tactics"}
    assert idx["techniques"]["T9001"] == {"name": "Old Name", "tactics": ["stealth"], "deprecated": False,
                                          "revoked": True, "revoked_by": "T9002"}
    assert idx["techniques"]["T9003"]["deprecated"] is True
    assert "CAPEC-1" not in idx["techniques"]
    assert [t["shortname"] for t in idx["tactics"]][:3] == ["reconnaissance", "resource-development", "initial-access"]
    assert idx["tactics"][0] == {"id": "TA0000", "shortname": "reconnaissance", "name": "Reconnaissance"}


@pytest.mark.parametrize("bad", [{}, {"objects": "x"}, _bundle(n_filler=5)])
def test_reduce_bundle_refuses_what_is_not_attack(bad):
    with pytest.raises(attack_index.AttackSyncError):
        attack_index.reduce_bundle(bad)


# --------------------------------------------------------------------------- #
# the bundled snapshot and everything hard-coded against it
# --------------------------------------------------------------------------- #
def test_bundled_snapshot_is_valid_and_has_the_split_tactics():
    idx = attack_index.load_bundled()
    shorts = [t["shortname"] for t in idx["tactics"]]
    assert "stealth" in shorts and "defense-impairment" in shorts and "defense-evasion" not in shorts
    assert len(idx["techniques"]) > 600
    assert idx["techniques"]["T1562"]["revoked_by"] == "T1685"
    assert idx["techniques"]["T1656"]["revoked_by"] == "T1684.001"


# ICS-matrix ids the content uses on purpose (water / manufacturing / medical
# environments). They are outside the Enterprise bundle, so they are pinned
# here: adding a new one is a deliberate edit to this list.
ICS_IDS = {"T0812", "T0814", "T0816", "T0831", "T0836", "T0846", "T0853", "T0855", "T0886"}


def test_no_hard_coded_technique_id_is_revoked_or_unknown():
    idx = attack_index.load_bundled()["techniques"]
    found = attack_content.hardcoded_ids()
    assert len(found) > 60, "the scan found too little: has the content moved?"
    problems = []
    for tid, places in sorted(found.items()):
        if not attack_index.is_enterprise(tid):
            if tid not in ICS_IDS:
                problems.append(f"{tid}: ICS id not in the reviewed list ({sorted(places)})")
            continue
        row = idx.get(tid)
        if row is None:
            problems.append(f"{tid}: unknown to ATT&CK ({sorted(places)})")
        elif row["revoked"]:
            problems.append(f"{tid}: revoked, use {row['revoked_by']} ({sorted(places)})")
    assert not problems, "\n".join(problems)


def test_hard_coded_scan_sees_revoked_ids(tmp_path, monkeypatch):
    """The scan is what the test above stands on: prove it finds an id."""
    f = tmp_path / "x.py"
    f.write_text('TECHS = ["T1562.001", "AML.T0051", "T1003"]\n', encoding="utf-8")
    monkeypatch.setattr(attack_content, "_files", lambda: [f])
    monkeypatch.setattr(attack_content, "BACKEND_DIR", tmp_path / "backend")
    assert set(attack_content.hardcoded_ids()) == {"T1562.001", "T1003"}  # ATLAS ids are not ATT&CK


def test_sync_check_cli_passes_on_the_repo(capsys):
    assert attack_sync.main(["--check"]) == 0
    assert "bundled snapshot: ATT&CK v" in capsys.readouterr().out


def test_sync_cli_reduces_a_local_bundle(tmp_path, monkeypatch, capsys):
    src = tmp_path / "bundle.json"
    src.write_text(json.dumps(_bundle()), encoding="utf-8")
    out = tmp_path / "snap.json"
    monkeypatch.setattr(attack_index, "SNAPSHOT_PATH", out)
    assert attack_sync.main(["--bundle", str(src)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["attack_version"] == "99.2"
    assert b"\r\n" not in out.read_bytes()


# --------------------------------------------------------------------------- #
# lookups
# --------------------------------------------------------------------------- #
def test_lookups_follow_revocation():
    assert attack_index.status("T1562") == "revoked" and attack_index.current_id("T1562") == "T1685"
    assert attack_index.current_id("t1656") == "T1684.001"
    assert attack_index.status("T1003.001") == "ok" and attack_index.name("T1003.001") == "LSASS Memory"
    assert attack_index.status("T9999") == "unknown" and attack_index.status("phishing") == "malformed"
    assert attack_index.tactics_of("T1003.001") == ["credential-access"]
    assert attack_index.primary_tactic("T1078") == "initial-access"
    assert attack_index.navigator_attack_version() == attack_index.attack_version().split(".")[0]
    assert attack_index.warnings_for(["T1003.001", "T0886", "AML.T0051"]) == []
    w = attack_index.warnings_for(["T1562", "T9999"])
    assert "use T1685" in w[0] and "T9999" in w[1]


def test_kill_chain_and_propose_use_the_index():
    ph = propose.phases()
    assert "defense-evasion" not in ph and "resource-development" not in ph
    assert ph.index("stealth") + 1 == ph.index("defense-impairment")
    assert propose.next_phase("privilege-escalation") == "stealth"
    assert propose.next_phase("defense-evasion") == "credential-access"  # older scenarios


def test_program_tactics_come_from_the_index():
    assert program._tactic_for("T1003.001") == "Credential Access"
    assert program._tactic_for("T1656") == program._tactic_for("T1684.001") != "Uncategorized"
    assert program._tactic_for("T9999") == "Uncategorized"


# --------------------------------------------------------------------------- #
# fetch guards (no network: httpx.Client is replaced)
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, status=200, body=b"{}", headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_bytes(self):
        for i in range(0, len(self._body), 1000):
            yield self._body[i:i + 1000]


class _Client:
    calls: list = []
    resp = _Resp()

    def __init__(self, **kw):
        type(self).kw = kw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def stream(self, method, url, headers=None):
        type(self).calls.append((method, url))
        return type(self).resp


@pytest.fixture
def fake_http(monkeypatch):
    import httpx
    _Client.calls = []
    monkeypatch.setattr(httpx, "Client", _Client)
    monkeypatch.setenv("GAUNTLET_ATTACK_OFFLINE", "0")
    monkeypatch.setattr(config, "AIRGAPPED", False)
    return _Client


def test_fetch_happy_path_pins_host_and_refuses_redirects(fake_http):
    fake_http.resp = _Resp(body=json.dumps(_bundle()).encode())
    idx = attack_index.reduce_bundle(attack_index.fetch_bundle())
    assert idx["attack_version"] == "99.2"
    assert fake_http.calls == [("GET", attack_index.BUNDLE_URL)]
    assert fake_http.kw["follow_redirects"] is False and fake_http.kw["trust_env"] is False


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/x.json",
    "https://example.com/enterprise-attack.json",
    "https://raw.githubusercontent.com.evil.test/x.json",
    "https://user:pw@raw.githubusercontent.com/x.json",
    "https://raw.githubusercontent.com:8443/x.json",
    "file:///etc/passwd",
])
def test_fetch_refuses_other_hosts_and_schemes(fake_http, url):
    with pytest.raises(attack_index.AttackSyncError):
        attack_index.fetch_bundle(url)
    assert fake_http.calls == []


@pytest.mark.parametrize("resp", [
    _Resp(status=302, headers={"location": "https://example.com/"}),
    _Resp(status=500),
    _Resp(body=b"<html>not json"),
    _Resp(body=b"x" * 5000),
    _Resp(headers={"content-length": "999999999"}),
])
def test_fetch_refuses_redirects_errors_garbage_and_oversize(fake_http, resp):
    fake_http.resp = resp
    with pytest.raises(attack_index.AttackSyncError):
        attack_index.fetch_bundle(max_bytes=2000)


def test_offline_switch_and_airgap_never_fetch(fake_http, monkeypatch, fresh_index):
    monkeypatch.setenv("GAUNTLET_ATTACK_OFFLINE", "1")
    with pytest.raises(attack_index.AttackSyncError):
        attack_index.fetch_bundle()
    assert attack_index.refresh() is False and attack_index.refresh_in_background() is None
    monkeypatch.setenv("GAUNTLET_ATTACK_OFFLINE", "0")
    monkeypatch.setattr(config, "AIRGAPPED", True)
    with pytest.raises(egress.EgressBlocked):
        attack_index.fetch_bundle()
    assert attack_index.refresh() is False and attack_index.refresh_in_background() is None
    assert fake_http.calls == []
    assert not attack_index.cache_path().exists()
    assert attack_index.get_index()["attack_version"] == attack_index.load_bundled()["attack_version"]


# --------------------------------------------------------------------------- #
# cache and background refresh
# --------------------------------------------------------------------------- #
def test_refresh_writes_the_cache_and_the_cache_is_preferred(fake_http, fresh_index):
    fake_http.resp = _Resp(body=json.dumps(_bundle()).encode())
    assert attack_index.refresh() is True
    assert attack_index.attack_version() == "99.2"
    assert attack_index.cache_path().parent == fresh_index and attack_index.cache_path().exists()
    attack_index.reset()                       # a new process reads the cache
    assert attack_index.attack_version() == "99.2" and attack_index.status("T9001") == "revoked"
    assert attack_index.stale() is False
    assert attack_index.refresh_in_background() is None  # fresh: nothing to do


def test_failed_refresh_keeps_the_snapshot(fake_http, fresh_index):
    fake_http.resp = _Resp(status=503)
    before = attack_index.attack_version()
    assert attack_index.refresh() is False
    assert attack_index.attack_version() == before and not attack_index.cache_path().exists()


def test_corrupt_or_older_cache_is_ignored(fresh_index):
    attack_index.cache_path().write_text("{not json", encoding="utf-8")
    assert attack_index.get_index()["attack_version"] == attack_index.load_bundled()["attack_version"]
    old = attack_index.reduce_bundle(_bundle(), fetched_at="2001-01-01T00:00:00Z")
    attack_index.write_json(attack_index.cache_path(), old)
    attack_index.reset()
    assert attack_index.attack_version() != "99.2"


def test_background_refresh_does_not_block_startup(fake_http, fresh_index, monkeypatch):
    stale = attack_index.reduce_bundle(_bundle(), fetched_at="2999-01-01T00:00:00Z")
    attack_index.write_json(attack_index.cache_path(), stale)   # newer than the snapshot...
    attack_index.reset()
    monkeypatch.setattr(attack_index, "stale", lambda *a, **k: True)  # ...but treated as over a day old
    gate, started = threading.Event(), threading.Event()

    def slow_refresh():
        started.set()
        gate.wait(5)

    monkeypatch.setattr(attack_index, "refresh", slow_refresh)
    t = attack_index.refresh_in_background()
    assert t is not None and t.daemon and started.wait(5)
    assert t.is_alive()                       # still "fetching" while we carry on
    gate.set()
    t.join(5)
    assert not t.is_alive()


def test_app_startup_calls_the_background_refresh(monkeypatch):
    seen = []
    monkeypatch.setattr(attack_index, "refresh_in_background", lambda: seen.append(1))
    with TestClient(app) as c:
        assert c.get("/api/health").status_code == 200
    assert seen == [1]


# --------------------------------------------------------------------------- #
# authoring validation + lookup API
# --------------------------------------------------------------------------- #
def test_validate_authoring_list():
    assert technique.validate_authoring_list([" t1566.001 ", "T0886", "aml.t0051", "T1566.001", ""]) == \
        ["T1566.001", "T0886", "AML.T0051"]
    for bad in ("phishing", "T156", "T1566.1", "T1566.001; DROP", "TA0001"):
        with pytest.raises(ValueError):
            technique.validate_authoring_list([bad])


def _scenario(c):
    env = c.post("/api/environments", json={"name": "idx env", "sector": "financial"}).json()["id"]
    return c.post("/api/scenarios", json={"environment_id": env, "name": "idx scn", "injects": [
        {"code": "INJ-01", "title": "a", "is_start": True, "attack_techniques": ["T1566.001"]}]}).json()


def test_inject_authoring_rejects_malformed_and_warns_on_unknown():
    with TestClient(app) as c:
        scn = _scenario(c)
        assert scn["injects"][0]["attack_warnings"] == []
        r = c.post(f"/api/scenarios/{scn['id']}/injects", json={
            "code": "INJ-02", "title": "b", "attack_techniques": ["T156"]})
        assert r.status_code == 422
        r = c.post(f"/api/scenarios/{scn['id']}/injects", json={
            "code": "INJ-02", "title": "b", "attack_techniques": ["t9999", "T1562.001", "T0886"]})
        assert r.status_code == 201
        body = r.json()
        assert body["attack_techniques"] == ["T9999", "T1562.001", "T0886"]   # accepted as written
        assert len(body["attack_warnings"]) == 2
        assert "T9999" in body["attack_warnings"][0] and "use T1685" in body["attack_warnings"][1]
        r = c.patch(f"/api/injects/{body['id']}", json={"attack_techniques": ["not an id"]})
        assert r.status_code == 422
        r = c.patch(f"/api/injects/{body['id']}", json={"attack_techniques": ["T1685"]})
        assert r.status_code == 200 and r.json()["attack_warnings"] == []


def test_stored_legacy_labels_still_read_back():
    """Content saved before ids were validated must still load."""
    from app import models, schemas
    inj = models.Inject(id=1, scenario_id=1, code="X", sequence=1, title="t", channel="briefing", clock="",
                        narrative="", visible_to=[], expected_actions=[],
                        attack_techniques=["custom-label", "t1003"], target_asset="", objective_code="",
                        branches=[], is_start=False, act="", meta={})
    out = schemas.InjectOut.model_validate(inj)
    assert out.attack_techniques == ["custom-label", "T1003"] and out.attack_warnings == []


def test_yaml_validation_reports_malformed_as_error_and_stale_as_warning():
    def doc(techs):
        return {"name": "y", "injects": [{"code": "A", "title": "a", "is_start": True, "attack": techs}]}
    res = scenario_io.validate(doc(["T1566.001"]))
    assert not [e for e in res["errors"] if "technique" in e] and not [w for w in res["warnings"] if "T1566" in w]
    res = scenario_io.validate(doc(["bogus"]))
    assert any("A:" in e and "technique id" in e for e in res["errors"])
    res = scenario_io.validate(doc(["T1656"]))
    assert any("use T1684.001" in w for w in res["warnings"])


def test_tactics_and_technique_lookup_endpoints():
    with TestClient(app) as c:
        t = c.get("/api/attack/tactics").json()
        assert t["attack_version"] == attack_index.attack_version()
        assert "stealth" in t["phases"] and "defense-evasion" not in t["phases"]
        assert {"id", "shortname", "name"} == set(t["tactics"][0])
        r = c.get("/api/attack/techniques", params={"ids": "t1003.001, T1562,T9999"}).json()
        by = {x["id"]: x for x in r["techniques"]}
        assert by["T1003.001"]["name"] == "LSASS Memory" and by["T1003.001"]["status"] == "ok"
        assert by["T1562"]["status"] == "revoked" and by["T1562"]["current_id"] == "T1685"
        assert by["T9999"]["status"] == "unknown"
        assert c.get("/api/attack/techniques", params={"ids": "<script>"}).status_code == 422


def test_lookup_endpoints_need_a_signed_in_user(monkeypatch):
    from app import security
    monkeypatch.setattr(security, "AUTH_OPTIONAL", False)
    with TestClient(app) as c:
        assert c.get("/api/attack/tactics").status_code == 401
        assert c.get("/api/attack/techniques", params={"ids": "T1003"}).status_code == 401
