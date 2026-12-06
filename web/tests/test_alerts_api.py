from datetime import datetime, timedelta, timezone

import pytest
from fakes import FakeDb

from app.alert_engine import ALERTS, wake_snoozed

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def alert(**overrides):
    doc = {"rule_id": "r1", "rule_name": "Brute force", "rule_type": "failed_logins_by_ip", "severity": "high",
           "key": "1.2.3.4", "count": 8, "status": "open", "blocked": False, "created_at": NOW}
    doc.update(overrides)
    return doc


@pytest.fixture
def env(make_client, monkeypatch):
    db = FakeDb()
    monkeypatch.setattr("app.alerts_api.get_db", lambda: db)

    def add(**kw):
        return str(db[ALERTS].insert_one(alert(**kw)).inserted_id)
    return make_client, db, add


def status_of(db, alert_id):
    return next(d for d in db[ALERTS].docs if str(d["_id"]) == alert_id)["status"]


# ----------------------------------------------------------------- lecture
def test_liste_filtres_et_pagination(env):
    client, db, add = env
    for n in range(5):
        add(key=f"9.9.9.{n}", severity="critical" if n == 0 else "low", status="resolved" if n == 1 else "open")
    c = client("lecteur")
    assert c.get("/api/v1/alerts").get_json()["total"] == 5
    assert c.get("/api/v1/alerts?status=active").get_json()["total"] == 4
    assert c.get("/api/v1/alerts?status=resolved").get_json()["results"][0]["key"] == "9.9.9.1"
    assert c.get("/api/v1/alerts?severity=critical").get_json()["total"] == 1
    page2 = c.get("/api/v1/alerts?size=2&page=2").get_json()
    assert page2["page"] == 2 and len(page2["results"]) == 2 and page2["total"] == 5


@pytest.mark.parametrize("query", ["status=nimporte", "severity=extreme", "size=abc", "page=x"])
def test_parametres_invalides(env, query):
    client, _, _ = env
    assert client("lecteur").get("/api/v1/alerts?" + query).status_code == 400


def test_statistiques_et_duree_moyenne_de_resolution(env):
    client, db, add = env
    add(severity="critical")
    add(severity="critical", status="acknowledged")
    add(severity="high", status="snoozed")
    add(created_at=NOW, status="resolved", resolved_at=datetime.now(timezone.utc))
    soon = datetime.now(timezone.utc)
    add(created_at=soon - timedelta(minutes=30), status="resolved", resolved_at=soon)
    add(created_at=soon - timedelta(minutes=90), status="resolved", resolved_at=soon)
    old = datetime.now(timezone.utc) - timedelta(days=30)
    add(created_at=old - timedelta(hours=5), status="resolved", resolved_at=old)  # hors période
    stats = client("lecteur").get("/api/v1/alerts/stats?days=7").get_json()
    assert stats["counts"] == {"open": 1, "acknowledged": 1, "snoozed": 1, "resolved": 3}
    assert stats["critical_open"] == 2 and stats["active_by_severity"]["high"] == 1
    assert stats["mttr_minutes"] is not None and stats["mttr_minutes"] > 0
    assert client("lecteur").get("/api/v1/alerts/stats?days=abc").status_code == 400


def test_statistiques_sans_alerte_resolue(env):
    client, _, _ = env
    assert client("lecteur").get("/api/v1/alerts/stats").get_json()["mttr_minutes"] is None


# ------------------------------------------------------------------ actions
def test_acquitter_puis_resoudre(env):
    client, db, add = env
    alert_id = add()
    analyst = client("analyste")
    r = analyst.post(f"/api/v1/alerts/{alert_id}/acknowledge")
    assert r.status_code == 200 and r.get_json()["status"] == "acknowledged"
    assert r.get_json()["acknowledged_by"] == "test"
    r = analyst.post(f"/api/v1/alerts/{alert_id}/resolve")
    assert r.get_json()["status"] == "resolved" and r.get_json()["resolved_by"] == "test"
    assert r.get_json()["rule_id"] == "r1"


def test_transitions_interdites(env):
    client, db, add = env
    resolved, acked = add(status="resolved"), add(status="acknowledged")
    analyst = client("analyste")
    for action in ("acknowledge", "resolve", "snooze"):
        assert analyst.post(f"/api/v1/alerts/{resolved}/{action}").status_code == 409
    assert analyst.post(f"/api/v1/alerts/{acked}/acknowledge").status_code == 409
    assert status_of(db, resolved) == "resolved"


def test_pause_et_reveil(env):
    client, db, add = env
    alert_id = add()
    r = client("analyste").post(f"/api/v1/alerts/{alert_id}/snooze", json={"minutes": 15})
    assert r.status_code == 200 and r.get_json()["status"] == "snoozed"
    until = next(d for d in db[ALERTS].docs if str(d["_id"]) == alert_id)["snoozed_until"]
    assert wake_snoozed(db, until - timedelta(minutes=1)) == 0 and status_of(db, alert_id) == "snoozed"
    assert wake_snoozed(db, until + timedelta(seconds=1)) == 1 and status_of(db, alert_id) == "open"
    assert wake_snoozed(db, until + timedelta(hours=1)) == 0


def test_pause_par_defaut_et_validation(env):
    client, _, add = env
    analyst = client("analyste")
    assert analyst.post(f"/api/v1/alerts/{add()}/snooze").status_code == 200  # 60 minutes par défaut
    for bad in (0, 1441, "10", True, 1.5):
        assert analyst.post(f"/api/v1/alerts/{add()}/snooze", json={"minutes": bad}).status_code == 400


def test_pause_levee_par_un_acquittement(env):
    client, db, add = env
    alert_id = add(status="snoozed", snoozed_until=NOW + timedelta(hours=1))
    r = client("admin").post(f"/api/v1/alerts/{alert_id}/acknowledge")
    assert r.get_json()["status"] == "acknowledged" and r.get_json()["snoozed_until"] is None


@pytest.mark.parametrize("alert_id", ["pas-un-id", "64b64b64b64b64b64b64b64b"])
def test_alerte_introuvable(env, alert_id):
    client, _, _ = env
    assert client("analyste").post(f"/api/v1/alerts/{alert_id}/resolve").status_code == 404


def test_droits(env):
    client, db, add = env
    alert_id = add()
    assert client("lecteur").post(f"/api/v1/alerts/{alert_id}/resolve").status_code == 403
    assert client().post(f"/api/v1/alerts/{alert_id}/resolve").status_code == 401
    assert client("lecteur").get("/api/v1/alerts").status_code == 200
    assert status_of(db, alert_id) == "open"


def test_page_alertes(make_client):
    reader = make_client("lecteur").get("/alerts").get_data(as_text=True)
    assert 'id="alerts-body"' in reader and 'data-can-act="false"' in reader and "js/alerts.js" in reader
    assert 'data-can-act="true"' in make_client("analyste").get("/alerts").get_data(as_text=True)
