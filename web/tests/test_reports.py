"""Rapport de conformité mensuel (US09) : droits, période, contenu, lecture seule, export CSV."""
from datetime import datetime, timezone

import pytest
from fakes import FakeDb
from pymongo.errors import ServerSelectionTimeoutError

from app import reports
from app.audit import ACTIONS


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


@pytest.fixture
def env(make_client, monkeypatch):
    """Une seule base simulée pour le journal d'audit et les alertes ; « maintenant » = 15 décembre 2026."""
    db = FakeDb()
    monkeypatch.setattr("app.reports.get_db", lambda: db)
    monkeypatch.setattr("app.audit.get_db", lambda: db)
    monkeypatch.setattr("app.reports._now", lambda: utc(2026, 12, 15, 10, 0))

    def audit(action, at, actor="admin", role="admin", target=None, result="success", detail=None, ip="10.0.0.1"):
        db["audit_log"].insert_one({"at": at, "actor": actor, "role": role, "action": action,
                                    "category": ACTIONS[action][0], "target": target, "detail": detail or {},
                                    "result": result, "ip": ip})

    def alert(severity, status, at, blocked=False):
        db["alerts"].insert_one({"severity": severity, "status": status, "created_at": at, "blocked": blocked,
                                 "rule_name": "R", "key": "1.2.3.4"})
    return make_client, db, audit, alert


def report(client, month="2026-11"):
    r = client.get(f"/api/v1/reports/compliance?month={month}")
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


@pytest.fixture
def november(env):
    """Un mois de novembre bien rempli, plus des lignes d'octobre et de décembre qui ne doivent PAS compter."""
    make_client, db, audit, alert = env
    audit("user.create", utc(2026, 11, 3, 9), target="marie", detail={"role": "analyste"})
    audit("user.role_change", utc(2026, 11, 4, 9), target="marie", detail={"from": "analyste", "to": "admin"})
    audit("blacklist.unblock", utc(2026, 11, 5, 9), target="203.0.113.5")
    audit("rule.create", utc(2026, 11, 6, 9), target="r1", detail={"name": "Brute force"})
    audit("rule.delete", utc(2026, 11, 7, 9), target="r1")
    audit("auth.login", utc(2026, 11, 8, 9), actor="admin", role="admin")
    audit("auth.login", utc(2026, 11, 8, 10), actor="lecteur", role="lecteur")
    audit("auth.login", utc(2026, 11, 8, 11), actor="lecteur", role="lecteur")
    audit("auth.login_failed", utc(2026, 11, 9, 9), actor="anonyme", role=None, target="admin", result="failure")
    audit("auth.login_failed", utc(2026, 11, 9, 10), actor="anonyme", role=None, target="admin", result="failure")
    audit("auth.ip_blocked", utc(2026, 11, 9, 11), actor="anonyme", role=None, target="198.51.100.7", result="denied")
    audit("access.denied", utc(2026, 11, 10, 9), actor="lecteur", role="lecteur", target="/admin", result="denied")
    audit("export.csv", utc(2026, 11, 11, 9), actor="analyste", role="analyste", target="seclog-export.csv")
    audit("user.create", utc(2026, 10, 31, 23, 59, 59), target="octobre")   # hors période
    audit("user.create", utc(2026, 12, 1, 0, 0, 0), target="decembre")      # hors période : fin exclue
    alert("critical", "open", utc(2026, 11, 12), blocked=True)
    alert("critical", "resolved", utc(2026, 11, 13))
    alert("high", "acknowledged", utc(2026, 11, 14), blocked=True)
    alert("medium", "snoozed", utc(2026, 11, 15))
    alert("low", "resolved", utc(2026, 11, 16))
    alert("critical", "open", utc(2026, 12, 2))                             # hors période
    return env


# ----------------------------------------------------------------- droits et lecture seule
def test_reserve_aux_analystes_et_admins(november):
    make_client, db, *_ = november
    for role in ("analyste", "admin"):
        client = make_client(role)
        assert client.get("/reports").status_code == 200
        assert client.get("/api/v1/reports/compliance?month=2026-11").status_code == 200
        assert client.get("/api/v1/reports/compliance/export?month=2026-11").status_code == 200
    reader = make_client("lecteur")
    assert reader.get("/api/v1/reports/compliance").status_code == 403
    assert reader.get("/api/v1/reports/compliance/export").status_code == 403
    assert reader.get("/reports", headers={"Accept": "text/html"}).status_code == 403
    visitor = make_client()
    assert visitor.get("/api/v1/reports/compliance").status_code == 401
    assert visitor.get("/reports", headers={"Accept": "text/html"}).status_code == 302


def test_acces_refuse_au_rapport_est_journalise(november):
    make_client, db, *_ = november
    before = db["audit_log"].count_documents({"action": "access.denied"})
    make_client("lecteur").get("/api/v1/reports/compliance")
    assert db["audit_log"].count_documents({"action": "access.denied"}) == before + 1


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
@pytest.mark.parametrize("path", ["/api/v1/reports/compliance", "/api/v1/reports/compliance/export"])
def test_aucune_ecriture_possible(november, method, path):
    make_client, db, *_ = november
    docs_before = (len(db["audit_log"].docs), len(db["alerts"].docs))
    r = getattr(make_client("admin"), method)(path + "?month=2026-11", json={"month": "2026-11"})
    assert r.status_code == 405
    assert (len(db["audit_log"].docs), len(db["alerts"].docs)) == docs_before


# ----------------------------------------------------------------- contenu
def test_resume_et_sections_du_mois(november):
    make_client, *_ = november
    data = report(make_client("analyste"))
    assert data["month"] == "2026-11" and data["read_only"] is True and data["generated_by"] == "test"
    assert data["period"] == {"from": "2026-11-01T00:00:00+00:00", "to": "2026-12-01T00:00:00+00:00"}
    assert data["summary"] == {
        "admin_actions": 3, "config_changes": 2, "sensitive_access": 8, "alerts": 5, "critical_alerts": 2,
        "logins": 3, "admin_logins": 1, "failed_logins": 2, "ip_blocks": 1, "access_denied": 1}
    admin = data["audit"]["admin"]
    assert admin["label"] == "Actions d'administration" and admin["total"] == 3 and admin["truncated"] is False
    assert {i["action"]: i["count"] for i in admin["by_action"]} == {
        "user.create": 1, "user.role_change": 1, "blacklist.unblock": 1}
    assert data["audit"]["config"]["total"] == 2


def test_la_periode_exclut_octobre_et_decembre(november):
    make_client, *_ = november
    targets = {e["target"] for e in report(make_client("admin"))["audit"]["admin"]["events"]}
    assert "octobre" not in targets and "decembre" not in targets
    december = report(make_client("admin"), "2026-12")
    assert december["audit"]["admin"]["total"] == 1 and december["audit"]["admin"]["events"][0]["target"] == "decembre"
    assert report(make_client("admin"), "2026-10")["audit"]["admin"]["events"][0]["target"] == "octobre"


def test_lignes_les_plus_recentes_d_abord_avec_libelles(november):
    make_client, *_ = november
    events = report(make_client("admin"))["audit"]["admin"]["events"]
    assert [e["target"] for e in events] == ["203.0.113.5", "marie", "marie"]
    assert events[0]["label"] == "Déblocage manuel d'une adresse IP" and events[0]["at"].startswith("2026-11-05")
    assert events[1]["action"] == "user.role_change" and events[1]["detail"] == {"from": "analyste", "to": "admin"}


def test_connexions_reussies_comptees_mais_pas_listees(november):
    make_client, *_ = november
    access = report(make_client("admin"))["audit"]["access"]
    assert "auth.login" not in {e["action"] for e in access["events"]}
    assert {i["action"]: i["count"] for i in access["by_action"]}["auth.login"] == 3
    assert access["total"] == 8 and access["listed_total"] == 5 and len(access["events"]) == 5


def test_alertes_par_gravite_et_par_statut(november):
    make_client, *_ = november
    alerts = report(make_client("admin"))["alerts"]
    assert alerts["total"] == 5
    assert alerts["by_severity"] == {"low": 1, "medium": 1, "high": 1, "critical": 2}
    assert alerts["by_status"] == {"open": 1, "acknowledged": 1, "snoozed": 1, "resolved": 2}
    assert alerts["blocked_ips"] == 2
    assert alerts["critical_unresolved"] == 1  # la critique résolue ne compte pas


def test_mois_vide(env):
    make_client, *_ = env
    data = report(make_client("admin"), "2026-01")
    assert all(v == 0 for v in data["summary"].values())
    assert all(s["events"] == [] and s["by_action"] == [] for s in data["audit"].values())
    assert data["alerts"]["by_severity"] == {"low": 0, "medium": 0, "high": 0, "critical": 0}


def test_aucun_identifiant_interne_dans_la_reponse(november):
    make_client, *_ = november
    text = make_client("admin").get("/api/v1/reports/compliance?month=2026-11").get_data(as_text=True)
    assert "_id" not in text and "password" not in text.lower()


def test_liste_tronquee_mais_total_exact(november, monkeypatch):
    make_client, *_ = november
    monkeypatch.setattr(reports, "EVENTS_LIMIT", 2)
    admin = report(make_client("admin"))["audit"]["admin"]
    assert admin["total"] == 3 and admin["listed_total"] == 3 and len(admin["events"]) == 2
    assert admin["truncated"] is True


# ----------------------------------------------------------------- mois demandé
def test_mois_par_defaut_est_le_mois_en_cours(env):
    make_client, *_ = env
    assert report(make_client("admin"), "")["month"] == "2026-12"
    assert make_client("admin").get("/api/v1/reports/compliance").get_json()["month"] == "2026-12"


@pytest.mark.parametrize("month", ["2026-13", "2026-00", "abc", "1999-12", "2101-01", "2026-1", "2026-11-01",
                                   "../etc", "2026-11 ", "20261", "2026/11", "%24ne"])
def test_mois_invalide_refuse(env, month):
    make_client, *_ = env
    for path in ("/api/v1/reports/compliance", "/api/v1/reports/compliance/export"):
        r = make_client("admin").get(f"{path}?month={month}")
        assert r.status_code == 400 and "AAAA-MM" in r.get_json()["error"]


def test_passage_d_annee_en_decembre(env):
    _, _, audit, _ = env
    make_client = env[0]
    audit("user.create", utc(2026, 12, 31, 23, 59), target="fin-d-annee")
    audit("user.create", utc(2027, 1, 1, 0, 0), target="debut-d-annee")
    data = report(make_client("admin"), "2026-12")
    assert data["period"]["to"] == "2027-01-01T00:00:00+00:00"
    assert [e["target"] for e in data["audit"]["admin"]["events"]] == ["fin-d-annee"]


# ----------------------------------------------------------------- la consultation est journalisée
def test_consultation_et_export_laissent_une_trace(november):
    make_client, db, *_ = november
    client = make_client("analyste")
    report(client)
    client.get("/api/v1/reports/compliance/export?month=2026-11")
    views = [d for d in db["audit_log"].docs if d["action"] == "report.view"]
    exports = [d for d in db["audit_log"].docs if d["action"] == "report.export"]
    assert len(views) == 1 and views[0]["actor"] == "test" and views[0]["role"] == "analyste"
    assert views[0]["target"] == "2026-11" and views[0]["category"] == "access"
    assert len(exports) == 1 and exports[0]["detail"] == {"rows": 13}  # 13 lignes en novembre


def test_une_requete_invalide_ne_laisse_aucune_trace(env):
    make_client, db, *_ = env
    make_client("admin").get("/api/v1/reports/compliance?month=oups")
    assert db["audit_log"].docs == []


# ----------------------------------------------------------------- export CSV
def test_export_csv(november):
    make_client, *_ = november
    r = make_client("admin").get("/api/v1/reports/compliance/export?month=2026-11")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert r.headers["Content-Disposition"] == 'attachment; filename="seclog-conformite-2026-11.csv"'
    text = r.get_data(as_text=True)
    assert text.startswith("\ufeff")
    lines = text.lstrip("\ufeff").splitlines()
    assert lines[0] == "date_utc,categorie,action,libelle,acteur,role,cible,resultat,ip,detail"
    assert len(lines) == 1 + 13 and "X-Export-Truncated" not in r.headers
    assert lines[1].startswith("2026-11-03T09:00:00+00:00,admin,user.create,Création de compte,admin,admin,marie")
    assert "octobre" not in text and "decembre" not in text  # ordre chronologique, mois exact


def test_export_csv_neutralise_les_formules(env):
    make_client, _, audit, _ = env
    audit("access.denied", utc(2026, 11, 2), actor="=cmd|' /C calc'!A0", role="lecteur", target="+SUM(1)",
          result="denied")
    text = make_client("admin").get("/api/v1/reports/compliance/export?month=2026-11").get_data(as_text=True)
    assert "'=cmd" in text and "'+SUM(1)" in text
    assert ",=cmd" not in text and ",+SUM" not in text


def test_export_csv_tronque(november, monkeypatch):
    make_client, *_ = november
    monkeypatch.setattr(reports, "EXPORT_MAX", 5)
    r = make_client("admin").get("/api/v1/reports/compliance/export?month=2026-11")
    assert r.headers["X-Export-Truncated"] == "true" and len(r.get_data(as_text=True).splitlines()) == 1 + 5


# ----------------------------------------------------------------- page et pannes
def test_page_et_menu(env):
    make_client, *_ = env
    html = make_client("analyste").get("/reports").get_data(as_text=True)
    assert "Rapport de conformité mensuel" in html and 'type="month"' in html and "js/reports.js" in html
    assert 'href="/reports"' in make_client("analyste").get("/").get_data(as_text=True)
    assert 'href="/reports"' in make_client("admin").get("/").get_data(as_text=True)
    assert 'href="/reports"' not in make_client("lecteur").get("/").get_data(as_text=True)


def test_mongodb_en_panne(env, monkeypatch):
    make_client, *_ = env

    def down():
        raise ServerSelectionTimeoutError("mongo down")
    monkeypatch.setattr("app.reports.get_db", down)
    assert make_client("admin").get("/api/v1/reports/compliance?month=2026-11").status_code == 503
    assert make_client("admin").get("/api/v1/reports/compliance/export?month=2026-11").status_code == 503
