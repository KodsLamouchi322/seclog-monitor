"""Journal d'audit (US09) : ce qui est enregistré, avec quels champs, et ce qui ne l'est jamais."""
import pytest
from fakes import FakeDb
from pymongo.errors import ServerSelectionTimeoutError

from app import audit
from app.audit import record

RULE = {"name": "Brute force", "type": "failed_logins_by_ip", "severity": "high", "window_minutes": 15,
        "block_ip": True, "params": {"threshold": 5}}


def actions(store):
    return [d["action"] for d in store["audit_log"].docs]


# ----------------------------------------------------------------- le module lui-même
def test_une_ligne_complete(audit_store):
    record("user.create", target="marie", detail={"role": "analyste"}, actor="admin", role="admin")
    (doc,) = audit_store["audit_log"].docs
    assert doc["actor"] == "admin" and doc["role"] == "admin" and doc["action"] == "user.create"
    assert doc["category"] == "admin" and doc["target"] == "marie" and doc["result"] == "success"
    assert doc["detail"] == {"role": "analyste"} and doc["at"].tzinfo is not None
    assert doc["ip"] is None  # hors requête : pas d'adresse IP


def test_action_ou_resultat_inconnu_refuse(audit_store):
    with pytest.raises(ValueError):
        record("n.importe.quoi")
    with pytest.raises(ValueError):
        record("user.create", result="peut-etre")
    assert audit_store["audit_log"].docs == []


def test_cible_trop_longue_tronquee(audit_store):
    record("access.denied", target="/" + "a" * 500, result="denied")
    assert len(audit_store["audit_log"].docs[0]["target"]) == audit.MAX_TARGET


def test_panne_mongodb_ne_bloque_pas_l_action(monkeypatch):
    class Broken(FakeDb):
        def __getitem__(self, name):
            raise ServerSelectionTimeoutError("mongo down")
    errors = []
    monkeypatch.setattr("app.audit.get_db", lambda: Broken())
    # le logger de l'appli ne passe pas par caplog : on intercepte l'appel directement
    monkeypatch.setattr(audit.log, "error", lambda *args: errors.append(args))
    record("user.create", target="marie", actor="admin")  # aucune exception
    assert len(errors) == 1 and "non enregistrée" in errors[0][0]


def test_chaque_action_a_une_categorie_connue():
    assert {cat for cat, _ in audit.ACTIONS.values()} <= set(audit.CATEGORIES)


def test_iso_ajoute_le_fuseau_utc():
    from datetime import datetime
    assert audit.iso(datetime(2026, 12, 1, 8, 30)) == "2026-12-01T08:30:00+00:00"
    assert audit.iso(None) is None


# ----------------------------------------------------------------- règles d'alerte (configuration)
def test_regles_creation_modification_activation_suppression(make_client, monkeypatch, audit_store):
    db = FakeDb()
    monkeypatch.setattr("app.rules.get_db", lambda: db)
    admin = make_client("admin")
    rule_id = admin.post("/api/v1/rules", json=RULE).get_json()["id"]
    assert admin.put(f"/api/v1/rules/{rule_id}", json={**RULE, "severity": "critical"}).status_code == 200
    assert admin.patch(f"/api/v1/rules/{rule_id}", json={"enabled": False}).status_code == 200
    assert admin.delete(f"/api/v1/rules/{rule_id}").status_code == 200
    assert actions(audit_store) == ["rule.create", "rule.update", "rule.toggle", "rule.delete"]
    docs = audit_store["audit_log"].docs
    assert all(d["category"] == "config" and d["actor"] == "test" and d["role"] == "admin"
               and d["ip"] == "127.0.0.1" for d in docs)
    assert docs[0]["detail"]["name"] == "Brute force" and docs[2]["detail"] == {"enabled": False}
    assert docs[3]["detail"]["name"] == "Brute force"  # le nom est relu avant la suppression


def test_regle_invalide_ou_inconnue_ne_laisse_aucune_trace(make_client, monkeypatch, audit_store):
    monkeypatch.setattr("app.rules.get_db", lambda: FakeDb())
    admin = make_client("admin")
    assert admin.post("/api/v1/rules", json={"name": ""}).status_code == 400
    assert admin.delete("/api/v1/rules/000000000000000000000000").status_code == 404
    assert audit_store["audit_log"].docs == []


# ----------------------------------------------------------------- accès sensibles
def test_acces_refuse_est_journalise(make_client, audit_store):
    assert make_client("lecteur").post("/api/v1/rules", json=RULE).status_code == 403
    (doc,) = audit_store["audit_log"].docs
    assert doc["action"] == "access.denied" and doc["result"] == "denied" and doc["category"] == "access"
    assert doc["actor"] == "test" and doc["role"] == "lecteur"
    assert doc["target"] == "/api/v1/rules" and doc["detail"] == {"method": "POST"}


def test_visiteur_non_connecte_n_est_pas_journalise_comme_refus(make_client, audit_store):
    assert make_client().get("/api/v1/stats").status_code == 401
    assert audit_store["audit_log"].docs == []


def test_export_csv_est_journalise_avec_les_seuls_filtres_connus(make_client, monkeypatch, audit_store):
    class Es:
        def search(self, **_kw):
            return {"hits": {"total": {"value": 1}, "hits": [{"_source": {"severity": "high"}}]}}
    monkeypatch.setattr("app.api.get_es", lambda: Es())
    r = make_client("lecteur").get("/api/v1/logs/export?severity=high&$where=1&ip=")
    assert r.status_code == 200
    (doc,) = audit_store["audit_log"].docs
    assert doc["action"] == "export.csv" and doc["target"].startswith("seclog-export-")
    assert doc["detail"] == {"rows": 1, "filters": {"severity": "high"}}  # ni « $where » ni valeur vide


# ----------------------------------------------------------------- connexion et liste noire (pile complète)
def test_connexion_reussie(full_stack):
    assert full_stack.login("analyste")[1].status_code == 200
    (doc,) = full_stack.audit.docs
    assert doc["action"] == "auth.login" and doc["actor"] == "analyste" and doc["role"] == "analyste"
    assert doc["result"] == "success" and doc["ip"] == "127.0.0.1"


def test_echec_de_connexion_sans_mot_de_passe_dans_le_journal(full_stack):
    assert full_stack.login("admin", "Mot-de-passe-faux-1")[1].status_code == 401
    (doc,) = full_stack.audit.docs
    assert doc["action"] == "auth.login_failed" and doc["result"] == "failure" and doc["actor"] == "anonyme"
    assert doc["target"] == "admin"
    assert "Mot-de-passe-faux-1" not in str(doc)


def test_blocage_d_ip_apres_cinq_echecs(full_stack):
    for _ in range(5):
        full_stack.login("admin", "faux", ip="198.51.100.7")
    assert actions({"audit_log": full_stack.audit}).count("auth.login_failed") == 5
    blocked = [d for d in full_stack.audit.docs if d["action"] == "auth.ip_blocked"]
    assert len(blocked) == 1 and blocked[0]["target"] == "198.51.100.7" and blocked[0]["detail"]["failures"] == 5


def test_deblocage_par_un_admin_connecte(full_stack):
    full_stack.redis.setex("seclog:blacklist:198.51.100.9", 600, "1")
    admin, _ = full_stack.login("admin")
    assert admin.delete("/api/v1/blacklist/198.51.100.9").status_code == 200
    doc = full_stack.audit.docs[-1]
    assert doc["action"] == "blacklist.unblock" and doc["actor"] == "admin" and doc["target"] == "198.51.100.9"
    assert doc["category"] == "admin"


def test_deblocage_par_jeton_d_administration(full_stack):
    full_stack.app.config["ADMIN_TOKEN"] = "jeton-de-test"
    full_stack.redis.setex("seclog:blacklist:198.51.100.9", 600, "1")
    client = full_stack.app.test_client()
    r = client.delete("/api/v1/blacklist/198.51.100.9", headers={"X-Admin-Token": "jeton-de-test"})
    assert r.status_code == 200
    doc = full_stack.audit.docs[-1]
    assert doc["actor"] == "admin-token" and "jeton-de-test" not in str(doc)


def test_deblocage_d_une_ip_absente_ne_laisse_aucune_trace(full_stack):
    admin, _ = full_stack.login("admin")
    n = len(full_stack.audit.docs)
    assert admin.delete("/api/v1/blacklist/203.0.113.5").status_code == 404
    assert len(full_stack.audit.docs) == n
