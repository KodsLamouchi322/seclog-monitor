"""Gestion des comptes (US13) : droits, validations, règles de sécurité et effet sur les sessions."""
import pytest
from fakes import FakeDb
from pymongo.errors import DuplicateKeyError, ServerSelectionTimeoutError
from redis.exceptions import ConnectionError as RedisConnectionError
from werkzeug.security import check_password_hash

NEW = {"username": "marie", "email": "Marie@Seclog.local", "role": "analyste"}


@pytest.fixture
def env(make_client, monkeypatch, audit_store):
    """Client connecté sous le nom « test » (admin) ; la base contient test et paul (lecteur)."""
    db = FakeDb()
    monkeypatch.setattr("app.users_api.get_db", lambda: db)
    monkeypatch.setattr("app.users_api.revoke_user_sessions", lambda username: 0)
    db["users"].insert_one({"username": "test", "email": "test@seclog.local", "role": "admin", "active": True,
                            "password_hash": "x"})
    db["users"].insert_one({"username": "paul", "email": "paul@seclog.local", "role": "lecteur",
                            "password_hash": "x"})  # ancien compte sans champ « active » : actif
    return make_client, db, audit_store["audit_log"]


def user(db, name):
    return db["users"].find_one({"username": name})


# ----------------------------------------------------------------- droits
@pytest.mark.parametrize("role", ["lecteur", "analyste"])
def test_reserve_aux_admins(env, role):
    make_client, _, audit = env
    client = make_client(role)
    assert client.get("/api/v1/users").status_code == 403  # même la lecture
    assert client.post("/api/v1/users", json=NEW).status_code == 403
    assert client.patch("/api/v1/users/paul", json={"active": False}).status_code == 403
    assert client.post("/api/v1/users/paul/password-reset").status_code == 403
    assert client.get("/admin", headers={"Accept": "text/html"}).status_code == 403
    assert all(d["action"] == "access.denied" for d in audit.docs) and len(audit.docs) == 5


def test_visiteur_non_connecte(env):
    make_client, _, _ = env
    visitor = make_client()
    assert visitor.get("/api/v1/users").status_code == 401
    assert visitor.get("/admin", headers={"Accept": "text/html"}).status_code == 302


def test_page_d_administration_pour_les_admins(env):
    make_client, _, _ = env
    html = make_client("admin").get("/admin").get_data(as_text=True)
    assert "Utilisateurs" in html and "Adresses IP bloquées" in html and 'data-me="test"' in html
    assert "/admin" in make_client("admin").get("/").get_data(as_text=True)  # lien dans le menu
    assert 'href="/admin"' not in make_client("analyste").get("/").get_data(as_text=True)


# ----------------------------------------------------------------- liste
def test_liste_sans_hash_et_triee(env):
    make_client, _, _ = env
    r = make_client("admin").get("/api/v1/users")
    assert [u["username"] for u in r.get_json()["results"]] == ["paul", "test"]
    assert r.get_json()["results"][0]["active"] is True  # champ absent = actif
    assert "password" not in r.get_data(as_text=True)


# ----------------------------------------------------------------- création
def test_creation_avec_mot_de_passe_temporaire(env):
    make_client, db, audit = env
    r = make_client("admin").post("/api/v1/users", json=NEW)
    assert r.status_code == 201
    body = r.get_json()
    assert body["username"] == "marie" and body["email"] == "marie@seclog.local" and body["active"] is True
    assert len(body["temporary_password"]) >= 10 and "password_hash" not in body
    stored = user(db, "marie")
    assert check_password_hash(stored["password_hash"], body["temporary_password"])
    assert stored["created_by"] == "test" and stored["role"] == "analyste"
    (doc,) = audit.docs
    assert doc["action"] == "user.create" and doc["target"] == "marie" and doc["detail"]["password_generated"] is True
    assert body["temporary_password"] not in str(doc)


def test_creation_avec_mot_de_passe_choisi_jamais_renvoye(env):
    make_client, db, audit = env
    r = make_client("admin").post("/api/v1/users", json={**NEW, "password": "Choisi-par-l-admin-1"})
    assert r.status_code == 201 and "temporary_password" not in r.get_json()
    assert "Choisi-par-l-admin-1" not in r.get_data(as_text=True) + str(audit.docs)
    assert check_password_hash(user(db, "marie")["password_hash"], "Choisi-par-l-admin-1")
    assert audit.docs[0]["detail"]["password_generated"] is False


@pytest.mark.parametrize("change", [
    {"username": "a b"}, {"username": "ab"}, {"username": "x" * 33}, {"username": "../etc"}, {"username": 12},
    {"username": {"$ne": None}}, {"email": "pas-un-email"}, {"email": "a@b"}, {"email": None}, {"email": ["a@b.c"]},
    {"role": "root"}, {"role": None}, {"role": ["admin"]}, {"password": "court"}, {"password": 1234567890123},
    {"password": "x" * 129},
])
def test_creation_refusee_si_champ_invalide(env, change):
    make_client, db, audit = env
    assert make_client("admin").post("/api/v1/users", json={**NEW, **change}).status_code == 400
    assert user(db, "marie") is None and audit.docs == []


def test_creation_corps_non_json(env):
    make_client, _, _ = env
    assert make_client("admin").post("/api/v1/users", data="x", content_type="text/plain").status_code == 400
    assert make_client("admin").post("/api/v1/users", json=["a"]).status_code == 400


def test_creation_doublons_refuses(env):
    make_client, db, audit = env
    admin = make_client("admin")
    assert admin.post("/api/v1/users", json={**NEW, "username": "paul"}).status_code == 409
    assert admin.post("/api/v1/users", json={**NEW, "email": "PAUL@seclog.local"}).status_code == 409
    assert audit.docs == []


def test_creation_simultanee_tranchee_par_l_index_unique(env, monkeypatch):
    make_client, db, audit = env

    def duplicate(_doc):
        raise DuplicateKeyError("E11000")
    monkeypatch.setattr(db["users"], "insert_one", duplicate)
    assert make_client("admin").post("/api/v1/users", json=NEW).status_code == 409
    assert audit.docs == []


# ----------------------------------------------------------------- modification
def test_changement_de_role(env):
    make_client, db, audit = env
    r = make_client("admin").patch("/api/v1/users/paul", json={"role": "analyste"})
    assert r.status_code == 200 and r.get_json()["role"] == "analyste" and r.get_json()["sessions_revoked"] == 0
    assert user(db, "paul")["role"] == "analyste"
    (doc,) = audit.docs
    assert doc["action"] == "user.role_change" and doc["detail"] == {"from": "lecteur", "to": "analyste"}


def test_changement_d_email(env):
    make_client, db, audit = env
    r = make_client("admin").patch("/api/v1/users/paul", json={"email": "Paul.Nouveau@seclog.local"})
    assert r.status_code == 200 and user(db, "paul")["email"] == "paul.nouveau@seclog.local"
    assert "sessions_revoked" not in r.get_json()  # l'e-mail ne touche pas aux sessions
    assert audit.docs[0]["action"] == "user.update"


def test_email_deja_utilise(env):
    make_client, _, audit = env
    assert make_client("admin").patch("/api/v1/users/paul", json={"email": "test@seclog.local"}).status_code == 409
    assert audit.docs == []


def test_desactivation_puis_reactivation(env):
    make_client, db, audit = env
    admin = make_client("admin")
    off = admin.patch("/api/v1/users/paul", json={"active": False})
    assert off.status_code == 200 and off.get_json()["active"] is False and off.get_json()["sessions_revoked"] == 0
    assert user(db, "paul")["active"] is False
    on = admin.patch("/api/v1/users/paul", json={"active": True})
    assert on.status_code == 200 and on.get_json()["active"] is True and "sessions_revoked" not in on.get_json()
    assert [d["action"] for d in audit.docs] == ["user.disable", "user.enable"]


def test_plusieurs_changements_donnent_plusieurs_lignes_d_audit(env):
    make_client, _, audit = env
    make_client("admin").patch("/api/v1/users/paul", json={"role": "admin", "email": "p@seclog.local", "active": False})
    assert sorted(d["action"] for d in audit.docs) == ["user.disable", "user.role_change", "user.update"]


def test_aucun_changement_aucune_trace(env):
    make_client, _, audit = env
    r = make_client("admin").patch("/api/v1/users/paul", json={"role": "lecteur", "active": True})
    assert r.status_code == 200 and audit.docs == []


def test_un_admin_ne_peut_ni_changer_son_role_ni_se_desactiver(env):
    make_client, db, audit = env
    admin = make_client("admin")  # connecté sous le nom « test »
    assert admin.patch("/api/v1/users/test", json={"role": "lecteur"}).status_code == 409
    assert admin.patch("/api/v1/users/test", json={"active": False}).status_code == 409
    assert user(db, "test")["role"] == "admin" and user(db, "test")["active"] is True and audit.docs == []
    assert admin.patch("/api/v1/users/test", json={"email": "moi@seclog.local"}).status_code == 200  # e-mail : permis


@pytest.mark.parametrize("body", [
    {}, {"password_hash": "x"}, {"username": "autre"}, {"role": "root"}, {"role": 1}, {"active": "oui"},
    {"active": 1}, {"email": "nul"}, {"role": "admin", "inconnu": 1},
])
def test_modification_refusee_si_corps_invalide(env, body):
    make_client, db, audit = env
    before = dict(user(db, "paul"))
    assert make_client("admin").patch("/api/v1/users/paul", json=body).status_code == 400
    assert user(db, "paul") == before and audit.docs == []


def test_compte_inconnu_ou_nom_invalide(env):
    make_client, _, _ = env
    admin = make_client("admin")
    assert admin.patch("/api/v1/users/fantome", json={"active": False}).status_code == 404
    assert admin.patch("/api/v1/users/a$b", json={"active": False}).status_code == 404
    assert admin.post("/api/v1/users/fantome/password-reset").status_code == 404


def test_corps_non_json_pour_la_modification(env):
    make_client, _, _ = env
    assert make_client("admin").patch("/api/v1/users/paul", data="x", content_type="text/plain").status_code == 400


# ----------------------------------------------------------------- mot de passe
def test_reinitialisation_du_mot_de_passe(env):
    make_client, db, audit = env
    r = make_client("admin").post("/api/v1/users/paul/password-reset")
    body = r.get_json()
    assert r.status_code == 200 and body["username"] == "paul" and len(body["temporary_password"]) >= 10
    assert check_password_hash(user(db, "paul")["password_hash"], body["temporary_password"])
    (doc,) = audit.docs
    assert doc["action"] == "user.password_reset" and body["temporary_password"] not in str(doc)


# ----------------------------------------------------------------- pannes
def test_redis_en_panne_le_compte_est_quand_meme_desactive(env, monkeypatch):
    make_client, db, _ = env

    def down(_username):
        raise RedisConnectionError("redis down")
    monkeypatch.setattr("app.users_api.revoke_user_sessions", down)
    r = make_client("admin").patch("/api/v1/users/paul", json={"active": False})
    assert r.status_code == 200 and r.get_json()["sessions_revoked"] is None and "warning" in r.get_json()
    assert user(db, "paul")["active"] is False


def test_mongodb_en_panne(env, monkeypatch):
    make_client, _, _ = env

    def down():
        raise ServerSelectionTimeoutError("mongo down")
    monkeypatch.setattr("app.users_api.get_db", down)
    assert make_client("admin").get("/api/v1/users").status_code == 503


# ----------------------------------------------------------------- effet réel sur les sessions (fakeredis)
def test_desactivation_ferme_la_session_et_bloque_la_connexion(full_stack):
    admin, _ = full_stack.login("admin")
    paul, _ = full_stack.login("analyste")
    assert paul.get("/auth/me").status_code == 200
    r = admin.patch("/api/v1/users/analyste", json={"active": False})
    assert r.status_code == 200 and r.get_json()["sessions_revoked"] == 1
    assert paul.get("/auth/me").status_code == 401  # session fermée tout de suite
    refused = full_stack.login("analyste")[1]
    assert refused.status_code == 403 and refused.get_json()["error"] == "account_disabled"
    assert "Set-Cookie" not in refused.headers
    assert admin.patch("/api/v1/users/analyste", json={"active": True}).status_code == 200
    assert full_stack.login("analyste")[1].status_code == 200


def test_compte_desactive_ne_compte_pas_comme_un_echec_de_force_brute(full_stack):
    full_stack.db["users"].update_one({"username": "lecteur"}, {"$set": {"active": False}})
    for _ in range(6):
        assert full_stack.login("lecteur", ip="198.51.100.20")[1].status_code == 403
    assert full_stack.redis.ttl("seclog:blacklist:198.51.100.20") == -2  # l'IP n'est pas bloquée
    refus = [d for d in full_stack.audit.docs if d["action"] == "auth.login_failed"]
    assert len(refus) == 6 and refus[0]["result"] == "denied" and refus[0]["detail"]["reason"] == "compte désactivé"


def test_changement_de_role_ferme_la_session(full_stack):
    admin, _ = full_stack.login("admin")
    analyste, _ = full_stack.login("analyste")
    assert admin.patch("/api/v1/users/analyste", json={"role": "lecteur"}).status_code == 200
    assert analyste.get("/auth/me").status_code == 401  # il doit se reconnecter avec son nouveau rôle
    client, resp = full_stack.login("analyste")
    assert resp.status_code == 200 and client.get("/auth/me").get_json()["role"] == "lecteur"


def test_reinitialisation_remplace_le_mot_de_passe_et_ferme_les_sessions(full_stack):
    admin, _ = full_stack.login("admin")
    lecteur, _ = full_stack.login("lecteur")
    temporary = admin.post("/api/v1/users/lecteur/password-reset").get_json()["temporary_password"]
    assert lecteur.get("/auth/me").status_code == 401
    assert full_stack.login("lecteur")[1].status_code == 401  # ancien mot de passe refusé
    assert full_stack.login("lecteur", temporary)[1].status_code == 200


def test_les_sessions_des_autres_utilisateurs_ne_sont_pas_touchees(full_stack):
    admin, _ = full_stack.login("admin")
    analyste, _ = full_stack.login("analyste")
    lecteur, _ = full_stack.login("lecteur")
    admin.patch("/api/v1/users/lecteur", json={"active": False})
    assert lecteur.get("/auth/me").status_code == 401
    assert analyste.get("/auth/me").status_code == 200 and admin.get("/auth/me").status_code == 200


def test_nouveau_compte_peut_se_connecter_avec_son_mot_de_passe_temporaire(full_stack):
    admin, _ = full_stack.login("admin")
    created = admin.post("/api/v1/users", json=NEW).get_json()
    client, resp = full_stack.login("marie", created["temporary_password"])
    assert resp.status_code == 200 and client.get("/auth/me").get_json()["role"] == "analyste"
    assert client.get("/api/v1/users").status_code == 403  # analyste : pas d'administration
