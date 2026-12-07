"""Tests de sécurité de l'authentification et parcours complet (E2E) avec un vrai Redis simulé (fakeredis)."""
import io
import re
from datetime import datetime, timezone

import fakeredis
import pytest
from fakes import FakeDb
from werkzeug.security import generate_password_hash

from app import create_app
from app.alert_engine import ALERTS, run_cycle
from app.notifier import Notifier, send_pending

PASSWORDS = {"admin": "Admin-pass-1", "analyste": "Analyste-pass-1", "lecteur": "Lecteur-pass-1"}
ATTACKER = "185.220.101.45"
CSV = "timestamp,source_ip,event_type,result,severity\n2026-11-12T10:00:00Z,1.2.3.4,authentication,failure,high\n"


@pytest.fixture
def stack(monkeypatch, tmp_path):
    """Application complète : sessions, limiteur, liste noire et cache sur fakeredis ; MongoDB simulé."""
    redis, db = fakeredis.FakeStrictRedis(decode_responses=True), FakeDb()
    for target in ("app.cache.get_redis", "app.ratelimit.get_redis", "app.auth.get_redis", "app.sessions.get_redis"):
        monkeypatch.setattr(target, lambda: redis)
    for target in ("app.auth.get_db", "app.api.get_db", "app.upload.get_db", "app.rules.get_db",
                   "app.alerts_api.get_db"):
        monkeypatch.setattr(target, lambda: db)
    for name, password in PASSWORDS.items():
        db["users"].insert_one({"username": name, "role": name, "email": f"{name}@seclog.local",
                                "password_hash": generate_password_hash(password)})
    app = create_app()
    app.config.update(TESTING=True, UPLOAD_FOLDER=str(tmp_path))
    return app, db, redis


def login(app, name, password=None, remote_addr="127.0.0.1"):
    client = app.test_client()
    resp = client.post("/auth/login", json={"username": name, "password": password or PASSWORDS[name]},
                       environ_overrides={"REMOTE_ADDR": remote_addr})
    return client, resp


# ----------------------------------------------------- sécurité de la connexion
def test_cookie_de_session_httponly_samesite(stack):
    _, resp = login(stack[0], "lecteur")
    cookie = resp.headers["Set-Cookie"]
    assert cookie.startswith("seclog_sid=") and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "lecteur" not in cookie  # identifiant opaque : aucune donnée utilisateur dans le cookie


def test_cookie_secure_derriere_https(stack):
    app = stack[0]
    app.config["SID_COOKIE_SECURE"] = True
    assert "Secure" in login(app, "lecteur")[1].headers["Set-Cookie"]


def test_pas_d_enumeration_des_comptes(stack):
    app = stack[0]
    unknown = login(app, "fantome", "n'importe-quoi", remote_addr="10.0.0.1")[1]
    wrong = login(app, "admin", "mauvais-mot-de-passe", remote_addr="10.0.0.2")[1]
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.get_json()["message"] == wrong.get_json()["message"]
    assert unknown.get_json()["error"] == wrong.get_json()["error"]


@pytest.mark.parametrize("payload", [
    {"username": {"$ne": None}, "password": "x"},
    {"username": {"$gt": ""}, "password": {"$ne": None}},
    {"username": ["admin"], "password": "x"},
    {"username": "admin", "password": ["Admin-pass-1"]},
    {"username": "", "password": ""},
    {},
])
def test_injection_d_operateurs_et_types_invalides_refuses(stack, payload):
    resp = stack[0].test_client().post("/auth/login", json=payload)
    assert resp.status_code == 400 and "Set-Cookie" not in resp.headers


def test_corps_non_json_refuse(stack):
    resp = stack[0].test_client().post("/auth/login", data="username=admin", content_type="text/plain")
    assert resp.status_code == 400


def test_force_brute_bloque_l_adresse_meme_avec_le_bon_mot_de_passe(stack):
    app, _, redis = stack
    codes = [login(app, "admin", "faux", remote_addr="198.51.100.7")[1].status_code for _ in range(5)]
    assert codes[:4] == [401] * 4 and codes[4] in (401, 403)
    assert login(app, "admin", remote_addr="198.51.100.7")[1].status_code == 403  # bon mot de passe, IP bloquée
    assert login(app, "admin", remote_addr="198.51.100.8")[1].status_code == 200  # une autre IP n'est pas touchée
    assert redis.ttl("seclog:blacklist:198.51.100.7") > 0  # blocage temporaire


def test_succes_remet_le_compteur_d_echecs_a_zero(stack):
    app = stack[0]
    for _ in range(3):
        login(app, "admin", "faux", remote_addr="198.51.100.9")
    assert login(app, "admin", remote_addr="198.51.100.9")[1].status_code == 200
    for _ in range(3):
        assert login(app, "admin", "faux", remote_addr="198.51.100.9")[1].status_code == 401


def test_la_reponse_n_expose_ni_hash_ni_mot_de_passe(stack):
    client, resp = login(stack[0], "analyste")
    for text in (resp.get_data(as_text=True), client.get("/auth/me").get_data(as_text=True)):
        assert "password" not in text.lower() and "pbkdf2" not in text and "scrypt" not in text


def test_session_falsifiee_ou_apres_deconnexion_refusee(stack):
    app = stack[0]
    assert app.test_client().get("/api/v1/stats", headers={"Cookie": "seclog_sid=forge"}).status_code == 401
    client, resp = login(app, "analyste")
    sid = re.search(r"seclog_sid=([^;]+)", resp.headers["Set-Cookie"]).group(1)
    assert client.get("/auth/me").status_code == 200
    assert client.post("/auth/logout").status_code == 200
    replay = app.test_client().get("/auth/me", headers={"Cookie": f"seclog_sid={sid}"})
    assert replay.status_code == 401  # l'ancien identifiant ne vaut plus rien


def test_nouvel_identifiant_a_chaque_connexion(stack):
    app = stack[0]
    first = re.search(r"seclog_sid=([^;]+)", login(app, "lecteur")[1].headers["Set-Cookie"]).group(1)
    second = re.search(r"seclog_sid=([^;]+)", login(app, "lecteur")[1].headers["Set-Cookie"]).group(1)
    assert first != second and len(first) >= 32


def test_limiteur_de_debit(stack):
    client = login(stack[0], "lecteur")[0]
    codes = [client.get("/auth/me", environ_overrides={"REMOTE_ADDR": "203.0.113.5"}).status_code for _ in range(70)]
    assert 429 in codes and codes[0] == 200


def test_en_tetes_anti_sniffing_sur_les_reponses_de_connexion(stack):
    resp = login(stack[0], "lecteur")[1]
    assert resp.headers["X-Content-Type-Options"] == "nosniff" and resp.headers["X-Frame-Options"] == "SAMEORIGIN"


# ------------------------------------------------------------ parcours E2E
class FakeEs:
    def search(self, **kwargs):
        buckets = [{"key": ATTACKER, "doc_count": 12}]
        return {"hits": {"total": {"value": 12}}, "aggregations": {"by_ip": {"buckets": buckets}}}


class RecordingChannel:
    name = "email"

    def __init__(self):
        self.sent = []

    def send(self, subject, text):
        self.sent.append((subject, text))


def test_parcours_complet_de_l_import_a_la_resolution(stack, monkeypatch):
    app, db, redis = stack
    monkeypatch.setattr("app.api.run_search", lambda es, params: {"total": 1, "took_ms": 2, "results": [{"id": "x"}]})
    monkeypatch.setattr("app.api.get_es", lambda: None)

    # 1. un visiteur n'accède à rien
    assert app.test_client().get("/api/v1/files").status_code == 401

    # 2. l'analyste importe un fichier, le retrouve dans la liste et lance une recherche
    analyst, _ = login(app, "analyste")
    upload = analyst.post("/upload", data={"file": (io.BytesIO(CSV.encode()), "logs.csv")},
                          content_type="multipart/form-data")
    assert upload.status_code == 201 and upload.get_json()["status"] == "pending"
    assert analyst.get("/api/v1/files").get_json()["total"] == 1
    assert analyst.get("/api/v1/logs?severity=high").get_json()["total"] == 1
    assert analyst.get("/api/v1/searches").get_json()["results"][0]["criteria"] == {"severity": "high"}

    # 3. seul l'admin crée une règle d'alerte (blocage automatique de l'IP)
    rule = {"name": "Brute force", "type": "failed_logins_by_ip", "severity": "critical", "block_ip": True,
            "params": {"threshold": 5}}
    assert analyst.post("/api/v1/rules", json=rule).status_code == 403
    admin, _ = login(app, "admin")
    assert admin.post("/api/v1/rules", json=rule).status_code == 201

    # 4. le worker évalue la règle : alerte créée, IP bloquée, notification envoyée
    summary = run_cycle(db, FakeEs(), redis, now=datetime.now(timezone.utc))
    assert summary["alerts"] == 1 and summary["blocked"] == 1
    assert redis.exists("seclog:blacklist:" + ATTACKER)
    channel = RecordingChannel()
    assert send_pending(db, Notifier([channel]), base_url="https://seclog.example")["alerts"] == 1
    assert ATTACKER in channel.sent[0][1] and "dont 1 critique" in channel.sent[0][0]
    assert db[ALERTS].docs[0]["notified"] is True

    # 5. l'adresse bloquée ne peut plus se connecter ; l'admin voit la liste noire
    assert login(app, "lecteur", remote_addr=ATTACKER)[1].status_code == 403
    assert [i["ip"] for i in admin.get("/api/v1/blacklist").get_json()["items"]] == [ATTACKER]

    # 6. l'analyste traite l'alerte : acquittement puis résolution, les indicateurs suivent
    assert analyst.get("/api/v1/alerts/stats").get_json()["critical_open"] == 1
    alert_id = analyst.get("/api/v1/alerts?status=open").get_json()["results"][0]["id"]
    assert analyst.post(f"/api/v1/alerts/{alert_id}/acknowledge").get_json()["status"] == "acknowledged"
    assert analyst.post(f"/api/v1/alerts/{alert_id}/resolve").get_json()["status"] == "resolved"
    stats = analyst.get("/api/v1/alerts/stats").get_json()
    assert stats["critical_open"] == 0 and stats["counts"]["resolved"] == 1 and stats["mttr_minutes"] is not None

    # 7. le lecteur consulte mais ne peut pas agir
    reader, _ = login(app, "lecteur")
    assert reader.get("/api/v1/alerts").status_code == 200
    assert reader.post(f"/api/v1/alerts/{alert_id}/resolve").status_code == 403

    # 8. l'admin débloque l'adresse
    assert admin.delete(f"/api/v1/blacklist/{ATTACKER}").status_code == 200
    assert login(app, "lecteur", remote_addr=ATTACKER)[1].status_code == 200
