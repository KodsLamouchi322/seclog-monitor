from types import SimpleNamespace

import fakeredis
import pytest
from fakes import FakeDb
from redis.exceptions import ConnectionError as RedisConnectionError
from werkzeug.security import generate_password_hash

from app import create_app

# Modules qui appellent Redis : limiteur de débit, liste noire, sessions et cache.
REDIS_USERS = ("app.cache.get_redis", "app.ratelimit.get_redis", "app.auth.get_redis", "app.sessions.get_redis")


@pytest.fixture(autouse=True)
def no_real_redis(monkeypatch):
    """Les tests ne touchent jamais un vrai Redis (même présent dans le conteneur) : sans cela, le limiteur de
    débit (60 requêtes par minute) répond 429 au bout de quelques dizaines de tests. Le code gère déjà un Redis
    indisponible ; un test qui a besoin d'un Redis le remplace lui-même (voir FakeRedis dans fakes.py)."""
    def unavailable():
        raise RedisConnectionError("Redis désactivé pendant les tests")
    for target in REDIS_USERS:
        monkeypatch.setattr(target, unavailable)


@pytest.fixture(autouse=True)
def audit_store(monkeypatch):
    """Le journal d'audit écrit dans une base simulée (jamais dans un vrai MongoDB, qui ferait attendre 3 s par appel).
    Un test lit les lignes avec `audit_store["audit_log"].docs`."""
    db = FakeDb()
    monkeypatch.setattr("app.audit.get_db", lambda: db)
    return db


@pytest.fixture
def make_client(monkeypatch):
    """Client de test connecté avec un rôle donné (None = visiteur anonyme), sans Redis."""
    def _make(role=None):
        session = {"username": "test", "role": role} if role else None
        monkeypatch.setattr("app.access.load_session", lambda: session)
        app = create_app()
        app.config["TESTING"] = True
        return app.test_client()
    return _make


PASSWORDS = {"admin": "Admin-pass-1", "analyste": "Analyste-pass-1", "lecteur": "Lecteur-pass-1"}


@pytest.fixture
def full_stack(monkeypatch, audit_store):
    """Application complète avec un vrai comportement Redis (fakeredis) et un MongoDB simulé : sessions, connexion,
    liste noire et gestion des comptes fonctionnent ensemble. Trois comptes : admin, analyste, lecteur."""
    redis, db = fakeredis.FakeStrictRedis(decode_responses=True), FakeDb()
    for target in ("app.cache.get_redis", "app.ratelimit.get_redis", "app.auth.get_redis", "app.sessions.get_redis"):
        monkeypatch.setattr(target, lambda: redis)
    for target in ("app.auth.get_db", "app.users_api.get_db", "app.rules.get_db"):
        monkeypatch.setattr(target, lambda: db)
    for name, password in PASSWORDS.items():
        db["users"].insert_one({"username": name, "role": name, "email": f"{name}@seclog.local", "active": True,
                                "password_hash": generate_password_hash(password)})
    app = create_app()
    app.config["TESTING"] = True

    def login(name, password=None, ip="127.0.0.1"):
        client = app.test_client()
        resp = client.post("/auth/login", json={"username": name, "password": password or PASSWORDS.get(name, "")},
                           environ_overrides={"REMOTE_ADDR": ip})
        return client, resp
    return SimpleNamespace(app=app, db=db, redis=redis, login=login, audit=audit_store["audit_log"])
