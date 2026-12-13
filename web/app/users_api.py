"""Gestion des comptes (US13) : lister, créer, modifier (rôle, e-mail), désactiver et réactiver.

Tout est réservé aux admins (access.py). Règles de sécurité :
- un compte n'est jamais supprimé, seulement désactivé (l'historique d'audit garde son sens) ;
- un admin ne peut pas changer son propre rôle ni désactiver son propre compte (il resterait toujours un admin) ;
- désactiver un compte, changer son rôle ou réinitialiser son mot de passe ferme ses sessions ouvertes ;
- le mot de passe n'est jamais enregistré en clair ni écrit dans le journal ; un mot de passe temporaire
  généré est affiché une seule fois dans la réponse.
"""
import logging
import re
import secrets
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from pymongo.errors import DuplicateKeyError, PyMongoError
from redis.exceptions import RedisError
from werkzeug.security import generate_password_hash

from .access import ROLE_LEVEL, get_session
from .audit import iso, record
from .db import get_db
from .sessions import revoke_user_sessions

COLLECTION = "users"
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH = 10, 128
PATCH_FIELDS = {"role", "email", "active"}

log = logging.getLogger("seclog.users")
bp = Blueprint("users", __name__, url_prefix="/api/v1")


@bp.errorhandler(PyMongoError)
def _db_down(_e):
    return jsonify(error="Base de données indisponible."), 503


def _public(user: dict) -> dict:
    """Un compte tel qu'on le montre : jamais le hash du mot de passe."""
    return {"username": user.get("username"), "email": user.get("email"), "role": user.get("role"),
            "active": bool(user.get("active", True)), "created_at": iso(user.get("created_at"))}


def _me() -> str:
    return (get_session() or {}).get("username", "")


def _temporary_password() -> str:
    return secrets.token_urlsafe(12)


def _check_email(value):
    if not isinstance(value, str) or not EMAIL_RE.match(value.strip()) or len(value.strip()) > 120:
        return None, "Adresse e-mail invalide."
    return value.strip().lower(), None


def _check_role(value):
    if not isinstance(value, str) or value not in ROLE_LEVEL:
        return None, "Rôle invalide (lecteur, analyste ou admin)."
    return value, None


def _revoke(username: str) -> dict:
    """Ferme les sessions ; si Redis est en panne, le compte est quand même modifié et on le dit."""
    try:
        return {"sessions_revoked": revoke_user_sessions(username)}
    except RedisError:
        log.error("Sessions de %s non révoquées : Redis indisponible", username)
        return {"sessions_revoked": None,
                "warning": "Sessions non fermées (Redis indisponible) : elles expireront d'elles-mêmes."}


@bp.get("/users")
def list_users():
    users = get_db()[COLLECTION].find().sort("username", 1)
    return jsonify(results=[_public(u) for u in users])


@bp.post("/users")
def create_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Corps JSON requis."), 400
    username = data.get("username")
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        return jsonify(error="Nom d'utilisateur invalide (3 à 32 caractères : lettres, chiffres, . _ -)."), 400
    email, problem = _check_email(data.get("email"))
    role, problem = (None, problem) if problem else _check_role(data.get("role"))
    if problem:
        return jsonify(error=problem), 400
    password = data.get("password")
    generated = password in (None, "")
    if generated:
        password = _temporary_password()
    elif (not isinstance(password, str) or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH):
        return jsonify(error=f"Mot de passe : {MIN_PASSWORD_LENGTH} à {MAX_PASSWORD_LENGTH} caractères."), 400

    col = get_db()[COLLECTION]
    if col.find_one({"username": username}) or col.find_one({"email": email}):
        return jsonify(error="Ce nom d'utilisateur ou cette adresse e-mail existe déjà."), 409
    now = datetime.now(timezone.utc)
    user = {"username": username, "email": email, "role": role, "active": True,
            "password_hash": generate_password_hash(password), "created_at": now, "created_by": _me()}
    try:
        col.insert_one(user)
    except DuplicateKeyError:  # deux créations simultanées : l'index unique tranche
        return jsonify(error="Ce nom d'utilisateur ou cette adresse e-mail existe déjà."), 409
    record("user.create", target=username, detail={"role": role, "email": email, "password_generated": generated})
    body = _public(user)
    if generated:
        body["temporary_password"] = password  # affiché une seule fois
    return jsonify(body), 201


@bp.patch("/users/<username>")
def update_user(username):
    col = get_db()[COLLECTION]
    user = col.find_one({"username": username}) if USERNAME_RE.match(username) else None
    if user is None:
        return jsonify(error="Compte introuvable."), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data or not set(data) <= PATCH_FIELDS:
        return jsonify(error="Corps JSON requis : role, email et/ou active."), 400

    changes, own = {}, username == _me()
    if "role" in data:
        role, problem = _check_role(data["role"])
        if problem:
            return jsonify(error=problem), 400
        if role != user.get("role"):
            if own:
                return jsonify(error="Vous ne pouvez pas modifier votre propre rôle."), 409
            changes["role"] = role
    if "active" in data:
        if not isinstance(data["active"], bool):
            return jsonify(error="active doit être vrai ou faux."), 400
        if data["active"] != bool(user.get("active", True)):
            if own:
                return jsonify(error="Vous ne pouvez pas désactiver votre propre compte."), 409
            changes["active"] = data["active"]
    if "email" in data:
        email, problem = _check_email(data["email"])
        if problem:
            return jsonify(error=problem), 400
        if email != user.get("email"):
            if col.find_one({"email": email}):
                return jsonify(error="Cette adresse e-mail est déjà utilisée."), 409
            changes["email"] = email
    if not changes:
        return jsonify(_public(user))  # rien à changer : pas d'écriture, pas de ligne d'audit

    try:
        col.update_one({"username": username}, {"$set": {**changes, "updated_at": datetime.now(timezone.utc)}})
    except DuplicateKeyError:
        return jsonify(error="Cette adresse e-mail est déjà utilisée."), 409
    if "role" in changes:
        record("user.role_change", target=username, detail={"from": user.get("role"), "to": changes["role"]})
    if "email" in changes:
        record("user.update", target=username, detail={"email_from": user.get("email"), "email_to": changes["email"]})
    if "active" in changes:
        record("user.enable" if changes["active"] else "user.disable", target=username)
    body = _public(col.find_one({"username": username}))
    if "role" in changes or changes.get("active") is False:
        body.update(_revoke(username))  # une session ouverte garderait l'ancien rôle ou l'accès
    return jsonify(body)


@bp.post("/users/<username>/password-reset")
def reset_password(username):
    col = get_db()[COLLECTION]
    if not USERNAME_RE.match(username) or col.find_one({"username": username}) is None:
        return jsonify(error="Compte introuvable."), 404
    password = _temporary_password()
    fields = {"password_hash": generate_password_hash(password), "updated_at": datetime.now(timezone.utc)}
    col.update_one({"username": username}, {"$set": fields})
    record("user.password_reset", target=username)
    return jsonify({"username": username, "temporary_password": password, **_revoke(username)})
