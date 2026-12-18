"""Journal d'audit (US09) : chaque action sensible laisse une ligne dans la collection MongoDB « audit_log ».

Une ligne = qui (acteur, rôle), quoi (action), sur quoi (cible), quand, depuis quelle IP, avec quel résultat.
Règles : jamais de mot de passe ni de jeton dans le journal ; une panne de MongoDB ne bloque pas l'action
métier (elle est consignée dans les logs de l'application, qui partent aussi vers ELK).
"""
import logging
from datetime import datetime, timezone

from flask import current_app, has_request_context
from pymongo.errors import PyMongoError

from .db import get_db
from .ratelimit import client_ip

COLLECTION = "audit_log"
log = logging.getLogger("seclog.audit")

CATEGORIES = {
    "admin": "Actions d'administration",
    "config": "Modifications de configuration",
    "access": "Accès sensibles",
}

# action -> (catégorie, libellé affiché dans le rapport)
ACTIONS = {
    "user.create": ("admin", "Création de compte"),
    "user.update": ("admin", "Modification de compte"),
    "user.role_change": ("admin", "Changement de rôle"),
    "user.disable": ("admin", "Désactivation de compte"),
    "user.enable": ("admin", "Réactivation de compte"),
    "user.password_reset": ("admin", "Réinitialisation de mot de passe"),
    "blacklist.unblock": ("admin", "Déblocage manuel d'une adresse IP"),
    "rule.create": ("config", "Création d'une règle d'alerte"),
    "rule.update": ("config", "Modification d'une règle d'alerte"),
    "rule.toggle": ("config", "Activation ou désactivation d'une règle"),
    "rule.delete": ("config", "Suppression d'une règle d'alerte"),
    "auth.login": ("access", "Connexion réussie"),
    "auth.login_failed": ("access", "Échec de connexion"),
    "auth.ip_blocked": ("access", "Adresse IP bloquée (trop d'échecs)"),
    "access.denied": ("access", "Accès refusé (droits insuffisants)"),
    "export.csv": ("access", "Export CSV de logs"),
    "report.view": ("access", "Consultation du rapport de conformité"),
    "report.export": ("access", "Export CSV du rapport de conformité"),
}
RESULTS = ("success", "failure", "denied")
MAX_TARGET = 200


def iso(value):
    """Date MongoDB (naïve = UTC) -> texte ISO 8601 avec fuseau."""
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def record(action, target=None, detail=None, result="success", actor=None, role=None):
    """Ajoute une ligne au journal. L'acteur et l'IP sont lus dans la requête en cours s'ils ne sont pas donnés."""
    if action not in ACTIONS:
        raise ValueError(f"Action d'audit inconnue : {action}")
    if result not in RESULTS:
        raise ValueError(f"Résultat d'audit inconnu : {result}")
    ip = None
    if has_request_context():
        from .access import get_session  # import tardif : access.py importe ce module
        session = get_session() or {}
        actor = actor or session.get("username")
        role = role or session.get("role")
        ip = client_ip(current_app.config["RATE_LIMIT_TRUST_PROXY"])
    doc = {"at": datetime.now(timezone.utc), "actor": actor or "anonyme", "role": role, "action": action,
           "category": ACTIONS[action][0], "target": str(target)[:MAX_TARGET] if target is not None else None,
           "detail": detail or {}, "result": result, "ip": ip}
    log.info("audit %s par %s sur %s (%s)", action, doc["actor"], doc["target"], result)
    try:
        get_db()[COLLECTION].insert_one(doc)
    except PyMongoError:
        log.error("Journal d'audit indisponible : action %s non enregistrée", action)
