"""API des alertes (module G) : liste, statistiques et cycle de vie.

Une alerte est « open » à sa création, puis « acknowledged » (prise en charge), « snoozed » (en pause pour un temps
donné, le worker la remet « open » à la fin) ou « resolved ». Lecture : tous les rôles ; actions : analyste et admin.
"""
import logging
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from bson.errors import InvalidId
from flask import Blueprint, jsonify, request
from pymongo.errors import PyMongoError

from .access import get_session
from .alert_engine import ALERTS, naive_utc
from .alerting import SEVERITIES
from .api import _serialize
from .db import get_db

STATUSES = ("open", "acknowledged", "snoozed", "resolved")
ACTIVE = ("open", "acknowledged", "snoozed")
log = logging.getLogger("seclog.alerts")
bp = Blueprint("alerts", __name__, url_prefix="/api/v1")


@bp.errorhandler(PyMongoError)
def _db_down(_e):
    return jsonify(error="Base de données indisponible."), 503


def _out(doc: dict) -> dict:
    doc["rule_id"] = str(doc.get("rule_id"))
    return _serialize(doc)


def _int_arg(name: str, default: int, low: int, high: int):
    value = int(request.args.get(name, default))
    return min(high, max(low, value))


@bp.get("/alerts")
def list_alerts():
    """?status=open|acknowledged|snoozed|resolved|active  &severity=  &page=  &size= (100 max)."""
    status, severity = request.args.get("status"), request.args.get("severity")
    if status and status != "active" and status not in STATUSES:
        return jsonify(error="status doit valoir : active, " + ", ".join(STATUSES) + "."), 400
    if severity and severity not in SEVERITIES:
        return jsonify(error="severity doit valoir : " + ", ".join(SEVERITIES) + "."), 400
    try:
        size, page = _int_arg("size", 20, 1, 100), _int_arg("page", 1, 1, 100000)
    except ValueError:
        return jsonify(error="page et size doivent être des entiers."), 400
    query = {}
    if status == "active":
        query["status"] = {"$in": list(ACTIVE)}
    elif status:
        query["status"] = status
    if severity:
        query["severity"] = severity
    col = get_db()[ALERTS]
    docs = col.find(query).sort("_id", -1).skip((page - 1) * size).limit(size)
    return jsonify(total=col.count_documents(query), page=page, size=size, results=[_out(d) for d in docs])


@bp.get("/alerts/stats")
def alert_stats():
    """Alertes actives par statut et gravité, alertes critiques à traiter, alertes résolues et durée moyenne de
    résolution (MTTR, en minutes) sur les ?days= derniers jours (7 par défaut)."""
    try:
        days = _int_arg("days", 7, 1, 90)
    except ValueError:
        return jsonify(error="days doit être un entier."), 400
    since = datetime.now(timezone.utc) - timedelta(days=days)
    col = get_db()[ALERTS]
    active = list(col.find({"status": {"$in": list(ACTIVE)}}).limit(5000))
    resolved = list(col.find({"status": "resolved", "resolved_at": {"$gte": since}}).limit(5000))
    counts = {s: 0 for s in STATUSES}
    by_severity = {s: 0 for s in SEVERITIES}
    for alert in active:
        counts[alert["status"]] += 1
        by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
    counts["resolved"] = len(resolved)
    minutes = [(naive_utc(a["resolved_at"]) - naive_utc(a["created_at"])).total_seconds() / 60
               for a in resolved if a.get("resolved_at") and a.get("created_at")]
    critical_open = sum(1 for a in active if a["severity"] == "critical" and a["status"] in ("open", "acknowledged"))
    return jsonify(days=days, counts=counts, active_by_severity=by_severity, critical_open=critical_open,
                   mttr_minutes=round(sum(minutes) / len(minutes), 1) if minutes else None)


def _act(alert_id: str, allowed: tuple, label: str, fields: dict):
    """Applique une transition d'état ; 404 si l'alerte n'existe pas, 409 si l'état actuel ne la permet pas."""
    try:
        oid = ObjectId(alert_id)
    except (InvalidId, TypeError):
        return jsonify(error="Alerte introuvable."), 404
    col = get_db()[ALERTS]
    doc = col.find_one({"_id": oid})
    if doc is None:
        return jsonify(error="Alerte introuvable."), 404
    if doc["status"] not in allowed:
        return jsonify(error=f"Action impossible : l'alerte est déjà « {doc['status']} »."), 409
    now = datetime.now(timezone.utc)
    col.update_one({"_id": oid}, {"$set": {**fields, "updated_at": now}})
    log.info("Alerte %s : %s par %s", alert_id, label, (get_session() or {}).get("username", "inconnu"))
    return jsonify(_out(col.find_one({"_id": oid})))


def _user() -> str:
    return (get_session() or {}).get("username", "inconnu")


@bp.post("/alerts/<alert_id>/acknowledge")
def acknowledge(alert_id):
    return _act(alert_id, ("open", "snoozed"), "acquittée",
                {"status": "acknowledged", "acknowledged_by": _user(), "acknowledged_at": datetime.now(timezone.utc),
                 "snoozed_until": None})


@bp.post("/alerts/<alert_id>/resolve")
def resolve(alert_id):
    return _act(alert_id, ("open", "acknowledged", "snoozed"), "résolue",
                {"status": "resolved", "resolved_by": _user(), "resolved_at": datetime.now(timezone.utc),
                 "snoozed_until": None})


@bp.post("/alerts/<alert_id>/snooze")
def snooze(alert_id):
    """Corps JSON facultatif : {"minutes": 60} (1 à 1440)."""
    minutes = (request.get_json(silent=True) or {}).get("minutes", 60)
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        return jsonify(error="minutes doit être un entier compris entre 1 et 1440."), 400
    until = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    return _act(alert_id, ("open", "acknowledged"), f"mise en pause {minutes} min",
                {"status": "snoozed", "snoozed_until": until})
