"""Rapport de conformité mensuel (US09), en lecture seule.

Il rassemble, pour un mois civil (UTC) : les actions d'administration, les modifications de configuration et les
accès sensibles (lus dans le journal d'audit, voir audit.py), plus les alertes du mois par gravité et par statut.
Aucune route n'écrit dans les données du rapport ; seule la consultation elle-même est journalisée.
Rôles : analyste et admin (voir access.py).
"""
import csv
import io
import json
import re
from datetime import datetime, timezone

from flask import Blueprint, Response, jsonify, request
from pymongo.errors import PyMongoError

from .access import get_session
from .alert_engine import ALERTS
from .alerting import SEVERITIES
from .alerts_api import ACTIVE, STATUSES
from .api import _csv_safe
from .audit import ACTIONS, CATEGORIES, COLLECTION as AUDIT, iso, record
from .db import get_db

EVENTS_LIMIT = 200   # lignes affichées par section (le total exact est toujours donné)
EXPORT_MAX = 10000   # lignes de l'export CSV
MONTH_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")
EXPORT_HEADER = ["date_utc", "categorie", "action", "libelle", "acteur", "role", "cible", "resultat", "ip", "detail"]

bp = Blueprint("reports", __name__, url_prefix="/api/v1")


@bp.errorhandler(PyMongoError)
def _db_down(_e):
    return jsonify(error="Base de données indisponible."), 503


def _now() -> datetime:
    return datetime.now(timezone.utc)


def parse_month(value):
    """« 2026-11 » -> ("2026-11", début inclus, fin exclue) en UTC ; sans valeur : le mois en cours."""
    if not value:
        now = _now()
        year, month = now.year, now.month
    else:
        found = MONTH_RE.match(value)
        if not found or not 2000 <= int(found.group(1)) <= 2100:
            raise ValueError("month doit avoir la forme AAAA-MM (ex. 2026-11), entre 2000 et 2100.")
        year, month = int(found.group(1)), int(found.group(2))
    start = datetime(year, month, 1, tzinfo=timezone.utc)
    end = datetime(year + month // 12, month % 12 + 1, 1, tzinfo=timezone.utc)
    return f"{year:04d}-{month:02d}", start, end


def _event(doc: dict) -> dict:
    return {"at": iso(doc.get("at")), "actor": doc.get("actor"), "role": doc.get("role"), "action": doc.get("action"),
            "label": ACTIONS.get(doc.get("action"), (None, doc.get("action")))[1], "target": doc.get("target"),
            "result": doc.get("result"), "ip": doc.get("ip"), "detail": doc.get("detail") or {}}


def _audit_section(col, category: str, span: dict) -> tuple:
    """Une catégorie du journal : total, détail par action et dernières lignes. Retourne (section, {action: n})."""
    actions = [a for a, (cat, _) in ACTIONS.items() if cat == category]
    counts = {a: col.count_documents({"at": span, "action": a}) for a in actions}
    by_action = [{"action": a, "label": ACTIONS[a][1], "count": n} for a, n in counts.items() if n]
    # Les connexions réussies sont comptées mais pas listées une à une (elles noieraient le reste du rapport).
    listed = {"at": span, "action": {"$in": [a for a in actions if a != "auth.login"]}}
    listed_total = col.count_documents(listed)
    events = col.find(listed).sort("at", -1).limit(EVENTS_LIMIT)
    section = {"label": CATEGORIES[category], "total": sum(counts.values()), "by_action": by_action,
               "events": [_event(d) for d in events], "listed_total": listed_total,
               "truncated": listed_total > EVENTS_LIMIT}
    return section, counts


def build_report(db, month: str, start: datetime, end: datetime, user: str) -> dict:
    span = {"$gte": start, "$lt": end}
    audit = db[AUDIT]
    sections, counts = {}, {}
    for category in CATEGORIES:
        sections[category], found = _audit_section(audit, category, span)
        counts.update(found)

    alerts = db[ALERTS]
    in_month = {"created_at": span}
    by_severity = {s: alerts.count_documents({**in_month, "severity": s}) for s in SEVERITIES}
    by_status = {s: alerts.count_documents({**in_month, "status": s}) for s in STATUSES}
    alert_block = {
        "total": alerts.count_documents(in_month), "by_severity": by_severity, "by_status": by_status,
        "blocked_ips": alerts.count_documents({**in_month, "blocked": True}),
        "critical_unresolved": alerts.count_documents({**in_month, "severity": "critical",
                                                       "status": {"$in": list(ACTIVE)}}),
    }
    summary = {
        "admin_actions": sections["admin"]["total"], "config_changes": sections["config"]["total"],
        "sensitive_access": sections["access"]["total"], "alerts": alert_block["total"],
        "critical_alerts": by_severity["critical"], "logins": counts["auth.login"],
        "admin_logins": audit.count_documents({"at": span, "action": "auth.login", "role": "admin"}),
        "failed_logins": counts["auth.login_failed"], "ip_blocks": counts["auth.ip_blocked"],
        "access_denied": counts["access.denied"],
    }
    return {"month": month, "period": {"from": iso(start), "to": iso(end)}, "generated_at": iso(_now()),
            "generated_by": user, "read_only": True, "summary": summary, "audit": sections, "alerts": alert_block}


@bp.get("/reports/compliance")
def compliance_report():
    """?month=AAAA-MM (défaut : mois en cours)."""
    try:
        month, start, end = parse_month(request.args.get("month"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    user = (get_session() or {}).get("username", "inconnu")
    report = build_report(get_db(), month, start, end, user)
    record("report.view", target=month)
    return jsonify(report)


@bp.get("/reports/compliance/export")
def compliance_export():
    """Export CSV de toutes les lignes du journal d'audit du mois (10 000 maximum)."""
    try:
        month, start, end = parse_month(request.args.get("month"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    query = {"at": {"$gte": start, "$lt": end}}
    col = get_db()[AUDIT]
    total = col.count_documents(query)
    docs = col.find(query).sort("at", 1).limit(EXPORT_MAX)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(EXPORT_HEADER)
    rows = 0
    for doc in docs:
        event = _event(doc)
        detail = json.dumps(event["detail"], ensure_ascii=False, sort_keys=True, default=str)
        values = [event["at"], doc.get("category"), event["action"], event["label"], event["actor"], event["role"],
                  event["target"], event["result"], event["ip"], detail]
        writer.writerow([_csv_safe(v) for v in values])  # neutralise l'injection de formule dans Excel
        rows += 1
    record("report.export", target=month, detail={"rows": rows})
    headers = {"Content-Disposition": f'attachment; filename="seclog-conformite-{month}.csv"'}
    if total > EXPORT_MAX:
        headers["X-Export-Truncated"] = "true"
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv", headers=headers)
