#!/usr/bin/env python3
"""Crée quatre règles d'alerte de démonstration (une par type) dans MongoDB.

Usage (dans le conteneur web) :
    MSYS_NO_PATHCONV=1 docker compose exec web python /scripts/seed_rules.py

Une règle déjà présente (même nom) n'est pas modifiée. Les règles utilisent les types, champs et
validations de l'application : elles sont donc identiques à celles créées par la page « Règles d'alerte ».
"""
import os
import sys
from datetime import datetime, timezone

from pymongo import MongoClient

sys.path.insert(0, "/app")
from app.alerting import validate_rule  # noqa: E402

RULES = [
    {"name": "Brute force : 5 échecs de connexion en 15 minutes", "type": "failed_logins_by_ip",
     "severity": "high", "window_minutes": 15, "block_ip": True, "params": {"threshold": 5}},
    {"name": "Injection SQL détectée", "type": "sql_injection",
     "severity": "critical", "window_minutes": 60, "params": {"threshold": 1}},
    {"name": "Pare-feu silencieux", "type": "silent_host",
     "severity": "medium", "window_minutes": 60, "params": {"host": "fw-edge-01"}},
    {"name": "Connexion depuis un pays non autorisé", "type": "unauthorized_country",
     "severity": "high", "window_minutes": 60, "params": {"allowed_countries": ["TN", "FR"]}},
]


def seed(db):
    col = db["alert_rules"]
    report = []
    for raw in RULES:
        rule = validate_rule(raw)
        if col.find_one({"name": rule["name"]}):
            report.append((rule["name"], "déjà présente"))
            continue
        now = datetime.now(timezone.utc)
        col.insert_one({**rule, "created_by": "seed", "created_at": now, "updated_at": now})
        report.append((rule["name"], "créée"))
    return report


def main():
    client = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=5000)
    db = client[os.environ.get("MONGO_DB", "seclog")]
    print("Règles d'alerte :")
    for name, status in seed(db):
        print(f"  - {status:<14} {name}")


if __name__ == "__main__":
    main()
