"""Description OpenAPI 3 de l'API SecLog Monitor, affichée par Swagger UI sur /docs.

Un test automatique vérifie que chaque route de l'application est documentée (et inversement)."""

SEVERITIES = ["critical", "high", "medium", "low", "info"]
EVENT_TYPES = ["authentication", "intrusion", "firewall", "sensitive_access", "audit"]
RULE_TYPES = ["failed_logins_by_ip", "sql_injection", "silent_host", "unauthorized_country"]


def ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def json_body(schema, example=None, required=True):
    media = {"schema": schema}
    if example is not None:
        media["example"] = example
    return {"required": required, "content": {"application/json": media}}


def ok(description, schema=None, example=None):
    out = {"description": description}
    if schema:
        media = {"schema": schema}
        if example is not None:
            media["example"] = example
        out["content"] = {"application/json": media}
    return out


def err(description):
    return {"description": description, "content": {"application/json": {"schema": ref("Error")}}}


R401, R403, R404, R429 = (err("Connexion requise (session absente ou expirée)."), err("Rôle insuffisant."),
                          err("Ressource introuvable."), err("Trop de requêtes (60 par minute et par IP)."))
SECURED = [{"cookieAuth": []}]
LOGIN_EXAMPLE = {"username": "analyste", "password": "<mot de passe>"}  # nosec B105


def query(name, description, schema=None, example=None):
    param = {"name": name, "in": "query", "description": description, "schema": schema or {"type": "string"}}
    if example is not None:
        param["example"] = example
    return param


def path_param(name, description, example=None):
    param = {"name": name, "in": "path", "required": True, "description": description, "schema": {"type": "string"}}
    if example is not None:
        param["example"] = example
    return param


FILTERS = [
    query("q", "Texte libre dans le message", example="failed login"),
    query("event_type", "Type d'événement", {"type": "string", "enum": EVENT_TYPES}),
    query("result", "Résultat", {"type": "string", "enum": ["success", "failure"]}),
    query("severity", "Gravité", {"type": "string", "enum": SEVERITIES}),
    query("ip", "Adresse IP source", example="185.220.101.45"),
    query("country", "Code pays ISO (2 lettres)", example="RU"),
    query("date_from", "Début (ISO 8601 ou date relative Elasticsearch)", example="now-30d"),
    query("date_to", "Fin (ISO 8601 ou date relative)", example="now"),
]
USER_CREATE_EXAMPLE = {"username": "marie", "email": "marie@seclog.local", "role": "analyste"}
PAGING = [query("page", "Numéro de page", {"type": "integer", "minimum": 1, "default": 1}),
          query("size", "Résultats par page (100 maximum)", {"type": "integer", "minimum": 1, "maximum": 100,
                                                            "default": 20})]
RULE_EXAMPLE = {"name": "Brute force : 5 échecs en 15 minutes", "type": "failed_logins_by_ip", "severity": "high",
                "window_minutes": 15, "cooldown_minutes": 15, "enabled": True, "block_ip": True,
                "params": {"threshold": 5}}


def build_spec() -> dict:
    schemas = {
        "Error": {"type": "object", "properties": {"error": {"type": "string"}, "message": {"type": "string"}},
                  "example": {"error": "forbidden", "message": "Droits insuffisants pour cette action."}},
        "Credentials": {"type": "object", "required": ["username", "password"],
                        "properties": {"username": {"type": "string"}, "password": {"type": "string"}}},
        "Bucket": {"type": "object", "properties": {"key": {"type": "string"}, "count": {"type": "integer"}}},
        "Log": {"type": "object", "additionalProperties": True, "example": {
            "id": "AZ1x...", "@timestamp": "2026-11-12T10:00:00.000Z",
            "event": {"type": "authentication", "action": "login_failed"}, "result": "failure", "severity": "high",
            "source": {"ip": "185.220.101.45", "geo": {"country_iso_code": "RU"}}, "user": {"name": "admin"},
            "message": "login failed for admin"}},
        "LogsPage": {"type": "object", "properties": {
            "total": {"type": "integer"}, "page": {"type": "integer"}, "size": {"type": "integer"},
            "pages": {"type": "integer"}, "took_ms": {"type": "integer"},
            "results": {"type": "array", "items": ref("Log")}}},
        "Stats": {"type": "object", "properties": {
            "total": {"type": "integer"}, "took_ms": {"type": "integer"},
            "by_severity": {"type": "array", "items": ref("Bucket")},
            "by_event_type": {"type": "array", "items": ref("Bucket")},
            "by_result": {"type": "array", "items": ref("Bucket")},
            "top_countries": {"type": "array", "items": ref("Bucket")},
            "top_ips": {"type": "array", "items": ref("Bucket")},
            "per_day": {"type": "array", "items": ref("Bucket")}}},
        "File": {"type": "object", "additionalProperties": True, "example": {
            "id": "65f1c0...", "original_name": "security_logs.csv", "format": "csv", "size_bytes": 3145728,
            "total_lines": 5000, "invalid_lines": 0, "status": "ingested", "uploaded_at": "2026-11-12T10:00:00"}},
        "FilesPage": {"type": "object", "properties": {
            "total": {"type": "integer"}, "page": {"type": "integer"}, "size": {"type": "integer"},
            "results": {"type": "array", "items": ref("File")}}},
        "UploadResult": {"type": "object", "additionalProperties": True, "example": {
            "id": "65f1c0...", "status": "pending", "total_lines": 3, "invalid_lines": 0, "format": "csv",
            "preview": [{"timestamp": "2026-11-12T10:00:00Z", "source_ip": "1.2.3.4"}]}},
        "Rule": {"type": "object", "additionalProperties": True, "example": {"id": "65f1c0...", **RULE_EXAMPLE,
                                                                           "created_by": "admin"}},
        "RuleInput": {"type": "object", "required": ["name", "type"], "properties": {
            "name": {"type": "string", "maxLength": 100},
            "type": {"type": "string", "enum": RULE_TYPES},
            "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "medium"},
            "window_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "default": 15},
            "cooldown_minutes": {"type": "integer", "minimum": 0, "maximum": 1440, "default": 15},
            "enabled": {"type": "boolean", "default": True},
            "block_ip": {"type": "boolean", "default": False,
                         "description": "Réservé aux règles par adresse IP"},
            "params": {"type": "object", "description": "threshold (entier) ou host (texte) ou "
                                                        "allowed_countries (liste de codes pays) selon le type"}}},
        "RuleTestResult": {"type": "object", "properties": {
            "matched": {"type": "boolean"}, "total": {"type": "integer"}, "window_minutes": {"type": "integer"},
            "evaluated_at": {"type": "string"},
            "findings": {"type": "array", "items": {"type": "object", "properties": {
                "key": {"type": "string"}, "count": {"type": "integer"}, "detail": {"type": "string"}}}}}},
        "Alert": {"type": "object", "additionalProperties": True, "example": {
            "id": "65f1c0...", "rule_name": "Brute force", "severity": "high", "key": "185.220.101.45",
            "count": 12, "status": "open", "blocked": True, "created_at": "2026-11-30T12:00:00"}},
        "User": {"type": "object", "properties": {
            "username": {"type": "string"}, "email": {"type": "string"},
            "role": {"type": "string", "enum": ["lecteur", "analyste", "admin"]},
            "active": {"type": "boolean"}, "created_at": {"type": "string"}},
            "example": {"username": "marie", "email": "marie@seclog.local", "role": "analyste", "active": True,
                        "created_at": "2026-12-14T09:00:00+00:00"}},
        "UserCreate": {"type": "object", "required": ["username", "email", "role"], "properties": {
            "username": {"type": "string", "minLength": 3, "maxLength": 32,
                         "description": "Lettres, chiffres, point, tiret et tiret bas"},
            "email": {"type": "string"},
            "role": {"type": "string", "enum": ["lecteur", "analyste", "admin"]},
            "password": {"type": "string", "minLength": 10, "maxLength": 128,
                         "description": "Facultatif : sans mot de passe, un mot de passe temporaire est généré "
                                        "et renvoyé une seule fois (`temporary_password`)"}}},
        "ComplianceReport": {"type": "object", "properties": {
            "month": {"type": "string", "example": "2026-11"}, "period": {"type": "object"},
            "generated_at": {"type": "string"}, "generated_by": {"type": "string"},
            "read_only": {"type": "boolean"}, "summary": {"type": "object", "additionalProperties": {
                "type": "integer"}},
            "audit": {"type": "object", "description": "Sections admin, config et access : total, by_action, events "
                                                       "(200 dernières lignes), listed_total, truncated"},
            "alerts": {"type": "object", "description": "total, by_severity, by_status, blocked_ips, "
                                                        "critical_unresolved"}},
            "example": {"month": "2026-11", "read_only": True,
                        "summary": {"admin_actions": 4, "config_changes": 6, "sensitive_access": 31, "alerts": 12,
                                    "critical_alerts": 2, "logins": 58, "admin_logins": 9, "failed_logins": 17,
                                    "ip_blocks": 2, "access_denied": 3}}},
        "SearchHistoryItem": {"type": "object", "additionalProperties": True, "example": {
            "id": "65f1c0...", "user": "analyste", "criteria": {"severity": "high"}, "total": 364, "took_ms": 12,
            "at": "2026-11-12T10:00:00"}},
    }
    paths = {
        "/health": {"get": {
            "tags": ["Système"], "summary": "État des services (Elasticsearch, MongoDB, Redis, Logstash)",
            "description": "Public : aucune connexion requise. Code 503 si un service est indisponible.",
            "responses": {"200": ok("Tous les services répondent", example={"status": "ok", "checks": {
                "elasticsearch": "ok", "mongo": "ok", "redis": "ok", "logstash": "ok"}}),
                          "503": ok("Un service au moins est indisponible", example={"status": "degraded", "checks": {
                              "elasticsearch": "ok", "mongo": "ok", "redis": "down", "logstash": "ok"}})}}},
        "/auth/login": {"post": {
            "tags": ["Authentification"], "summary": "Ouvrir une session",
            "description": "Pose le cookie de session `seclog_sid` (valable 1 heure). Après 5 échecs, l'adresse IP "
                           "est bloquée 15 minutes.",
            "requestBody": json_body(ref("Credentials"), LOGIN_EXAMPLE),
            "responses": {"200": ok("Session ouverte", example={"status": "ok", "username": "analyste"}),
                          "400": err("username et password requis"),
                          "401": ok("Identifiants invalides", example={"error": "invalid_credentials",
                                                                     "message": "Identifiants invalides",
                                                                     "attempts_left": 4}),
                          "403": err("Adresse IP bloquée (trop d'échecs)"), "503": err("Service indisponible")}}},
        "/auth/me": {"get": {
            "tags": ["Authentification"], "summary": "Utilisateur de la session en cours",
            "description": "Public : renvoie 401 sans session.",
            "responses": {"200": ok("Session valide", example={"username": "analyste", "role": "analyste"}),
                          "401": err("Session absente ou expirée")}}},
        "/auth/logout": {"post": {
            "tags": ["Authentification"], "summary": "Fermer la session",
            "responses": {"200": ok("Session fermée", example={"status": "logged_out"})}}},
        "/api/v1/logs": {"get": {
            "tags": ["Logs"], "summary": "Rechercher des événements de sécurité",
            "description": "Rôle minimum : lecteur. Pagination limitée à 10 000 résultats (page × size).",
            "security": SECURED,
            "parameters": FILTERS + PAGING + [
                query("sort", "Tri", {"type": "string", "enum": ["date", "severity"], "default": "date"}),
                query("order", "Ordre", {"type": "string", "enum": ["asc", "desc"], "default": "desc"})],
            "responses": {"200": ok("Page de résultats", ref("LogsPage")), "400": err("Paramètre invalide"),
                          "401": R401, "429": R429, "503": err("Elasticsearch indisponible")}}},
        "/api/v1/logs/export": {"get": {
            "tags": ["Logs"], "summary": "Exporter les résultats d'une recherche en CSV",
            "description": "Rôle minimum : lecteur. Mêmes filtres que la recherche, 10 000 lignes au maximum "
                           "(en-tête `X-Export-Truncated: true` si dépassé). Les cellules commençant par = + - @ "
                           "sont neutralisées.",
            "security": SECURED, "parameters": FILTERS,
            "responses": {"200": {"description": "Fichier CSV (UTF-8 avec BOM)", "content": {"text/csv": {
                "schema": {"type": "string"}}}}, "400": err("Critères invalides"), "401": R401, "429": R429,
                "503": err("Elasticsearch indisponible")}}},
        "/api/v1/logs/{doc_id}": {"get": {
            "tags": ["Logs"], "summary": "Détail d'un événement", "security": SECURED,
            "parameters": [path_param("doc_id", "Identifiant Elasticsearch (champ `id` d'un résultat)")],
            "responses": {"200": ok("Événement", ref("Log")), "401": R401, "404": R404, "429": R429}}},
        "/api/v1/stats": {"get": {
            "tags": ["Logs"], "summary": "Statistiques agrégées",
            "description": "Rôle minimum : lecteur. Mêmes filtres que la recherche.", "security": SECURED,
            "parameters": FILTERS,
            "responses": {"200": ok("Agrégations", ref("Stats")), "401": R401, "429": R429,
                          "503": err("Elasticsearch indisponible")}}},
        "/api/v1/searches": {"get": {
            "tags": ["Logs"], "summary": "Historique de mes recherches",
            "description": "Chacun voit ses recherches ; l'admin voit celles de tous.", "security": SECURED,
            "parameters": [query("size", "Nombre d'entrées (50 maximum)", {"type": "integer", "default": 10})],
            "responses": {"200": ok("Historique", {"type": "object", "properties": {
                "results": {"type": "array", "items": ref("SearchHistoryItem")}}}),
                          "400": err("size invalide"), "401": R401}}},
        "/upload": {"post": {
            "tags": ["Fichiers"], "summary": "Importer un fichier de logs (CSV, JSON ou TXT)",
            "description": "Rôle minimum : analyste. 50 Mo maximum. Le fichier est validé puis déposé pour Logstash.",
            "security": SECURED,
            "requestBody": {"required": True, "content": {"multipart/form-data": {"schema": {
                "type": "object", "required": ["file"],
                "properties": {"file": {"type": "string", "format": "binary"}}}}}},
            "responses": {"201": ok("Fichier accepté", ref("UploadResult")), "400": err("Fichier refusé (format, "
                                                                                      "colonnes, vide...)"),
                          "401": R401, "403": R403, "413": err("Fichier trop volumineux"), "429": R429}}},
        "/api/v1/files": {"get": {
            "tags": ["Fichiers"], "summary": "Liste des fichiers importés", "security": SECURED,
            "parameters": PAGING + [query("status", "Statut", {"type": "string", "enum": ["pending", "ingested"]})],
            "responses": {"200": ok("Page de fichiers", ref("FilesPage")), "400": err("Paramètre invalide"),
                          "401": R401, "429": R429}}},
        "/api/v1/files/{file_id}": {"get": {
            "tags": ["Fichiers"], "summary": "Détail et statut d'un fichier",
            "description": "Met à jour le statut (pending vers ingested) quand Elasticsearch contient toutes les lignes.",
            "security": SECURED, "parameters": [path_param("file_id", "Identifiant du fichier")],
            "responses": {"200": ok("Fichier", ref("File")), "401": R401, "404": R404, "429": R429}}},
        "/api/v1/rules/types": {"get": {
            "tags": ["Règles d'alerte"], "summary": "Types de règles, gravités et limites", "security": SECURED,
            "responses": {"200": ok("Métadonnées"), "401": R401}}},
        "/api/v1/rules": {
            "get": {"tags": ["Règles d'alerte"], "summary": "Lister les règles", "security": SECURED,
                    "responses": {"200": ok("Règles", {"type": "object", "properties": {
                        "results": {"type": "array", "items": ref("Rule")}}}), "401": R401}},
            "post": {"tags": ["Règles d'alerte"], "summary": "Créer une règle", "description": "Rôle : admin.",
                     "security": SECURED, "requestBody": json_body(ref("RuleInput"), RULE_EXAMPLE),
                     "responses": {"201": ok("Règle créée", ref("Rule")), "400": err("Règle invalide"),
                                   "401": R401, "403": R403}}},
        "/api/v1/rules/test": {"post": {
            "tags": ["Règles d'alerte"], "summary": "Tester une règle sans créer d'alerte ni bloquer d'IP",
            "description": "Rôle : admin. Évalue la règle sur sa fenêtre (jusqu'à 43 200 minutes = 30 jours).",
            "security": SECURED, "requestBody": json_body(ref("RuleInput"), {**RULE_EXAMPLE, "window_minutes": 43200}),
            "responses": {"200": ok("Résultat du test", ref("RuleTestResult")), "400": err("Règle invalide"),
                          "401": R401, "403": R403, "503": err("Elasticsearch indisponible")}}},
        "/api/v1/rules/{rule_id}": {
            "put": {"tags": ["Règles d'alerte"], "summary": "Modifier une règle", "description": "Rôle : admin.",
                    "security": SECURED, "parameters": [path_param("rule_id", "Identifiant de la règle")],
                    "requestBody": json_body(ref("RuleInput"), RULE_EXAMPLE),
                    "responses": {"200": ok("Règle modifiée", ref("Rule")), "400": err("Règle invalide"),
                                  "401": R401, "403": R403, "404": R404}},
            "patch": {"tags": ["Règles d'alerte"], "summary": "Activer ou désactiver une règle",
                      "description": "Rôle : admin.", "security": SECURED,
                      "parameters": [path_param("rule_id", "Identifiant de la règle")],
                      "requestBody": json_body({"type": "object", "required": ["enabled"], "properties": {
                          "enabled": {"type": "boolean"}}}, {"enabled": False}),
                      "responses": {"200": ok("Règle mise à jour", ref("Rule")), "400": err("enabled requis"),
                                    "401": R401, "403": R403, "404": R404}},
            "delete": {"tags": ["Règles d'alerte"], "summary": "Supprimer une règle", "description": "Rôle : admin.",
                       "security": SECURED, "parameters": [path_param("rule_id", "Identifiant de la règle")],
                       "responses": {"200": ok("Règle supprimée", example={"status": "deleted", "id": "65f1c0..."}),
                                     "401": R401, "403": R403, "404": R404}}},
        "/api/v1/alerts": {"get": {
            "tags": ["Alertes"], "summary": "Lister les alertes (la plus récente d'abord)", "security": SECURED,
            "parameters": [query("status", "Statut (`active` = ouvertes, acquittées et en pause)", {
                "type": "string", "enum": ["active", "open", "acknowledged", "snoozed", "resolved"]}),
                query("severity", "Gravité", {"type": "string", "enum": ["low", "medium", "high", "critical"]})] + PAGING,
            "responses": {"200": ok("Page d'alertes", {"type": "object", "properties": {
                "total": {"type": "integer"}, "page": {"type": "integer"}, "size": {"type": "integer"},
                "results": {"type": "array", "items": ref("Alert")}}}), "400": err("Paramètre invalide"),
                          "401": R401}}},
        "/api/v1/alerts/stats": {"get": {
            "tags": ["Alertes"], "summary": "Statistiques des alertes et durée moyenne de résolution (MTTR)",
            "security": SECURED, "parameters": [query("days", "Période des alertes résolues (1 à 90)", {
                "type": "integer", "default": 7})],
            "responses": {"200": ok("Statistiques", example={
                "days": 7, "counts": {"open": 3, "acknowledged": 1, "snoozed": 0, "resolved": 5},
                "active_by_severity": {"low": 0, "medium": 1, "high": 2, "critical": 1}, "critical_open": 1,
                "mttr_minutes": 42.5}), "400": err("days invalide"), "401": R401}}},
        "/api/v1/alerts/{alert_id}/acknowledge": {"post": {
            "tags": ["Alertes"], "summary": "Acquitter une alerte (prise en charge)",
            "description": "Rôle : analyste. Possible depuis `open` ou `snoozed`.", "security": SECURED,
            "parameters": [path_param("alert_id", "Identifiant de l'alerte")],
            "responses": {"200": ok("Alerte acquittée", ref("Alert")), "401": R401, "403": R403, "404": R404,
                          "409": err("L'état actuel de l'alerte ne permet pas cette action")}}},
        "/api/v1/alerts/{alert_id}/resolve": {"post": {
            "tags": ["Alertes"], "summary": "Résoudre une alerte",
            "description": "Rôle : analyste. Possible depuis `open`, `acknowledged` ou `snoozed`.",
            "security": SECURED, "parameters": [path_param("alert_id", "Identifiant de l'alerte")],
            "responses": {"200": ok("Alerte résolue", ref("Alert")), "401": R401, "403": R403, "404": R404,
                          "409": err("L'alerte est déjà résolue")}}},
        "/api/v1/alerts/{alert_id}/snooze": {"post": {
            "tags": ["Alertes"], "summary": "Mettre une alerte en pause",
            "description": "Rôle : analyste. Le worker la remet `open` à la fin de la pause.", "security": SECURED,
            "parameters": [path_param("alert_id", "Identifiant de l'alerte")],
            "requestBody": json_body({"type": "object", "properties": {"minutes": {
                "type": "integer", "minimum": 1, "maximum": 1440, "default": 60}}}, {"minutes": 60}, required=False),
            "responses": {"200": ok("Alerte en pause", ref("Alert")), "400": err("minutes invalide"), "401": R401,
                          "403": R403, "404": R404, "409": err("L'état actuel ne permet pas cette action")}}},
        "/api/v1/users": {
            "get": {"tags": ["Utilisateurs"], "summary": "Lister les comptes",
                    "description": "Rôle : admin. Le hash des mots de passe n'est jamais renvoyé.",
                    "security": SECURED,
                    "responses": {"200": ok("Comptes", {"type": "object", "properties": {
                        "results": {"type": "array", "items": ref("User")}}}), "401": R401, "403": R403}},
            "post": {"tags": ["Utilisateurs"], "summary": "Créer un compte",
                     "description": "Rôle : admin. Sans `password`, un mot de passe temporaire est généré et "
                                    "renvoyé une seule fois.",
                     "security": SECURED, "requestBody": json_body(ref("UserCreate"), USER_CREATE_EXAMPLE),
                     "responses": {"201": ok("Compte créé", ref("User")), "400": err("Champ invalide"),
                                   "401": R401, "403": R403,
                                   "409": err("Nom d'utilisateur ou e-mail déjà utilisé")}}},
        "/api/v1/users/{username}": {"patch": {
            "tags": ["Utilisateurs"], "summary": "Modifier un compte (rôle, e-mail, activation)",
            "description": "Rôle : admin. `active: false` désactive le compte (il n'est jamais supprimé). Un admin ne "
                           "peut pas changer son propre rôle ni se désactiver. Désactiver ou changer le rôle ferme "
                           "les sessions ouvertes de l'utilisateur.",
            "security": SECURED, "parameters": [path_param("username", "Nom d'utilisateur", "marie")],
            "requestBody": json_body({"type": "object", "properties": {
                "role": {"type": "string", "enum": ["lecteur", "analyste", "admin"]},
                "email": {"type": "string"}, "active": {"type": "boolean"}}}, {"active": False}),
            "responses": {"200": ok("Compte mis à jour", ref("User")), "400": err("Champ invalide"),
                          "401": R401, "403": R403, "404": R404,
                          "409": err("Auto-modification interdite ou e-mail déjà utilisé")}}},
        "/api/v1/users/{username}/password-reset": {"post": {
            "tags": ["Utilisateurs"], "summary": "Réinitialiser le mot de passe",
            "description": "Rôle : admin. Génère un mot de passe temporaire (renvoyé une seule fois) et ferme les "
                           "sessions ouvertes du compte.",
            "security": SECURED, "parameters": [path_param("username", "Nom d'utilisateur", "marie")],
            "responses": {"200": ok("Mot de passe temporaire", example={
                "username": "marie", "temporary_password": "<affiché une seule fois>", "sessions_revoked": 1}),
                "401": R401, "403": R403, "404": R404}}},
        "/api/v1/reports/compliance": {"get": {
            "tags": ["Rapports"], "summary": "Rapport de conformité mensuel (lecture seule)",
            "description": "Rôle : analyste ou admin. Actions d'administration, modifications de configuration et "
                           "accès sensibles du mois (journal d'audit), alertes par gravité et par statut. "
                           "Chaque consultation est elle-même journalisée.",
            "security": SECURED,
            "parameters": [query("month", "Mois civil UTC, AAAA-MM (défaut : mois en cours)", example="2026-11")],
            "responses": {"200": ok("Rapport", ref("ComplianceReport")), "400": err("month invalide"),
                          "401": R401, "403": R403, "503": err("Base de données indisponible")}}},
        "/api/v1/reports/compliance/export": {"get": {
            "tags": ["Rapports"], "summary": "Exporter le journal d'audit du mois (CSV)",
            "description": "Rôle : analyste ou admin. 10 000 lignes au maximum (en-tête `X-Export-Truncated` si "
                           "tronqué).",
            "security": SECURED,
            "parameters": [query("month", "Mois civil UTC, AAAA-MM (défaut : mois en cours)", example="2026-11")],
            "responses": {"200": {"description": "Fichier CSV (UTF-8 avec BOM)", "content": {"text/csv": {
                "schema": {"type": "string"}}}}, "400": err("month invalide"), "401": R401, "403": R403,
                "503": err("Base de données indisponible")}}},
        "/api/v1/blacklist": {"get": {
            "tags": ["Liste noire d'IP"], "summary": "Adresses IP bloquées",
            "description": "Rôle : admin (ou en-tête `X-Admin-Token` pour les scripts).",
            "security": SECURED + [{"adminToken": []}],
            "responses": {"200": ok("Liste", example={"count": 1, "items": [{"ip": "185.220.101.45", "ttl": 840}]}),
                          "403": R403, "503": err("Redis indisponible")}}},
        "/api/v1/blacklist/{ip}": {"delete": {
            "tags": ["Liste noire d'IP"], "summary": "Débloquer une adresse IP",
            "description": "Rôle : admin (ou en-tête `X-Admin-Token`).",
            "security": SECURED + [{"adminToken": []}],
            "parameters": [path_param("ip", "Adresse IP à débloquer", "185.220.101.45")],
            "responses": {"200": ok("IP débloquée", example={"status": "unblocked", "ip": "185.220.101.45"}),
                          "400": err("Adresse IP invalide"), "403": R403, "404": R404,
                          "503": err("Redis indisponible")}}},
    }
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "SecLog Monitor API", "version": "1.0.0",
            "description": (
                "API de collecte, recherche et alerte sur des logs de sécurité (stack ELK).\n\n"
                "**Comment tester**\n"
                "1. Ouvre `/login` et connecte-toi avec un compte (lecteur, analyste ou admin) : le cookie de session "
                "`seclog_sid` est posé dans ton navigateur et Swagger l'envoie automatiquement.\n"
                "2. Ou bien appelle `POST /auth/login` ici même (Try it out) : le cookie est posé de la même façon.\n"
                "3. Clique sur **Try it out** puis **Execute** sur chaque route.\n\n"
                "**Rôles** : lecteur (consulter) < analyste (+ importer des fichiers, rapport de conformité) < admin "
                "(+ règles d'alerte, comptes et liste noire). Les codes 401 (non connecté) et 403 (rôle insuffisant) sont documentés sur chaque route.")},
        "servers": [{"url": "/", "description": "Serveur courant"}],
        "tags": [{"name": n} for n in ("Système", "Authentification", "Logs", "Fichiers", "Règles d'alerte",
                                       "Alertes", "Utilisateurs", "Rapports", "Liste noire d'IP")],
        "components": {"schemas": schemas, "securitySchemes": {
            "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "seclog_sid",
                           "description": "Cookie de session posé par /auth/login (HttpOnly : géré par le navigateur)"},
            "adminToken": {"type": "apiKey", "in": "header", "name": "X-Admin-Token",
                           "description": "Jeton d'administration pour les scripts (variable ADMIN_TOKEN)"}}},
        "paths": paths,
    }
