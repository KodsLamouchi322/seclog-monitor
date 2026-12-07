# Plan de test de l'API avec Swagger UI

Documentation interactive : **http://localhost:8000/docs** (spécification : `/api/openapi.json`, OpenAPI 3.0.3).

## Préparation

1. Démarrer la stack (`docker compose up -d`) et créer les comptes : `MSYS_NO_PATHCONV=1 docker compose exec web python /scripts/seed_users.py --reset` (notes les mots de passe affichés).
2. Ouvrir `/login`, se connecter avec le compte indiqué dans la colonne « Rôle », puis ouvrir `/docs`. Swagger envoie le cookie de session automatiquement.
3. Pour chaque cas : déplier la route, **Try it out**, saisir l'entrée, **Execute**, comparer le code HTTP et le corps avec la colonne « Attendu ». Joindre une capture d'écran par cas dans le rapport.
4. Pour changer de rôle : `POST /auth/logout` (ou le bouton « Se déconnecter »), se reconnecter, recharger `/docs`.

Attention : 5 échecs de connexion bloquent ton IP 15 minutes (cas A2 : ne le répète pas plus de 3 fois).

## Cas de test

| N° | Route | Rôle | Entrée | Attendu | Obtenu |
|---|---|---|---|---|---|
| S1 | `GET /health` | aucun | - | 200 `status: ok` et 4 services `ok` (503 si un service est arrêté) | ☐ |
| A1 | `POST /auth/login` | aucun | `{"username":"analyste","password":"<mot de passe>"}` | 200 `{"status":"ok","username":"analyste"}` | ☐ |
| A2 | `POST /auth/login` | aucun | mot de passe faux | 401 `invalid_credentials` avec `attempts_left` | ☐ |
| A3 | `POST /auth/login` | aucun | corps `{}` | 400 `bad_request` | ☐ |
| A4 | `GET /auth/me` | connecté | - | 200 `username` et `role` | ☐ |
| A5 | `POST /auth/logout` puis `GET /auth/me` | connecté | - | 200 `logged_out`, puis 401 `unauthenticated` | ☐ |
| C1 | `GET /api/v1/logs` | non connecté | - | 401 `unauthenticated` | ☐ |
| C2 | `POST /upload` | lecteur | un fichier CSV | 403 `forbidden` | ☐ |
| C3 | `POST /api/v1/rules` | analyste | règle d'exemple | 403 `forbidden` | ☐ |
| C4 | `GET /api/v1/blacklist` | analyste | - | 403 `forbidden` | ☐ |
| L1 | `GET /api/v1/logs` | lecteur | `size=5` | 200, `results` de 5 éléments, `total` > 0 | ☐ |
| L2 | `GET /api/v1/logs` | lecteur | `severity=critical`, `size=5` | 200, tous les résultats `severity: critical` | ☐ |
| L3 | `GET /api/v1/logs` | lecteur | `ip=185.220.101.45` | 200, résultats de cette IP uniquement | ☐ |
| L4 | `GET /api/v1/logs` | lecteur | `size=1000` | 200, `size: 100` (plafonné) | ☐ |
| L5 | `GET /api/v1/logs` | lecteur | `page=999`, `size=100` | 400 (au-delà de 10 000 résultats) | ☐ |
| L6 | `GET /api/v1/logs/{doc_id}` | lecteur | `id` d'un résultat de L1 | 200, détail de l'événement | ☐ |
| L7 | `GET /api/v1/logs/{doc_id}` | lecteur | `inexistant` | 404 | ☐ |
| L8 | `GET /api/v1/logs/export` | lecteur | `severity=critical` | 200, fichier CSV avec `timestamp,type,action,...` | ☐ |
| L9 | `GET /api/v1/stats` | lecteur | - | 200, `by_severity`, `top_ips`, `per_day` | ☐ |
| L10 | `GET /api/v1/searches` | lecteur | - | 200, tes dernières recherches | ☐ |
| F1 | `POST /upload` | analyste | un CSV valide (`data/samples/security_logs.csv`) | 201 `status: pending`, `total_lines` > 0 | ☐ |
| F2 | `POST /upload` | analyste | un fichier `.pdf` | 400 « Format non autorisé » | ☐ |
| F3 | `GET /api/v1/files` | analyste | `status=ingested` | 200, fichiers ingérés | ☐ |
| F4 | `GET /api/v1/files/{file_id}` | analyste | `id` du fichier de F1 | 200, statut `pending` puis `ingested` | ☐ |
| F5 | `GET /api/v1/files/{file_id}` | analyste | `inexistant` | 404 | ☐ |
| R1 | `GET /api/v1/rules/types` | lecteur | - | 200, 4 types de règles | ☐ |
| R2 | `POST /api/v1/rules` | admin | règle d'exemple | 201, `id` renvoyé (le noter) | ☐ |
| R3 | `POST /api/v1/rules` | admin | `type: "inconnu"` | 400 « Type de règle inconnu » | ☐ |
| R4 | `POST /api/v1/rules/test` | admin | règle d'exemple, `window_minutes: 43200` | 200 `matched` et `findings` | ☐ |
| R5 | `PATCH /api/v1/rules/{rule_id}` | admin | `{"enabled": false}` | 200, `enabled: false` | ☐ |
| R6 | `PUT /api/v1/rules/{rule_id}` | admin | règle d'exemple modifiée | 200, valeurs mises à jour | ☐ |
| R7 | `DELETE /api/v1/rules/{rule_id}` | admin | `id` de R2 | 200 `deleted` | ☐ |
| R8 | `DELETE /api/v1/rules/{rule_id}` | admin | même `id` | 404 | ☐ |
| AL1 | `GET /api/v1/alerts` | lecteur | `size=5` | 200, `results` (vide si le worker n'a rien déclenché) | ☐ |
| AL2 | `GET /api/v1/alerts` | lecteur | `status=nimporte` | 400 | ☐ |
| B1 | `GET /api/v1/blacklist` | admin | - | 200 `count` et `items` | ☐ |
| B2 | `DELETE /api/v1/blacklist/{ip}` | admin | `203.0.113.99` | 404 « IP absente de la liste noire » | ☐ |
| B3 | `DELETE /api/v1/blacklist/{ip}` | admin | `pas-une-ip` | 400 « Adresse IP invalide » | ☐ |

## Contrôle automatique

`docker compose exec web python -m pytest tests -q` : le test `test_openapi.py` vérifie que chaque route de l'application est documentée dans Swagger (et inversement). Une route ajoutée sans documentation fait échouer les tests.
