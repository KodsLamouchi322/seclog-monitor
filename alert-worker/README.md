# Worker d'alerting et notifications

Le worker utilise le code de `web/app` (`worker.py`, `alert_engine.py`, `alerting.py`, `notifier.py`) et la même image
que l'application web. Ce dossier contient les blocs à ajouter à `docker-compose.yml` et le modèle de configuration.

| Fichier | Rôle |
|---|---|
| `service.yml` | service `alert-worker` (évaluation des règles, alertes, blocage d'IP, notifications) |
| `mailhog.yml` | boîte mail de test : interface http://localhost:8025, SMTP interne `mailhog:1025` |
| `notifications.env.example` | variables à copier dans `.env` (SMTP, webhooks Slack, Discord, Teams) |

Ajout d'un bloc au compose (depuis la racine du dépôt, une seule fois par bloc) :

    awk 'FNR==NR{snip=snip $0 "\n"; next} /^networks:/{printf "%s", snip} {print}' \
        alert-worker/<fichier>.yml docker-compose.yml > docker-compose.new && mv docker-compose.new docker-compose.yml

Les variables du `.env` sont lues au démarrage du conteneur : après une modification, relancer avec
`docker compose up -d --force-recreate alert-worker`.

Test de la configuration, sans attendre une vraie alerte :

    MSYS_NO_PATHCONV=1 docker compose exec alert-worker python -m app.notifier --test

Les adresses internes (10.x, 192.168.x, 127.x...) ne sont jamais bloquées ; `ALERT_NEVER_BLOCK` ajoute des adresses ou
réseaux protégés, séparés par des virgules.
