# CI/CD et sécurité (module K)

Pipeline : `.github/workflows/ci.yml` (GitHub Actions). Il s'exécute à chaque push sur `main` ou `feature/**`, et à chaque pull request vers `main`.

| Job | Rôle | Échoue si... |
|---|---|---|
| `test` | flake8, pytest avec couverture, rapport HTML en artefact | une erreur de style, un test en échec, couverture < 70 % |
| `security` | Bandit (code), gitleaks (secrets, historique complet), Trivy (dépendances, secrets, configuration) | vulnérabilité moyenne ou haute du code, secret détecté, CVE critique ou haute avec correctif disponible |
| `sonarcloud` | analyse de qualité et « quality gate » | le quality gate n'est pas respecté ; **ignoré** tant que `SONAR_TOKEN` n'existe pas |
| `build` | construit l'image Docker, la scanne avec Trivy, la publie sur GitHub Container Registry (`ghcr.io/<utilisateur>/seclog-web`, étiquettes `latest` et SHA du commit, branche `main` seulement) | l'image contient une CVE critique ou haute avec correctif |
| `staging` | démarre toute la stack dans le runner (`docker compose up --wait`) puis un test de fumée : `/health`, accès protégé (401, 302), connexion, Swagger, API des fichiers | un service ne démarre pas ou un contrôle échoue |

Les secrets de staging (mots de passe MongoDB et Redis, clé de session) sont générés au hasard à chaque exécution et ne sont jamais commités.

## Mise en place de SonarCloud (une fois)

1. Va sur https://sonarcloud.io, connecte-toi avec GitHub, **Analyze new project**, choisis `seclog-monitor`.
2. Note l'**organisation** et la **clé du projet** affichées, et corrige-les si besoin dans `sonar-project.properties` (`sonar.organization`, `sonar.projectKey`).
3. Dans SonarCloud : **My Account > Security > Generate Token**. Copie le jeton.
4. Dans GitHub : dépôt > **Settings > Secrets and variables > Actions > New repository secret**, nom `SONAR_TOKEN`, valeur = le jeton.
5. Désactive l'analyse automatique de SonarCloud (Administration > Analysis Method) pour garder celle du pipeline.

## Environnement « staging »

Le job `staging` utilise un environnement GitHub nommé `staging` : GitHub le crée tout seul au premier passage. Tu peux ajouter une règle de validation manuelle dans **Settings > Environments > staging**.

## Badges pour le README

```markdown
![CI](https://github.com/KodsLamouchi322/seclog-monitor/actions/workflows/ci.yml/badge.svg)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=KodsLamouchi322_seclog-monitor&metric=alert_status)](https://sonarcloud.io/dashboard?id=KodsLamouchi322_seclog-monitor)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=KodsLamouchi322_seclog-monitor&metric=coverage)](https://sonarcloud.io/dashboard?id=KodsLamouchi322_seclog-monitor)
```

## En local

```bash
docker compose build web                       # une fois : installe pytest-cov et fakeredis
docker compose exec web python -m pytest tests -q --cov=app --cov-report=html
```
Le rapport est dans `web/htmlcov/index.html`. Bandit : `pip install bandit && bandit -r web/app -ll`.

## Pièges rencontrés

- **Scan Trivy de l'image rouge alors que le Dockerfile est à jour** : le cache GitHub Actions rejouait l'ancienne
  étape `apt-get upgrade`. Le paramètre `APT_REFRESH` (valeur = numéro d'exécution du CI) la refait à chaque passage.
- **`seclog-web` « unhealthy » en staging** : son healthcheck appelait `/health`, qui vérifie aussi Elasticsearch,
  MongoDB, Redis et Logstash. Il interroge maintenant un fichier statique (gunicorn répond). Le test de fumée appelle
  toujours `/health` à la fin : c'est lui qui vérifie que toute la pile est prête.
