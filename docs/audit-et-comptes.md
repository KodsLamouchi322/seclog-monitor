# Journal d'audit et gestion des comptes (US09 et US13)

## Journal d'audit

Chaque action sensible écrit une ligne dans la collection MongoDB `audit_log` (module `web/app/audit.py`) :
qui (acteur, rôle), quoi (action), sur quoi (cible), quand (`at`, UTC), depuis quelle adresse IP, avec quel résultat
(`success`, `failure` ou `denied`) et un détail. Jamais de mot de passe ni de jeton. Chaque ligne est aussi écrite
dans les logs de l'application (donc visible dans ELK).

| Catégorie | Actions enregistrées |
|---|---|
| `admin` (actions d'administration) | création, modification, changement de rôle, désactivation, réactivation de compte ; réinitialisation de mot de passe ; déblocage manuel d'une IP |
| `config` (modifications de configuration) | création, modification, activation ou désactivation, suppression d'une règle d'alerte |
| `access` (accès sensibles) | connexion réussie ou échouée ; IP bloquée après 5 échecs ; accès refusé (droits insuffisants) ; export CSV de logs ; consultation et export du rapport de conformité |

Si MongoDB est indisponible, l'action métier n'est pas bloquée : l'erreur est écrite dans les logs.
Pour ajouter une action : l'inscrire dans `ACTIONS` (`audit.py`) puis appeler `record("ma.action", ...)`.

## Gestion des comptes (page `/admin`, réservée aux admins)

| Route | Rôle |
|---|---|
| `GET /api/v1/users` | lister les comptes (jamais le hash du mot de passe) |
| `POST /api/v1/users` | créer un compte (mot de passe temporaire généré si absent, affiché une seule fois) |
| `PATCH /api/v1/users/<nom>` | changer le rôle, l'e-mail ou l'état (`active`) |
| `POST /api/v1/users/<nom>/password-reset` | nouveau mot de passe temporaire |

Règles de sécurité :
- un compte n'est jamais supprimé, seulement désactivé (un compte désactivé ne peut plus se connecter) ;
- un admin ne peut pas changer son propre rôle ni se désactiver : il reste toujours au moins un admin ;
- désactiver un compte, changer son rôle ou réinitialiser son mot de passe ferme ses sessions ouvertes ;
- un compte désactivé qui saisit le bon mot de passe reçoit 403 (`account_disabled`) sans compter comme un échec
  de force brute.

La même page liste les adresses IP bloquées et permet de les débloquer (`GET` et `DELETE /api/v1/blacklist`).

## Rapport de conformité mensuel (page `/reports`, analyste et admin, lecture seule)

Il lit le journal d'audit et les alertes pour **un mois civil en UTC** (début inclus, fin exclue ; par défaut le mois
en cours).

| Route | Rôle |
|---|---|
| `GET /api/v1/reports/compliance?month=AAAA-MM` | rapport complet en JSON |
| `GET /api/v1/reports/compliance/export?month=AAAA-MM` | journal d'audit du mois en CSV (10 000 lignes au maximum) |

Contenu : chiffres clés ; actions d'administration, modifications de configuration et accès sensibles (total, détail
par action, 200 dernières lignes) ; alertes du mois par gravité et par statut, IP bloquées automatiquement, alertes
critiques non résolues. Les connexions réussies sont comptées mais pas listées une à une.

Lecture seule : aucune route du rapport n'accepte POST, PUT, PATCH ou DELETE (405). Seule la consultation est
journalisée (`report.view`, `report.export`). Pour réserver le rapport aux seuls admins, changer le niveau demandé
dans `required_level()` (`web/app/access.py`). La page s'imprime proprement (bouton « Imprimer / PDF »).
