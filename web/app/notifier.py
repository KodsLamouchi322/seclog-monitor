"""Notifications des alertes (module G) : e-mail SMTP et webhooks Slack, Discord et Teams.

Appelé par le worker après chaque passe d'évaluation : les alertes pas encore notifiées sont regroupées en UN
message par canal (un « digest » de 10 alertes au maximum), pour ne jamais inonder le SOC.
- Retry : 3 tentatives par canal avec attente croissante (1 s, 2 s) pour les pannes passagères (réseau, 429, 5xx) ;
  puis nouvelle tentative aux passes suivantes, 5 passes au maximum par alerte. Une erreur définitive
  (mauvais mot de passe SMTP, webhook refusé en 4xx) n'est pas répétée dans la passe.
- Chaque canal est suivi séparément : un canal en panne ne fait pas renvoyer les messages déjà reçus ailleurs.
- Les adresses de webhook contiennent un secret : elles ne sont jamais écrites dans les journaux.

Configuration (variables d'environnement) : SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM, SMTP_TO,
SMTP_STARTTLS, SMTP_SSL, SLACK_WEBHOOK_URL, DISCORD_WEBHOOK_URL, TEAMS_WEBHOOK_URL, APP_PUBLIC_URL.
Test de la configuration :  python -m app.notifier --test
"""
import logging
import os
import smtplib
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlencode, urlparse

import requests

from .alert_engine import ALERTS

log = logging.getLogger("seclog.notifier")
DIGEST_MAX = 10
MAX_NOTIFY_ATTEMPTS = 5
MAX_AGE = timedelta(hours=24)  # on ne notifie pas d'anciennes alertes quand un canal est configuré plus tard
TIMEOUT = 10
RETRIES = 3
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class TransientError(Exception):
    """Panne passagère : on réessaie."""


class PermanentError(Exception):
    """Refus définitif : inutile de réessayer dans la même passe."""


def clean(text) -> str:
    """Une seule ligne, sans retour chariot ni tabulation (anti-injection d'en-têtes et de mise en forme)."""
    return " ".join(str(text).split())


def window_text(minutes: int) -> str:
    return f"{minutes // 60} h" if minutes >= 60 and minutes % 60 == 0 else f"{minutes} min"


def search_link(alert: dict, base_url: str) -> str:
    """Lien vers la page de recherche déjà filtrée sur l'alerte (ou vers les règles si aucun filtre ne convient)."""
    base = base_url.rstrip("/")
    kind, key = alert["rule_type"], alert["key"]
    if kind == "failed_logins_by_ip":
        params = {"ip": key, "event_type": "authentication", "result": "failure"}
    elif kind == "sql_injection":
        params = {"ip": key, "event_type": "intrusion"}
    elif kind == "unauthorized_country":
        params = {"country": key, "event_type": "authentication", "result": "success"}
    else:
        return base + "/rules"
    return base + "/search?" + urlencode(params)


def alert_line(alert: dict) -> str:
    line = (f"[{str(alert['severity']).upper()}] {clean(alert['rule_name'])} : {clean(alert['key'])} - "
            f"{alert['count']} événement(s) sur {window_text(alert['window_minutes'])}")
    if alert.get("blocked"):
        line += " - IP bloquée"
    if alert.get("detail"):
        line += f" ({clean(alert['detail'])})"
    return line


def build_digest(alerts: list, overflow: int, base_url: str) -> tuple[str, str]:
    critical = sum(1 for a in alerts if a["severity"] == "critical")
    subject = f"[SecLog] {len(alerts)} nouvelle(s) alerte(s)" + (f" dont {critical} critique(s)" if critical else "")
    lines = []
    for alert in alerts:
        lines += [alert_line(alert), "  " + search_link(alert, base_url)]
    if overflow:
        lines.append(f"... et {overflow} autre(s) alerte(s), envoyée(s) à la prochaine passe.")
    return subject, "\n".join(lines)


# ------------------------------------------------------------------ canaux
class EmailChannel:
    name = "email"

    # mot de passe vide = serveur SMTP sans authentification
    def __init__(self, host, port, sender, recipients, user="", password="",  # nosec B107
                 starttls=True, use_ssl=False):
        self.host, self.port, self.sender, self.recipients = host, port, sender, recipients
        self.user, self.password, self.starttls, self.use_ssl = user, password, starttls, use_ssl

    def send(self, subject: str, text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = clean(subject)[:200]
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.recipients)
        msg.set_content(text)
        try:
            if self.use_ssl:
                smtp = smtplib.SMTP_SSL(self.host, self.port, timeout=TIMEOUT, context=ssl.create_default_context())
            else:
                smtp = smtplib.SMTP(self.host, self.port, timeout=TIMEOUT)
            with smtp:
                if self.starttls and not self.use_ssl:
                    smtp.starttls(context=ssl.create_default_context())
                if self.user:
                    smtp.login(self.user, self.password)
                smtp.send_message(msg)
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused) as exc:
            raise PermanentError("refusé par le serveur SMTP (" + type(exc).__name__ + ")") from exc
        except (smtplib.SMTPException, OSError) as exc:
            raise TransientError("SMTP indisponible (" + type(exc).__name__ + ")") from exc


class WebhookChannel:
    def __init__(self, name: str, url: str):
        self.name, self.url = name, url

    def payload(self, subject: str, text: str) -> dict:
        if self.name == "slack":  # Slack interprète < > & : on les neutralise (pas de @channel venu des logs)
            esc = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            return {"text": f"*{clean(subject)}*\n{esc}"}
        if self.name == "discord":  # allowed_mentions vide : aucune mention (@everyone, @here) possible
            return {"content": f"**{clean(subject)}**\n{text}"[:1900], "allowed_mentions": {"parse": []}}
        return {"type": "message", "attachments": [{  # Teams : carte adaptative (webhook « Workflows »)
            "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [
                            {"type": "TextBlock", "text": clean(subject), "weight": "Bolder", "wrap": True},
                            {"type": "TextBlock", "text": text.replace("\n", "\n\n"), "wrap": True}]}}]}

    def send(self, subject: str, text: str) -> None:
        try:
            resp = requests.post(self.url, json=self.payload(subject, text), timeout=TIMEOUT)
        except requests.RequestException as exc:  # le texte de l'exception contiendrait l'adresse secrète
            raise TransientError("erreur réseau (" + type(exc).__name__ + ")") from exc
        if resp.status_code == 429 or resp.status_code >= 500:
            raise TransientError(f"HTTP {resp.status_code}")
        if not 200 <= resp.status_code < 300:
            raise PermanentError(f"HTTP {resp.status_code}")


def deliver(channel, subject: str, text: str, sleep=time.sleep) -> str | None:
    """Envoie avec retry ; retourne None si c'est réussi, sinon le motif de l'échec."""
    last = ""
    for attempt in range(RETRIES):
        try:
            channel.send(subject, text)
            return None
        except PermanentError as exc:
            return str(exc)
        except TransientError as exc:
            last = str(exc)
            if attempt < RETRIES - 1:
                sleep(2 ** attempt)
    return last


class Notifier:
    def __init__(self, channels: list):
        self.channels = channels

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        channels = []
        recipients = [r.strip() for r in env.get("SMTP_TO", "").split(",") if "@" in r]
        if env.get("SMTP_HOST") and recipients:
            channels.append(EmailChannel(
                env["SMTP_HOST"], int(env.get("SMTP_PORT") or 587), env.get("SMTP_FROM") or "seclog@localhost",
                recipients, env.get("SMTP_USER", ""), env.get("SMTP_PASSWORD", ""),
                starttls=env.get("SMTP_STARTTLS", "1") == "1", use_ssl=env.get("SMTP_SSL", "0") == "1"))
        for name in ("slack", "discord", "teams"):
            url = env.get(f"{name.upper()}_WEBHOOK_URL", "").strip()
            if not url:
                continue
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.netloc:
                log.warning("%s_WEBHOOK_URL ignorée : une adresse https:// est requise", name.upper())
                continue
            channels.append(WebhookChannel(name, url))
        return cls(channels)


def send_pending(db, notifier: Notifier, now: datetime | None = None, base_url: str = "http://localhost:8000",
                 sleep=time.sleep) -> dict:
    """Notifie les alertes en attente (au plus DIGEST_MAX par passe) sur chaque canal configuré."""
    summary = {"channels": len(notifier.channels), "alerts": 0, "failed_channels": 0}
    if not notifier.channels:
        return summary
    now = now or datetime.now(timezone.utc)
    pending = [a for a in db[ALERTS].find({"notified": False, "created_at": {"$gte": now - MAX_AGE}})
               if a.get("notify_attempts", 0) < MAX_NOTIFY_ATTEMPTS]
    if not pending:
        return summary
    pending.sort(key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["created_at"]))
    batch, overflow = pending[:DIGEST_MAX], max(0, len(pending) - DIGEST_MAX)
    statuses = {a["_id"]: dict(a.get("notify_status") or {}) for a in batch}

    for channel in notifier.channels:
        todo = [a for a in batch if statuses[a["_id"]].get(channel.name) != "ok"]
        if not todo:
            continue
        subject, text = build_digest(todo, overflow, base_url)
        error = deliver(channel, subject, text, sleep)
        for alert in todo:
            statuses[alert["_id"]][channel.name] = "ok" if error is None else "échec : " + error
        if error:
            summary["failed_channels"] += 1
            log.error("Notification %s en échec : %s", channel.name, error)
        else:
            log.info("Notification %s envoyée (%s alerte(s))", channel.name, len(todo))

    for alert in batch:
        status = statuses[alert["_id"]]
        done = all(status.get(ch.name) == "ok" for ch in notifier.channels)
        update = {"notify_status": status, "notify_attempts": alert.get("notify_attempts", 0) + 1, "notified": done}
        if done:
            update["notified_at"] = now
        db[ALERTS].update_one({"_id": alert["_id"]}, {"$set": update})
        summary["alerts"] += 1
    return summary


def main(argv=None) -> int:
    """python -m app.notifier --test : envoie un message d'essai sur chaque canal configuré."""
    if "--test" not in (argv if argv is not None else sys.argv[1:]):
        print(__doc__)
        return 2
    notifier = Notifier.from_env()
    if not notifier.channels:
        print("Aucun canal configuré (voir SMTP_HOST et SMTP_TO, SLACK_WEBHOOK_URL, DISCORD_WEBHOOK_URL, "
              "TEAMS_WEBHOOK_URL).")
        return 1
    failures = 0
    for channel in notifier.channels:
        error = deliver(channel, "[SecLog] Message d'essai",
                        "Si tu lis ce message, les notifications SecLog Monitor fonctionnent sur ce canal.")
        print(f"  {channel.name:<8} " + ("OK" if error is None else "ÉCHEC : " + error))
        failures += error is not None
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
