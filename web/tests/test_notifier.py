import smtplib
from datetime import datetime, timedelta, timezone

import pytest
import requests
from fakes import FakeDb

import app.notifier as notifier_module
from app.alert_engine import ALERTS
from app.notifier import (DIGEST_MAX, MAX_NOTIFY_ATTEMPTS, EmailChannel, Notifier, PermanentError, TransientError,
                          WebhookChannel, alert_line, build_digest, clean, deliver, search_link, send_pending)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
BASE = "https://seclog.example"


def make_alert(**overrides):
    alert = {"rule_id": "r1", "rule_name": "Brute force", "rule_type": "failed_logins_by_ip", "severity": "high",
             "key": "185.220.101.45", "count": 12, "detail": "", "window_minutes": 15, "status": "open",
             "blocked": True, "block_note": "", "created_at": NOW, "notified": False, "notify_attempts": 0,
             "notify_status": {}}
    alert.update(overrides)
    return alert


class FakeChannel:
    """Canal d'essai : échoue selon une liste de résultats (None = succès, exception = échec)."""
    def __init__(self, name="email", outcomes=()):
        self.name, self.outcomes, self.sent = name, list(outcomes), []

    def send(self, subject, text):
        self.sent.append((subject, text))
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if outcome:
            raise outcome


def no_sleep(_seconds):
    pass


# ------------------------------------------------------------- messages
def test_ligne_et_lien_de_recherche():
    alert = make_alert()
    assert alert_line(alert) == "[HIGH] Brute force : 185.220.101.45 - 12 événement(s) sur 15 min - IP bloquée"
    assert search_link(alert, BASE + "/") == (
        BASE + "/search?ip=185.220.101.45&event_type=authentication&result=failure")


@pytest.mark.parametrize("rule_type,key,expected", [
    ("sql_injection", "1.2.3.4", "/search?ip=1.2.3.4&event_type=intrusion"),
    ("unauthorized_country", "RU", "/search?country=RU&event_type=authentication&result=success"),
    ("silent_host", "fw-edge-01", "/rules"),
])
def test_liens_selon_le_type(rule_type, key, expected):
    assert search_link(make_alert(rule_type=rule_type, key=key), BASE) == BASE + expected


def test_duree_en_heures_et_detail():
    line = alert_line(make_alert(window_minutes=60, blocked=False, detail="utilisateurs : alice"))
    assert "sur 1 h" in line and line.endswith("(utilisateurs : alice)") and "bloquée" not in line


def test_digest_titre_et_depassement():
    subject, text = build_digest([make_alert(severity="critical"), make_alert()], overflow=3, base_url=BASE)
    assert subject == "[SecLog] 2 nouvelle(s) alerte(s) dont 1 critique(s)"
    assert "et 3 autre(s) alerte(s)" in text and text.count(BASE + "/search?") == 2


def test_clean_supprime_les_sauts_de_ligne():
    assert clean("Règle\r\nBcc: evil@x.com\t!") == "Règle Bcc: evil@x.com !"


# ------------------------------------------------------------ webhooks
def test_slack_neutralise_les_mentions():
    payload = WebhookChannel("slack", "https://hooks.example/x").payload("Sujet", "ligne <!channel> & <@U123>")
    assert "<!channel>" not in payload["text"] and "&lt;!channel&gt; &amp;" in payload["text"]
    assert payload["text"].startswith("*Sujet*")


def test_discord_sans_mention_et_tronque():
    payload = WebhookChannel("discord", "https://hooks.example/x").payload("Sujet", "@everyone " + "x" * 5000)
    assert payload["allowed_mentions"] == {"parse": []} and len(payload["content"]) <= 1900


def test_teams_carte_adaptative():
    payload = WebhookChannel("teams", "https://hooks.example/x").payload("Sujet", "a\nb")
    card = payload["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and card["body"][1]["text"] == "a\n\nb"


class FakeResponse:
    def __init__(self, status):
        self.status_code = status


@pytest.mark.parametrize("status,error", [(200, None), (204, None), (500, TransientError), (429, TransientError),
                                          (404, PermanentError), (400, PermanentError)])
def test_classement_des_reponses_http(monkeypatch, status, error):
    monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse(status))
    channel = WebhookChannel("slack", "https://hooks.example/secret-token")
    if error is None:
        channel.send("s", "t")
    else:
        with pytest.raises(error):
            channel.send("s", "t")


def test_erreur_reseau_sans_fuite_du_secret(monkeypatch):
    def boom(*a, **k):
        raise requests.ConnectionError("Max retries exceeded with url: https://hooks.example/secret-token")
    monkeypatch.setattr(requests, "post", boom)
    with pytest.raises(TransientError) as info:
        WebhookChannel("slack", "https://hooks.example/secret-token").send("s", "t")
    assert "secret-token" not in str(info.value) and "ConnectionError" in str(info.value)


# ---------------------------------------------------------------- e-mail
class FakeSmtp:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.calls, self.message = host, port, [], None
        FakeSmtp.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, msg):
        self.message = msg
        self.calls.append("send")


@pytest.fixture
def smtp(monkeypatch):
    FakeSmtp.instances = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    return FakeSmtp


def test_email_envoye_avec_starttls_et_connexion(smtp):
    EmailChannel("mail.example", 587, "seclog@example.com", ["soc@example.com", "ops@example.com"],
                 user="u", password="p").send("[SecLog] test\r\nBcc: evil@x.com", "corps")
    server = smtp.instances[0]
    assert (server.host, server.port) == ("mail.example", 587)
    assert server.calls == ["starttls", ("login", "u"), "send"]
    assert server.message["Subject"] == "[SecLog] test Bcc: evil@x.com"
    assert server.message["To"] == "soc@example.com, ops@example.com" and "Bcc" not in server.message


def test_email_sans_chiffrement_ni_connexion(smtp):
    EmailChannel("mailhog", 1025, "a@b.c", ["soc@b.c"], starttls=False).send("s", "t")
    assert smtp.instances[0].calls == ["send"]


@pytest.mark.parametrize("raised,expected", [
    (smtplib.SMTPAuthenticationError(535, b"bad"), PermanentError),
    (smtplib.SMTPRecipientsRefused({}), PermanentError),
    (smtplib.SMTPServerDisconnected("x"), TransientError),
    (ConnectionRefusedError(), TransientError),
])
def test_erreurs_smtp(monkeypatch, raised, expected):
    class Failing(FakeSmtp):
        def send_message(self, msg):
            raise raised
    monkeypatch.setattr(smtplib, "SMTP", Failing)
    with pytest.raises(expected):
        EmailChannel("h", 587, "a@b.c", ["x@y.z"], starttls=False).send("s", "t")


# ---------------------------------------------------------------- retry
def test_retry_puis_succes():
    waits, channel = [], FakeChannel(outcomes=[TransientError("HTTP 503"), TransientError("HTTP 503"), None])
    assert deliver(channel, "s", "t", sleep=waits.append) is None
    assert len(channel.sent) == 3 and waits == [1, 2]


def test_retry_epuise():
    channel = FakeChannel(outcomes=[TransientError("HTTP 503")] * 5)
    assert deliver(channel, "s", "t", sleep=no_sleep) == "HTTP 503" and len(channel.sent) == 3


def test_erreur_definitive_non_repetee():
    channel = FakeChannel(outcomes=[PermanentError("HTTP 404")])
    assert deliver(channel, "s", "t", sleep=no_sleep) == "HTTP 404" and len(channel.sent) == 1


# ------------------------------------------------------------ configuration
def test_configuration_depuis_l_environnement():
    env = {"SMTP_HOST": "mailhog", "SMTP_PORT": "1025", "SMTP_TO": "soc@x.fr, pas-un-mail, ops@x.fr",
           "SMTP_STARTTLS": "0", "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T/B/X",
           "DISCORD_WEBHOOK_URL": "http://pas-https.example/x", "TEAMS_WEBHOOK_URL": ""}
    channels = Notifier.from_env(env).channels
    assert [c.name for c in channels] == ["email", "slack"]  # Discord ignoré : pas en https
    assert channels[0].recipients == ["soc@x.fr", "ops@x.fr"] and channels[0].starttls is False


def test_email_sans_destinataire_ignore():
    assert Notifier.from_env({"SMTP_HOST": "mailhog"}).channels == []
    assert Notifier.from_env({}).channels == []


# --------------------------------------------------------------- passes
def pending_db(*alerts):
    db = FakeDb()
    for alert in alerts:
        db[ALERTS].insert_one(alert)
    return db


def test_notification_marque_les_alertes():
    db, channel = pending_db(make_alert(), make_alert(key="5.6.7.8")), FakeChannel()
    summary = send_pending(db, Notifier([channel]), now=NOW, base_url=BASE, sleep=no_sleep)
    assert summary == {"channels": 1, "alerts": 2, "failed_channels": 0}
    assert len(channel.sent) == 1 and "5.6.7.8" in channel.sent[0][1]  # un seul message pour les deux alertes
    stored = db[ALERTS].docs
    assert all(a["notified"] is True and a["notify_status"] == {"email": "ok"} and a["notified_at"] == NOW
               for a in stored)


def test_aucun_canal_rien_n_est_envoye_ni_marque():
    db = pending_db(make_alert())
    assert send_pending(db, Notifier([]), now=NOW)["alerts"] == 0
    assert db[ALERTS].docs[0]["notified"] is False


def test_alertes_deja_notifiees_ou_anciennes_ignorees():
    db = pending_db(make_alert(notified=True), make_alert(created_at=NOW - timedelta(hours=25)))
    channel = FakeChannel()
    assert send_pending(db, Notifier([channel]), now=NOW)["alerts"] == 0 and channel.sent == []


def test_echec_reessaye_a_la_passe_suivante():
    db = pending_db(make_alert())
    channel = FakeChannel(outcomes=[TransientError("HTTP 503")] * 3)
    first = send_pending(db, Notifier([channel]), now=NOW, sleep=no_sleep)
    assert first["failed_channels"] == 1
    alert = db[ALERTS].docs[0]
    assert alert["notified"] is False and alert["notify_attempts"] == 1
    assert "HTTP 503" in alert["notify_status"]["email"]
    send_pending(db, Notifier([channel]), now=NOW + timedelta(minutes=1), sleep=no_sleep)
    alert = db[ALERTS].docs[0]
    assert alert["notified"] is True and alert["notify_attempts"] == 2


def test_un_canal_en_panne_ne_fait_pas_renvoyer_les_autres():
    db = pending_db(make_alert())
    email, slack = FakeChannel("email"), FakeChannel("slack", outcomes=[PermanentError("HTTP 404")])
    send_pending(db, Notifier([email, slack]), now=NOW, sleep=no_sleep)
    assert db[ALERTS].docs[0]["notified"] is False
    slack.outcomes = []
    send_pending(db, Notifier([email, slack]), now=NOW + timedelta(minutes=1), sleep=no_sleep)
    assert len(email.sent) == 1 and len(slack.sent) == 2  # l'e-mail n'a pas été renvoyé
    assert db[ALERTS].docs[0]["notified"] is True


def test_abandon_apres_le_maximum_de_tentatives():
    db = pending_db(make_alert(notify_attempts=MAX_NOTIFY_ATTEMPTS))
    channel = FakeChannel()
    assert send_pending(db, Notifier([channel]), now=NOW)["alerts"] == 0 and channel.sent == []


def test_digest_limite_et_critiques_d_abord():
    alerts = [make_alert(key=f"8.8.8.{n}", severity="medium") for n in range(DIGEST_MAX + 3)]
    alerts.append(make_alert(key="9.9.9.9", severity="critical"))
    db, channel = pending_db(*alerts), FakeChannel()
    summary = send_pending(db, Notifier([channel]), now=NOW, sleep=no_sleep)
    assert summary["alerts"] == DIGEST_MAX
    subject, text = channel.sent[0]
    assert "dont 1 critique" in subject and text.index("9.9.9.9") < text.index("8.8.8.0")
    assert "et 4 autre(s) alerte(s)" in text
    assert sum(1 for a in db[ALERTS].docs if not a["notified"]) == 4


def test_message_d_essai_en_ligne_de_commande(monkeypatch, capsys):
    channel = FakeChannel("slack")
    monkeypatch.setattr(notifier_module.Notifier, "from_env", classmethod(lambda cls, env=None: cls([channel])))
    assert notifier_module.main(["--test"]) == 0
    assert "slack" in capsys.readouterr().out and "Message d'essai" in channel.sent[0][0]
    monkeypatch.setattr(notifier_module.Notifier, "from_env", classmethod(lambda cls, env=None: cls([])))
    assert notifier_module.main(["--test"]) == 1
    assert notifier_module.main([]) == 2
