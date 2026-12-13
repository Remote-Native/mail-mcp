"""HTML for the onboarding site. Plain strings; every dynamic value goes through esc()."""

import html
import time

STYLE = """
body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}fieldset{border:1px solid #ccc;margin:1rem 0;padding:.5rem 1rem}
label{display:block;margin:.5rem 0 .1rem;font-size:.9rem}input,select{width:100%;padding:.4rem;box-sizing:border-box}
button{padding:.5rem 1rem;margin-top:.8rem;cursor:pointer}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #ddd;padding:.3rem .4rem;text-align:left;font-size:.9rem;vertical-align:top}
.err{background:#fde8e8;border:1px solid #c33;padding:.6rem 1rem}.ok{background:#e8f5e8;border:1px solid #393;padding:.6rem 1rem}
code,.key{font-family:ui-monospace,monospace;background:#f2f2f2;padding:.1rem .3rem;word-break:break-all}.row{display:flex;gap:1rem}.row>div{flex:1}
.muted{color:#666;font-size:.9rem}
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def page(title: str, body: str) -> str:
    return (
        f'<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="robots" content="noindex"><title>{esc(title)}</title><style>{STYLE}</style></head><body>{body}</body></html>'
    )


def _error(message: str | None) -> str:
    return f'<p class="err">{esc(message)}</p>' if message else ""


def login(base: str, nxt: str = "", error: str | None = None) -> str:
    return page(
        "Anmelden",
        f"""<h1>E-Mail-Connector für Claude</h1>{_error(error)}
<p>Melden Sie sich mit Ihrem persönlichen Zugangsschlüssel an. Den Schlüssel erhalten Sie über den Einladungslink Ihres Administrators.</p>
<form method="post" action="{esc(base)}/login"><input type="hidden" name="next" value="{esc(nxt)}"><label for="key">Zugangsschlüssel</label>
<input id="key" name="key" type="password" autocomplete="off" required><button type="submit">Anmelden</button></form>""",
    )


def consent(base: str, email: str, csrf: str, request_id: str, client_name: str) -> str:
    return page(
        "Zugriff erlauben",
        f"""<h1>Zugriff erlauben?</h1><p><b>{esc(client_name)}</b> möchte in Ihrem Namen (<b>{esc(email)}</b>) auf Ihre hinterlegten
Postfächer zugreifen: lesen, suchen, Entwürfe anlegen und ordnen. Gelöscht wird nie etwas. Senden ist nur möglich, wenn der Administrator es
für ein Postfach freigeschaltet hat.</p>
<form method="post" action="{esc(base)}/consent"><input type="hidden" name="csrf" value="{esc(csrf)}">
<input type="hidden" name="request" value="{esc(request_id)}">
<button name="decision" value="allow">Erlauben</button> <button name="decision" value="deny">Ablehnen</button></form>""",
    )


def invite(base: str, code: str) -> str:
    return page(
        "Einladung",
        f"""<h1>Willkommen</h1><p>Mit diesem Schritt erzeugen Sie Ihren persönlichen API-Key. Er wird nur einmal angezeigt.
Der Einladungslink ist danach verbraucht.</p>
<form method="post" action="{esc(base)}/invite/{esc(code)}"><button type="submit">API-Key erzeugen</button></form>""",
    )


def other_browser() -> str:
    return page(
        "Anderer Browser",
        "<h1>Anfrage nicht freigegeben</h1><p>Diese Verbindung wurde in einem anderen Browser gestartet. Aus Sicherheitsgründen kann sie hier nicht "
        "bestätigt werden. Klicken Sie in Claude erneut auf <b>Verbinden</b>, im selben Browser, in dem Sie sich hier anmelden. "
        "Haben Sie diesen Link von jemand anderem erhalten, klicken Sie nicht auf Erlauben und schließen Sie die Seite.</p>",
    )


def not_found() -> str:
    return page(
        "Nicht gefunden", "<h1>Link ungültig</h1><p>Dieser Link ist abgelaufen oder wurde bereits verwendet. Bitten Sie um einen neuen.</p>"
    )


def key_page(base: str, key: str, mcp_url: str) -> str:
    return page(
        "Ihr Zugangsschlüssel",
        f"""<h1>Ihr Zugangsschlüssel</h1>
<p class="ok">Speichern Sie den Schlüssel jetzt, am besten in Ihrem Passwortmanager. Er wird nicht noch einmal angezeigt.
Bei Verlust erzeugen Sie auf der Startseite einen neuen.</p>
<p class="key">{esc(key)}</p>
<h2>So geht es weiter</h2>
<ol><li>Hinterlegen Sie auf der Startseite Ihre Postfächer.</li>
<li>In Claude ist der Connector bereits eingerichtet. Klicken Sie dort bei <b>E-Mail</b> auf <b>Verbinden</b> und melden Sie sich hier mit dem Schlüssel an.</li></ol>
<p class="muted">Für Administratoren: Server URL des Connectors ist <code>{esc(mcp_url)}</code>. Es wird kein API-Key eingetragen, jeder Nutzer meldet sich selbst an.</p>
<p><a href="{esc(base)}/">Weiter zu Ihren Postfächern</a></p>""",
    )


def _perm(p: dict) -> str:
    names = {"draft": "Entwürfe", "organize": "Ordnen und Löschen (Löschen nur nach Rückfrage)"}
    allowed = [names[x] for x in p["permissions"] if x in names]
    send = (
        f"Senden freigegeben für: {', '.join(p['allowed_recipients']) or 'keine Empfänger'}"
        if p["can_send"]
        else "Senden: nicht freigeschaltet"
    )
    return esc(f"Lesen, {', '.join(allowed)}. {send}" if allowed else f"Lesen. {send}")


def dashboard(
    base: str,
    email: str,
    csrf: str,
    boxes: list[dict],
    audit: list[dict],
    mcp_url: str,
    error: str | None = None,
    values: dict | None = None,
    shared: list[dict] | None = None,
) -> str:
    v = values or {}

    def val(name: str, default: str = "") -> str:
        return esc(v.get(name, default))

    def sel(name: str, option: str, default: str) -> str:
        return " selected" if v.get(name, default) == option else ""

    rows = "".join(
        f"<tr><td>{esc(b['name'])}</td><td>{esc(b['address'])}<br><span class=muted>IMAP {esc(b['imap'])}"
        f"{' / SMTP ' + esc(b['smtp']) if b['smtp'] else ' (ohne SMTP)'}</span>"
        f"{'<br><span class=muted>Freigegeben für: ' + esc(', '.join(b['shared_with'])) + '</span>' if b.get('shared_with') else ''}</td><td>{_perm(b)}</td>"
        f'<td><form method="post" action="{esc(base)}/mailboxes/{esc(b["name"])}/delete">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}"><button>Entfernen</button></form></td></tr>'
        for b in boxes
    )
    table = (
        f"<table><tr><th>Name</th><th>Adresse</th><th>Rechte</th><th></th></tr>{rows}</table>"
        if boxes
        else "<p>Noch kein Postfach hinterlegt.</p>"
    )
    shared_rows = "".join(
        f"<tr><td>{esc(b['name'])}</td><td>{esc(b['address'])}<br><span class=muted>von {esc(b['owner'])}, über {esc(b['via'])}</span></td>"
        f"<td>{_perm(b)}</td></tr>"
        for b in shared or []
    )
    shared_table = (
        f"<h2>Mit Ihnen geteilt</h2><table><tr><th>Name</th><th>Adresse</th><th>Rechte</th></tr>{shared_rows}</table>"
        if shared_rows
        else ""
    )
    log = "".join(
        f"<tr><td>{esc(time.strftime('%d.%m. %H:%M', time.gmtime(a['ts'])))} UTC</td><td>{esc(a['mailbox'] or '')}</td>"
        f"<td>{esc(a['action'])}</td><td>{esc(a['status'])} {esc(a['reason'])}</td></tr>"
        for a in audit
    )
    return page(
        "Ihre Postfächer",
        f"""<h1>Ihre Postfächer</h1><p class="muted">Angemeldet als {esc(email)}</p>{_error(error)}{table}{shared_table}
<h2>Postfach hinzufügen</h2>
<p class="muted">Verwenden Sie wenn möglich ein App-Passwort. Die Zugangsdaten werden vor dem Speichern getestet und verschlüsselt abgelegt.
Es wird nie etwas gelöscht. Senden schaltet nur der Administrator frei.</p>
<form method="post" action="{esc(base)}/mailboxes"><input type="hidden" name="csrf" value="{esc(csrf)}">
<label>Kurzname (z. B. info)</label><input name="name" value="{val("name")}" required>
<label>E-Mail-Adresse</label><input name="address" value="{val("address")}" required>
<label>Absendername (optional)</label><input name="from_name" value="{val("from_name")}">
<fieldset><legend>Eingang (IMAP)</legend><div class="row"><div><label>Server</label><input name="imap_host" value="{val("imap_host")}" required></div>
<div><label>Port</label><input name="imap_port" value="{val("imap_port", "993")}"></div>
<div><label>Verschlüsselung</label><select name="imap_security"><option value="ssl"{sel("imap_security", "ssl", "ssl")}>SSL/TLS</option>
<option value="starttls"{sel("imap_security", "starttls", "ssl")}>STARTTLS</option></select></div></div>
<label>Benutzername (leer = E-Mail-Adresse)</label><input name="username" value="{val("username")}">
<label>Passwort</label><input name="password" type="password" autocomplete="off" required></fieldset>
<fieldset><legend>Ausgang (SMTP, optional, nur nötig zum Senden)</legend><div class="row"><div><label>Server</label>
<input name="smtp_host" value="{val("smtp_host")}"></div><div><label>Port</label><input name="smtp_port" value="{val("smtp_port", "465")}"></div>
<div><label>Verschlüsselung</label><select name="smtp_security"><option value="ssl"{sel("smtp_security", "ssl", "ssl")}>SSL/TLS</option>
<option value="starttls"{sel("smtp_security", "starttls", "ssl")}>STARTTLS</option></select></div></div>
<label>Benutzername (leer = wie IMAP)</label><input name="smtp_username" value="{val("smtp_username")}">
<label>Passwort (leer = wie IMAP)</label><input name="smtp_password" type="password" autocomplete="off"></fieldset>
<button type="submit">Testen und speichern</button></form>
<h2>Claude verbinden</h2><p>In Claude beim Connector <b>E-Mail</b> auf <b>Verbinden</b> klicken und hier anmelden.
<span class="muted">(Server URL für Administratoren: <code>{esc(mcp_url)}</code>)</span></p>
<form method="post" action="{esc(base)}/disconnect"><input type="hidden" name="csrf" value="{esc(csrf)}">
<button>Alle Claude-Verbindungen trennen</button></form>
<form method="post" action="{esc(base)}/key"><input type="hidden" name="csrf" value="{esc(csrf)}">
<button>Neuen Zugangsschlüssel erzeugen (der alte wird ungültig)</button></form>
<h2>Letzte Aktivität</h2>{"<table>" + log + "</table>" if log else "<p>Noch keine Aktivität.</p>"}
<form method="post" action="{esc(base)}/logout"><input type="hidden" name="csrf" value="{esc(csrf)}"><button>Abmelden</button></form>""",
    )
