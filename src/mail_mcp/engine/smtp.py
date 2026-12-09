"""SMTP delivery. Connects only to the address netguard pinned."""

import contextlib
import smtplib
import socket
import ssl
from email.message import EmailMessage

from .imap import Endpoint
from .message import MailError
from .netguard import BlockedHost, resolve_public


@contextlib.contextmanager
def _session(ep: Endpoint, allow_private: bool, any_port: bool, timeout: int, resolver):
    ip = resolve_public(ep.host, ep.port, resolver=resolver, allow_private=allow_private, any_port=any_port)
    ctx = ssl.create_default_context()

    class Plain(smtplib.SMTP):
        def _get_socket(self, host, port, timeout):
            return socket.create_connection((ip, port), timeout)

    class Wrapped(smtplib.SMTP_SSL):
        def _get_socket(self, host, port, timeout):
            return self.context.wrap_socket(socket.create_connection((ip, port), timeout), server_hostname=host)

    try:
        smtp = Wrapped(ep.host, ep.port, timeout=timeout, context=ctx) if ep.security == "ssl" else Plain(ep.host, ep.port, timeout=timeout)
        with smtp:
            if ep.security == "starttls":
                smtp.starttls(context=ctx)
            if ep.security != "none" or smtp.has_extn("auth"):
                smtp.login(ep.username, ep.password)
            yield smtp
    except smtplib.SMTPAuthenticationError:
        raise MailError("SMTP login failed") from None
    except smtplib.SMTPRecipientsRefused:
        raise MailError("SMTP server refused the recipients") from None
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        if isinstance(exc, BlockedHost):
            raise
        raise MailError(f"SMTP send failed: {type(exc).__name__}") from None


def send_message(
    ep: Endpoint,
    msg: EmailMessage,
    recipients: list[str],
    allow_private: bool = False,
    any_port: bool = False,
    timeout: int = 30,
    resolver=socket.getaddrinfo,
) -> list[str]:
    """Returns the recipients the server refused when it accepted at least one (all refused raises)."""
    with _session(ep, allow_private, any_port, timeout, resolver) as smtp:
        return list(smtp.send_message(msg, from_addr=str(msg["From"]), to_addrs=recipients))


def check_login(ep: Endpoint, allow_private: bool = False, any_port: bool = False, timeout: int = 30, resolver=socket.getaddrinfo) -> None:
    """Connect and authenticate without sending anything."""
    with _session(ep, allow_private, any_port, timeout, resolver):
        pass
