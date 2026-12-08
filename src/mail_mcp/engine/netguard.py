"""SSRF guard for user-supplied mail hosts.

Resolve the host, refuse anything that is not a public address, and return ONE
address that the caller must connect to (pinned), so a second DNS answer cannot
redirect the connection after the check (DNS rebinding).
"""
import ipaddress
import socket

MAIL_PORTS = frozenset({143, 993, 465, 587})


class BlockedHost(Exception):
    pass


def _public(ip_text: str) -> bool:
    ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # is_global alone still lets multicast through
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def resolve_public(host: str, port: int, resolver=socket.getaddrinfo,
                   allow_private: bool = False, any_port: bool = False) -> str:
    if not any_port and port not in MAIL_PORTS:
        raise BlockedHost(f"port {port} is not a mail port ({sorted(MAIL_PORTS)})")
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise BlockedHost(f"cannot resolve {host!r}") from exc
    addrs = [i[4][0] for i in infos]
    if not addrs:
        raise BlockedHost(f"no address for {host!r}")
    if not allow_private:
        for a in addrs:
            if not _public(a):
                raise BlockedHost(f"{host!r} resolves to a non-public address")
    return addrs[0]
