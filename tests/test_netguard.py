import socket

import pytest

from mail_mcp.engine.netguard import BlockedHost, resolve_public


def fake(*ips):
    def resolver(host, port, **kw):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    return resolver


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
        "240.0.0.1",
    ],
)
def test_blocks_non_public_addresses(ip):
    with pytest.raises(BlockedHost):
        resolve_public("mail.example.com", 993, resolver=fake(ip))


def test_blocks_if_any_resolved_address_is_internal():
    with pytest.raises(BlockedHost):
        resolve_public("mail.example.com", 993, resolver=fake("93.184.216.34", "10.0.0.1"))


def test_allows_public_and_returns_pinned_ip():
    assert resolve_public("mail.example.com", 993, resolver=fake("93.184.216.34")) == "93.184.216.34"


def test_ip_literal_is_checked_too():
    with pytest.raises(BlockedHost):
        resolve_public("127.0.0.1", 993)


@pytest.mark.parametrize("port", [22, 80, 443, 3306, 5432, 6379, 0, 99999])
def test_blocks_non_mail_ports(port):
    with pytest.raises(BlockedHost):
        resolve_public("mail.example.com", port, resolver=fake("93.184.216.34"))


@pytest.mark.parametrize("port", [143, 993, 465, 587])
def test_allows_mail_ports(port):
    assert resolve_public("mail.example.com", port, resolver=fake("93.184.216.34"))


def test_unresolvable_host_blocked():
    def boom(*a, **k):
        raise socket.gaierror("nope")

    with pytest.raises(BlockedHost):
        resolve_public("nonexistent.invalid", 993, resolver=boom)


def test_allow_private_is_an_explicit_internal_switch():
    assert resolve_public("greenmail", 3143, resolver=fake("172.18.0.2"), allow_private=True, any_port=True) == "172.18.0.2"
