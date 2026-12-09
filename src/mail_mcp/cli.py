"""Command line: run the server and do the admin work. Admin actions (who may use it, who may send) are never reachable from the web."""

import argparse
import base64
import os
import sys
from pathlib import Path

from mail_mcp.service import Permission

from .gateway.store import Store, StoreError
from .gateway.vault import Vault

DB = os.environ.get("MAIL_MCP_DB", "/data/gateway.db")
KEY_FILE = os.environ.get("MAIL_MCP_KEY_FILE", "/keys/master.key")


def _host() -> str:
    host = os.environ.get("MAIL_MCP_HOST", "")
    if not host:
        sys.exit("MAIL_MCP_HOST is not set (the public host name, for example micfil.remote-native.com)")
    return host


def _base() -> str:
    return os.environ.get("MAIL_MCP_BASE_PATH", "").rstrip("/")


def _store(args) -> Store:
    return Store(args.db, Vault.from_file(args.key_file))


def _user(store: Store, email: str):
    user = store.user_by_email(email)
    if user is None:
        sys.exit(f"no such user: {email}")
    return user


def _invite_url(store: Store, user_id: int) -> str:
    return f"https://{_host()}{_base()}/invite/{store.create_invite(user_id)}"


def cmd_genkey(args) -> None:
    path = Path(args.key_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite: a new key would orphan every stored password
    except FileExistsError:
        sys.exit(f"{path} already exists, refusing to overwrite it")
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(os.urandom(32)).decode() + "\n")
    print(f"master key written to {path} (mode 600, not shown). Back it up: without it the stored mailbox passwords are lost.")


def cmd_serve(args) -> None:
    import uvicorn

    from .gateway.app import build_gateway

    os.umask(0o077)
    app = build_gateway(_store(args), host=_host(), base_path=_base())
    # Behind Traefik every request would otherwise come from the proxy and share one rate limit.
    uvicorn.run(app, host=args.bind, port=args.port, proxy_headers=True, forwarded_allow_ips="*", server_header=False)


def cmd_user_add(args) -> None:
    store = _store(args)
    try:
        uid = store.create_user(args.email)
    except StoreError as exc:
        sys.exit(str(exc))
    print(f"created {args.email}. Send this one-time link (valid 7 days):\n{_invite_url(store, uid)}")


def cmd_user_invite(args) -> None:
    store = _store(args)
    print(_invite_url(store, _user(store, args.email).id))


def cmd_user_list(args) -> None:
    store = _store(args)
    for u in store.users():
        print(f"{u.email}\t{'disabled' if u.disabled else 'active'}\t{len(store.mailbox_info(u.id))} mailbox(es)")


def cmd_user_enable(args, disabled: bool = False) -> None:
    store = _store(args)
    user = _user(store, args.email)
    store.set_disabled(user.id, disabled)
    if disabled:
        store.oauth_drop_user_tokens(user.id)
    print(f"{args.email} is now {'disabled' if disabled else 'active'}")


def cmd_mailbox_list(args) -> None:
    store = _store(args)
    for m in store.mailbox_info(_user(store, args.email).id):
        send = f"send to {', '.join(m['allowed_recipients'])}" if m["can_send"] else "draft only"
        shared = f"\tshared with {', '.join(m['shared_with'])}" if m["shared_with"] else ""
        print(f"{m['name']}\t{m['address']}\t{send}{shared}")


def _rights(args) -> set:
    perms = {Permission.DRAFT, Permission.ORGANIZE}
    if args.send:
        if not args.allow:
            sys.exit("--send needs at least one --allow pattern (for example --allow '*@kunde.de'), otherwise nothing could be sent")
        perms.add(Permission.SEND)
    return perms


def _rights_text(args) -> str:
    return "send enabled for " + ", ".join(args.allow) if args.send else "send disabled"


def cmd_mailbox_access(args) -> None:
    store = _store(args)
    user = _user(store, args.email)
    perms = _rights(args)
    try:
        store.set_mailbox_access(user.id, args.name, perms, args.allow or [])
    except StoreError as exc:
        sys.exit(str(exc))
    print(f"{args.email}/{args.name}: {_rights_text(args)}")


def _target(store: Store, args) -> dict:
    if bool(args.user) == bool(args.group):
        sys.exit("give exactly one of --user EMAIL or --group NAME")
    if args.user:
        return {"user_id": _user(store, args.user).id}
    gid = store.group_id(args.group)
    if gid is None:
        sys.exit(f"no such group: {args.group}")
    return {"group_id": gid}


def cmd_mailbox_grant(args) -> None:
    store = _store(args)
    owner = _user(store, args.owner)
    target = _target(store, args)
    try:
        store.grant(owner.id, args.name, _rights(args), args.allow or [], **target)
    except StoreError as exc:
        sys.exit(str(exc))
    print(f"{args.owner}/{args.name} shared with {args.user or 'group ' + args.group}: {_rights_text(args)}")


def cmd_mailbox_revoke(args) -> None:
    store = _store(args)
    owner = _user(store, args.owner)
    if not store.revoke(owner.id, args.name, **_target(store, args)):
        sys.exit("no such grant")
    print(f"revoked {args.owner}/{args.name} from {args.user or 'group ' + args.group}")


def cmd_mailbox_grants(args) -> None:
    store = _store(args)
    for g in store.grants(_user(store, args.owner).id if args.owner else None):
        send = f"send to {', '.join(g['allowed_recipients'])}" if "send" in g["permissions"] else "draft only"
        print(f"{g['owner']}/{g['mailbox']}\t{g['grantee']}\t{send}")


def cmd_group_add(args) -> None:
    try:
        _store(args).create_group(args.name)
    except StoreError as exc:
        sys.exit(str(exc))
    print(f"group {args.name} created")


def cmd_group_list(args) -> None:
    for g in _store(args).groups():
        print(f"{g['name']}\t{', '.join(g['members']) or '(no members)'}")


def cmd_group_delete(args) -> None:
    store = _store(args)
    gid = store.group_id(args.name)
    if gid is None:
        sys.exit(f"no such group: {args.name}")
    store.delete_group(gid)
    print(f"group {args.name} deleted, its shares are gone with it")


def _member(args, adding: bool) -> None:
    store = _store(args)
    gid = store.group_id(args.group)
    if gid is None:
        sys.exit(f"no such group: {args.group}")
    user = _user(store, args.email)
    if adding:
        store.add_member(gid, user.id)
    elif not store.remove_member(gid, user.id):
        sys.exit(f"{args.email} is not in {args.group}")
    print(f"{args.email} {'added to' if adding else 'removed from'} {args.group}")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mail-mcp")
    p.add_argument("--db", default=DB)
    p.add_argument("--key-file", default=KEY_FILE)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, *positional, **kw):
        sp = sub.add_parser(name, help=kw.get("help"))
        for arg in positional:
            sp.add_argument(arg)
        sp.set_defaults(fn=fn)
        return sp

    add("genkey", cmd_genkey, help="create the master key file (once)")
    s = add("serve", cmd_serve, help="run the gateway")
    s.add_argument("--bind", default="0.0.0.0")  # noqa: S104 - inside the container, published only through Traefik
    s.add_argument("--port", type=int, default=8000)
    add("user-add", cmd_user_add, "email", help="create a user and print their invite link")
    add("user-invite", cmd_user_invite, "email", help="new invite link for an existing user (lost key)")
    add("user-list", cmd_user_list)
    add("user-disable", lambda a: cmd_user_enable(a, True), "email")
    add("user-enable", cmd_user_enable, "email")
    add("mailbox-list", cmd_mailbox_list, "email")
    m = add("mailbox-access", cmd_mailbox_access, "email", "name", help="allow or forbid sending for one mailbox")
    m.add_argument("--send", action="store_true", help="allow sending (needs --allow)")
    m.add_argument("--allow", action="append", metavar="PATTERN", help="allowed recipient, e.g. kunde@x.de or '*@kunde.de' (repeatable)")
    g = add("mailbox-grant", cmd_mailbox_grant, "owner", "name", help="share a mailbox with a user or a group")
    g.add_argument("--user")
    g.add_argument("--group")
    g.add_argument("--send", action="store_true", help="allow sending (needs --allow)")
    g.add_argument("--allow", action="append", metavar="PATTERN", help="allowed recipient (repeatable)")
    r = add("mailbox-revoke", cmd_mailbox_revoke, "owner", "name", help="withdraw a share")
    r.add_argument("--user")
    r.add_argument("--group")
    gl = add("mailbox-grants", cmd_mailbox_grants, help="list shares, optionally of one owner")
    gl.add_argument("owner", nargs="?")
    add("group-add", cmd_group_add, "name", help="create a group")
    add("group-list", cmd_group_list, help="list groups and members")
    add("group-delete", cmd_group_delete, "name", help="delete a group and everything shared with it")
    add("group-member-add", lambda a: _member(a, True), "group", "email")
    add("group-member-remove", lambda a: _member(a, False), "group", "email")
    return p


def main(argv=None) -> None:
    args = parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
