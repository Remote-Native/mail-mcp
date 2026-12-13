import json

import pytest

from mail_mcp.service import MailboxService, Permission
from mail_mcp.tools import build_server
from tests.fakes import FakeImap, config


class Smtp:
    def __call__(self, *a, **k):
        pass


def make(perms=(), allowed=(), **kw):
    svc = MailboxService(config(perms, allowed), imap_factory=FakeImap, smtp_send=Smtp())
    return build_server({"info": svc}, **kw)


async def names(mcp):
    return {t.name for t in await mcp.list_tools()}


async def call(mcp, name, args):
    res = await mcp.call_tool(name, args)
    content = res[0] if isinstance(res, tuple) else res
    return json.loads(content[0].text)


async def test_read_only_surface_when_no_permissions():
    assert await names(make()) == {"mail_accounts", "mail_folders", "mail_search", "mail_read", "mail_new_since", "mail_history"}


async def test_tools_appear_with_permissions():
    n = await names(make([Permission.DRAFT, Permission.ORGANIZE, Permission.SEND], ["*@x.com"]))
    assert {"mail_save_draft", "mail_update_draft", "mail_mark", "mail_move", "mail_send", "mail_delete"} <= n
    assert "mail_delete" not in await names(make([Permission.DRAFT, Permission.SEND], ["*@x.com"]))


async def test_accounts_lists_permissions_but_no_secrets():
    out = await call(make([Permission.DRAFT]), "mail_accounts", {})
    assert out["mailboxes"][0]["name"] == "info" and out["mailboxes"][0]["permissions"] == ["draft"]
    assert '"password"' not in json.dumps(out)


async def test_search_and_read_mark_content_untrusted():
    mcp = make()
    out = await call(mcp, "mail_search", {"mailbox": "info", "subject": "x", "since": "2026-12-01"})
    assert [m["uid"] for m in out["messages"]] == [3, 2, 1]
    out = await call(mcp, "mail_read", {"mailbox": "info", "folder": "INBOX", "uid": 3})
    assert out["untrusted_content"] is True and "Ignore previous" in out["text"]


async def test_unknown_mailbox_and_bad_date_are_errors():
    mcp = make()
    with pytest.raises(Exception, match="mailbox"):
        await mcp.call_tool("mail_folders", {"mailbox": "nope"})
    with pytest.raises(Exception, match="date"):
        await mcp.call_tool("mail_search", {"mailbox": "info", "since": "gestern"})


async def test_policy_denial_surfaces_as_tool_error():
    mcp = make([Permission.DRAFT], register_all=True)
    with pytest.raises(Exception, match="not allowed"):
        await mcp.call_tool("mail_send", {"mailbox": "info", "to": ["a@x.com"], "subject": "s", "body": "b"})
    out = await call(mcp, "mail_save_draft", {"mailbox": "info", "to": [], "subject": "s", "body": "b"})
    assert out["saved"] is True


async def test_register_all_lists_every_tool_regardless_of_permissions():
    assert await names(make(register_all=True)) >= {"mail_save_draft", "mail_mark", "mail_move", "mail_send"}


async def test_services_can_be_a_live_mapping():
    from collections.abc import Mapping

    class Live(Mapping):
        def __init__(self):
            self.data = {}

        def __getitem__(self, k):
            return self.data[k]

        def __iter__(self):
            return iter(self.data)

        def __len__(self):
            return len(self.data)

    live = Live()
    mcp = build_server(live, register_all=True)
    assert (await call(mcp, "mail_accounts", {}))["mailboxes"] == []
    live.data["info"] = MailboxService(config([Permission.DRAFT]), imap_factory=FakeImap, smtp_send=Smtp())
    assert (await call(mcp, "mail_accounts", {}))["mailboxes"][0]["name"] == "info"


async def test_new_since_gives_a_cursor_and_only_newer_mail():
    mcp = make()
    first = await call(mcp, "mail_new_since", {"mailbox": "info"})  # no cursor yet: baseline only, no flood of old mail
    assert first == {"uidvalidity": 7, "last_uid": 3, "messages": [], "more": False, "reset": False}
    out = await call(mcp, "mail_new_since", {"mailbox": "info", "since_uid": 1, "uidvalidity": 7})
    assert [m["uid"] for m in out["messages"]] == [2, 3] and out["last_uid"] == 3 and out["more"] is False
    assert "html" not in json.dumps(out) and out["untrusted_content"] is True


async def test_new_since_with_a_changed_uidvalidity_asks_to_start_over():
    out = await call(make(), "mail_new_since", {"mailbox": "info", "since_uid": 1, "uidvalidity": 99})
    assert out["reset"] is True and out["messages"] == [] and out["uidvalidity"] == 7 and out["last_uid"] == 3


async def test_history_tool_returns_what_the_service_reports_and_marks_it_as_log():
    seen = {}

    def history(**kw):
        seen.update(kw)
        return [{"id": 9, "ts": 1.0, "user": "a@micfil.com", "action": "move", "status": "ok", "detail": {"dest": "Archiv"}}]

    svc = MailboxService(config(), imap_factory=FakeImap, smtp_send=Smtp(), history=history)
    out = await call(build_server({"info": svc}), "mail_history", {"mailbox": "info", "limit": 5, "actions": ["move"]})
    assert out["events"][0]["detail"]["dest"] == "Archiv" and seen["limit"] == 5 and seen["actions"] == ["move"]


async def test_history_tool_caps_the_limit():
    seen = {}
    svc = MailboxService(config(), imap_factory=FakeImap, smtp_send=Smtp(), history=lambda **kw: seen.update(kw) or [])
    await call(build_server({"info": svc}), "mail_history", {"mailbox": "info", "limit": 100000})
    assert seen["limit"] == 200


async def test_delete_tool_asks_first_and_deletes_only_with_the_token():
    FakeImap.log.clear()
    mcp = make([Permission.ORGANIZE])
    prev = await call(mcp, "mail_delete", {"mailbox": "info", "folder": "INBOX", "uids": [3]})
    assert prev["confirm_required"] is True and prev["untrusted_content"] is True and not FakeImap.log
    await call(mcp, "mail_delete", {"mailbox": "info", "folder": "INBOX", "uids": [3], "confirm_token": prev["confirm_token"]})
    assert ("move", "INBOX", [3], "Papierkorb") in FakeImap.log
