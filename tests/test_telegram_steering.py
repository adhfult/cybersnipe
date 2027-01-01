"""Offline tests for the fail-closed Telegram operator steering bridge."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.operator_inbox import OperatorInbox  # noqa: E402
from bounty_hunter.autonomy.telegram import (  # noqa: E402
    TelegramClient,
    TelegramClientError,
    TelegramConfig,
    TelegramConfigError,
    TelegramSteeringBridge,
)
from bounty_hunter.core.redaction import Redactor  # noqa: E402


TOKEN = "123456:TEST_TOKEN_abcdefSECRET"


def make_message(
    update_id: int,
    text: str,
    *,
    chat_id: int = 1001,
    chat_type: str = "private",
    from_id: int | None = None,
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {
            "message_id": update_id,
            "date": 1700000000,
            "chat": {"id": chat_id, "type": chat_type},
            "from": {
                "id": chat_id if from_id is None else from_id,
                "is_bot": False,
                "first_name": "Owner",
            },
            "text": text,
        },
    }


class FakeTelegramState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.updates: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self.get_updates_handler = None
        self.http_error_status: int | None = None
        self.http_error_body: dict[str, Any] | None = None
        self.redirect = False
        self.redirect_location = "/redirected"
        self.fail_send = False
        self.fail_send_body: dict[str, Any] | None = None

    def handle_post(
        self, path: str, payload: dict[str, Any], base: str
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        with self.lock:
            self.requests.append({"path": path, "payload": payload})
            if self.redirect:
                return (
                    302,
                    {},
                    {"Location": base + self.redirect_location},
                )
            if self.http_error_status is not None:
                body = self.http_error_body or {
                    "ok": False,
                    "description": "server error",
                }
                return self.http_error_status, body, {}
            if path.endswith("/getUpdates"):
                if self.get_updates_handler is not None:
                    result = self.get_updates_handler(payload)
                    if isinstance(result, dict):
                        return 200, result, {}
                    updates = list(result)
                else:
                    offset = payload.get("offset")
                    if offset is None:
                        updates = list(self.updates)
                    else:
                        updates = [
                            item
                            for item in self.updates
                            if isinstance(item, dict)
                            and item.get("update_id", 0) >= offset
                        ]
                return 200, {"ok": True, "result": updates}, {}
            if path.endswith("/sendMessage"):
                if self.fail_send:
                    body = self.fail_send_body or {
                        "ok": False,
                        "description": "send failed",
                    }
                    return 500, body, {}
                self.sent.append(dict(payload))
                return (
                    200,
                    {
                        "ok": True,
                        "result": {
                            "message_id": len(self.sent),
                            "chat": {"id": payload.get("chat_id")},
                            "text": payload.get("text"),
                        },
                    },
                    {},
                )
            if path.endswith("/getMe"):
                return (
                    200,
                    {
                        "ok": True,
                        "result": {
                            "id": 999,
                            "is_bot": True,
                            "username": "fake_bot",
                        },
                    },
                    {},
                )
            return 404, {"ok": False, "error_code": 404, "description": "not found"}, {}


class FakeTelegramServer:
    def __init__(self) -> None:
        self.state = FakeTelegramState()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except Exception:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                path = urlsplit(self.path).path
                status, body, headers = outer.state.handle_post(
                    path, payload, outer.base
                )
                encoded = json.dumps(body).encode("utf-8") if body else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                if encoded:
                    self.wfile.write(encoded)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self.server.server_address[:2]
        self.base = f"http://{host}:{port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class TelegramConfigTests(unittest.TestCase):
    def test_from_env_requires_token_and_owner_and_masks_token(self) -> None:
        with self.assertRaises(TelegramConfigError) as ctx:
            TelegramConfig.from_env({})
        self.assertNotIn(TOKEN, str(ctx.exception))
        with self.assertRaises(TelegramConfigError):
            TelegramConfig.from_env(
                {"CYBERSNIPE_TELEGRAM_BOT_TOKEN": TOKEN}
            )
        with self.assertRaises(TelegramConfigError) as ctx:
            TelegramConfig.from_env(
                {
                    "CYBERSNIPE_TELEGRAM_BOT_TOKEN": "has whitespace",
                    "CYBERSNIPE_TELEGRAM_OWNER_CHAT_ID": "1001",
                }
            )
        self.assertNotIn("has whitespace", str(ctx.exception))
        with self.assertRaises(TelegramConfigError):
            TelegramConfig(
                bot_token=TOKEN,
                owner_chat_ids=("not-a-chat",),
            )
        with self.assertRaises(TelegramConfigError):
            TelegramConfig(bot_token=TOKEN, owner_chat_ids=())
        with self.assertRaises(TelegramConfigError):
            TelegramConfig(
                bot_token=TOKEN,
                owner_chat_ids=("1" * 21,),
            )

        config = TelegramConfig.from_env(
            {
                "CYBERSNIPE_TELEGRAM_BOT_TOKEN": TOKEN,
                "CYBERSNIPE_TELEGRAM_OWNER_CHAT_IDS": "1001, -1002",
                "CYBERSNIPE_TELEGRAM_API_BASE": "https://api.telegram.org/",
            }
        )
        self.assertEqual(config.bot_token, TOKEN)
        self.assertEqual(config.owner_chat_ids, ("1001", "-1002"))
        self.assertEqual(config.api_base, "https://api.telegram.org")
        self.assertEqual(config.timeout, 10.0)
        self.assertEqual(config.allowed_updates, ("message",))
        self.assertNotIn(TOKEN, repr(config))
        self.assertNotIn(TOKEN, str(config))
        self.assertIn("[REDACTED]", repr(config))

        single = TelegramConfig.from_env(
            {
                "CYBERSNIPE_TELEGRAM_BOT_TOKEN": TOKEN,
                "CYBERSNIPE_TELEGRAM_OWNER_CHAT_ID": "1001",
            }
        )
        self.assertEqual(single.owner_chat_ids, ("1001",))

        prefixed = TelegramConfig.from_env(
            {
                "OTHER_BOT_TOKEN": "42:other",
                "OTHER_OWNER_CHAT_ID": "7",
            },
            prefix="OTHER_",
        )
        self.assertEqual(prefixed.owner_chat_ids, ("7",))

    def test_api_base_loopback_or_official_only(self) -> None:
        for base, expected in (
            ("https://api.telegram.org", "https://api.telegram.org"),
            ("https://api.telegram.org/", "https://api.telegram.org"),
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("http://localhost:9000", "http://localhost:9000"),
            ("https://[::1]:9443/", "https://[::1]:9443"),
        ):
            config = TelegramConfig(
                bot_token=TOKEN,
                owner_chat_ids=("1001",),
                api_base=base,
            )
            self.assertEqual(config.api_base, expected)

        bad_bases = [
            "http://api.telegram.org",
            "https://api.telegram.org.evil.test",
            "https://evil.test",
            "http://127.0.0.1.evil.test:8080",
            "http://10.0.0.1:8080",
            "http://0.0.0.0:8080",
            "ftp://localhost:8080",
            "http://" + "user" + ":" + "pass@localhost:8080",
            "http://localhost:8080/path",
            "http://localhost:8080?x=1",
        ]
        for base in bad_bases:
            with self.assertRaises(TelegramConfigError) as ctx:
                TelegramConfig(
                    bot_token=TOKEN,
                    owner_chat_ids=("1001",),
                    api_base=base,
                )
            self.assertNotIn(TOKEN, str(ctx.exception))


class TelegramClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeTelegramServer()
        self.addCleanup(self.server.close)
        self.config = TelegramConfig(
            bot_token=TOKEN,
            owner_chat_ids=("1001",),
            api_base=self.server.base + "/",
            timeout=2.0,
        )

    def test_api_call_uses_post_json_path_and_timeout(self) -> None:
        client = TelegramClient(self.config)
        result = client.get_me()
        self.assertTrue(result["is_bot"])
        request = self.server.state.requests[-1]
        self.assertEqual(
            request["path"], f"/bot{TOKEN}/getMe"
        )
        self.assertEqual(request["payload"], {})

    def test_injected_opener_seam(self) -> None:
        calls: list[dict[str, Any]] = []

        class FakeResponse:
            status = 200

            def read(self, limit: int = -1) -> bytes:
                return b'{"ok": true, "result": {"id": 1}}'

            def close(self) -> None:
                return None

        class FakeOpener:
            def open(self, request: Any, timeout: float) -> FakeResponse:
                calls.append(
                    {
                        "url": request.full_url,
                        "timeout": timeout,
                        "data": request.data,
                    }
                )
                return FakeResponse()

        client = TelegramClient(self.config, opener=FakeOpener())
        self.assertEqual(client.api_call("getMe", {}), {"id": 1})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["timeout"], 2.0)
        self.assertTrue(calls[0]["url"].endswith("/getMe"))

    def test_http_error_and_redirect_are_safe_and_never_leak_token(self) -> None:
        self.server.state.http_error_status = 500
        self.server.state.http_error_body = {
            "ok": False,
            "error_code": 500,
            "description": f"boom for {TOKEN}",
        }
        client = TelegramClient(self.config)
        with self.assertRaises(TelegramClientError) as ctx:
            client.get_updates()
        message = str(ctx.exception)
        self.assertNotIn(TOKEN, message)
        self.assertNotIn(TOKEN, repr(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertIn("HTTP 500", message)

        self.server.state.http_error_status = None
        self.server.state.http_error_body = None
        self.server.state.redirect = True
        before = len(self.server.state.requests)
        with self.assertRaises(TelegramClientError) as ctx:
            client.get_updates()
        self.assertNotIn(TOKEN, str(ctx.exception))
        self.assertIn("redirect", str(ctx.exception).lower())
        after = self.server.state.requests
        self.assertEqual(len(after), before + 1)
        self.assertFalse(
            any(req["path"].startswith("/redirected") for req in after)
        )

    def test_send_message_splits_and_rejects_empty(self) -> None:
        client = TelegramClient(self.config)
        long_text = "A" * 9000
        results = client.send_message("1001", long_text)
        self.assertEqual(len(results), 3)
        self.assertTrue(
            all(len(item["text"]) <= 4096 for item in self.server.state.sent)
        )
        self.assertEqual(
            "".join(item["text"] for item in self.server.state.sent), long_text
        )
        with self.assertRaises(TelegramClientError):
            client.send_message("1001", "   ")
        with self.assertRaises(TelegramClientError):
            client.send_message("not-a-chat", "hello")


class TelegramBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeTelegramServer()
        self.addCleanup(self.server.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.config = TelegramConfig(
            bot_token=TOKEN,
            owner_chat_ids=("1001",),
            api_base=self.server.base,
            timeout=2.0,
        )
        self.inbox = OperatorInbox(self.workspace)

    def make_bridge(self, **kwargs: Any) -> TelegramSteeringBridge:
        return TelegramSteeringBridge(
            self.workspace, self.config, **kwargs
        )

    def test_poll_once_steers_persists_offset_and_is_idempotent(self) -> None:
        self.server.state.updates = [
            make_message(101, "Focus on authentication flows")
        ]
        bridge = self.make_bridge()
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["ignored"], 0)
        self.assertEqual(result["replies"], 1)
        self.assertEqual(result["offset"], 101)
        self.assertEqual(len(result["steering_ids"]), 1)

        steering = self.inbox.list_steering()
        self.assertEqual(len(steering), 1)
        self.assertEqual(steering[0].text, "Focus on authentication flows")
        self.assertEqual(steering[0].source, "telegram:1001")
        self.assertEqual(steering[0].case_id, "")

        get_requests = [
            r for r in self.server.state.requests if r["path"].endswith("/getUpdates")
        ]
        self.assertEqual(get_requests[0]["path"], f"/bot{TOKEN}/getUpdates")
        self.assertEqual(get_requests[0]["payload"]["offset"], 1)
        self.assertIn("message", get_requests[0]["payload"]["allowed_updates"])

        self.assertEqual(len(self.server.state.sent), 1)
        reply = self.server.state.sent[0]
        self.assertEqual(str(reply["chat_id"]), "1001")
        self.assertIn(steering[0].id, reply["text"])
        self.assertIn("Steering queued", reply["text"])

        state_path = (
            self.workspace / "state" / "operator" / "telegram_state.json"
        )
        self.assertTrue(state_path.is_file())
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["offset"], 101)
        self.assertEqual(state["last_update_id"], 101)
        self.assertNotIn(TOKEN, state_path.read_text(encoding="utf-8"))
        self.assertIn("1001", state["chats"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(state_path.parent.stat().st_mode), 0o700
            )
            self.assertEqual(
                stat.S_IMODE(state_path.parent.parent.stat().st_mode), 0o700
            )

        second = bridge.poll_once()
        self.assertTrue(second["ok"])
        self.assertEqual(second["processed"], 0)
        self.assertEqual(len(self.inbox.list_steering()), 1)
        self.assertEqual(len(self.server.state.sent), 1)
        get_requests = [
            r for r in self.server.state.requests if r["path"].endswith("/getUpdates")
        ]
        self.assertEqual(get_requests[-1]["payload"]["offset"], 102)
        leftovers = [
            path.name
            for path in state_path.parent.iterdir()
            if path.name.startswith(".tmp-")
        ]
        self.assertEqual(leftovers, [])

    def test_steer_command_scoping_and_plain_text(self) -> None:
        self.server.state.updates = [
            make_message(110, "/steer case=case-1 task=task-2 check auth"),
            make_message(111, "/steer global steering"),
            make_message(112, "plain steering text"),
        ]
        bridge = self.make_bridge()
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 3)
        steering = {m.text: m for m in self.inbox.list_steering()}
        self.assertEqual(
            set(steering),
            {"check auth", "global steering", "plain steering text"},
        )
        self.assertEqual(steering["check auth"].case_id, "case-1")
        self.assertEqual(steering["check auth"].task_id, "task-2")
        self.assertEqual(steering["check auth"].source, "telegram:1001")
        self.assertEqual(steering["global steering"].case_id, "")
        self.assertEqual(steering["plain steering text"].source, "telegram:1001")

    def test_discard_backlog_discards_without_processing(self) -> None:
        self.server.state.updates = [
            make_message(201, "old steering one"),
            make_message(202, "/steer old command"),
        ]
        bridge = self.make_bridge()
        result = bridge.poll_once(discard_backlog=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 0)
        self.assertEqual(result["discarded"], 2)
        self.assertEqual(result["offset"], 202)
        self.assertEqual(self.inbox.list_steering(), [])
        self.assertEqual(self.server.state.sent, [])
        state_path = (
            self.workspace / "state" / "operator" / "telegram_state.json"
        )
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["offset"], 202)

    def test_owner_only_auth_rejects_group_other_chat_and_other_user(self) -> None:
        multi_config = TelegramConfig(
            bot_token=TOKEN,
            owner_chat_ids=("1001", "-1001"),
            api_base=self.server.base,
            timeout=2.0,
        )
        bridge = TelegramSteeringBridge(self.workspace, multi_config)
        self.server.state.updates = [
            make_message(
                301,
                "/steer group attempt",
                chat_id=-1001,
                chat_type="group",
                from_id=1001,
            ),
            make_message(
                302,
                "/steer other chat",
                chat_id=999,
                chat_type="private",
                from_id=999,
            ),
            make_message(
                303,
                "/steer other user",
                chat_id=1001,
                chat_type="private",
                from_id=999,
            ),
            make_message(304, "hello owner"),
        ]
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["ignored"], 3)
        steering = self.inbox.list_steering()
        self.assertEqual([m.text for m in steering], ["hello owner"])
        self.assertEqual(len(self.server.state.sent), 1)
        self.assertEqual(str(self.server.state.sent[0]["chat_id"]), "1001")
        state = json.loads(
            (
                self.workspace
                / "state"
                / "operator"
                / "telegram_state.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(state["offset"], 304)
        self.assertNotIn("-1001", state["chats"])

    def test_inbox_lists_redacted_open_items(self) -> None:
        item = self.inbox.park(
            title=(
                "Check evil.example https://internal.target.test/secret/path"
                "?api_key=key123 ACME_CUSTOM_SECRET"
                " /srv/owner/.ssh/id_rsa"
            ),
            kind="submit",
            case_id="case-1",
        )
        redactor = Redactor(
            extra_terms=("ACME_CUSTOM_SECRET",), strict=True
        )
        bridge = self.make_bridge(redactor=redactor)
        self.server.state.updates = [make_message(401, "/inbox")]
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["replies"], 1)
        sent = self.server.state.sent[0]["text"]
        self.assertIn(item.id, sent)
        self.assertIn("submit", sent)
        for secret in (
            "evil.example",
            "internal.target.test",
            "/secret/path",
            "key123",
            "ACME_CUSTOM_SECRET",
            "/srv/owner",
            TOKEN,
        ):
            self.assertNotIn(secret, sent)
        # Deterministic summary formatting.
        first = bridge.format_inbox_summary()
        second = bridge.format_inbox_summary()
        self.assertEqual(first, second)
        self.assertIn(item.id, first)
        self.assertNotIn("evil.example", first)

        empty_ws = Path(self.tmp.name) / "empty_ws"
        empty_ws.mkdir()
        empty_bridge = TelegramSteeringBridge(empty_ws, self.config)
        summary = empty_bridge.format_inbox_summary()
        self.assertIn("open=0", summary)
        self.assertIn("No open parked items", summary)

    def test_resolve_records_audit_decision_only_and_rejects_bad_input(self) -> None:
        item = self.inbox.park(title="Submit finding", kind="submit")
        bridge = self.make_bridge()
        self.server.state.updates = [
            make_message(501, f"/resolve {item.id} approve looks good"),
        ]
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        resolved = self.inbox.get(item.id)
        self.assertEqual(resolved.status, "resolved")
        self.assertEqual(resolved.decision, "approve")
        self.assertEqual(resolved.actor, "telegram:1001")
        self.assertEqual(resolved.resolution_note, "looks good")
        sent = self.server.state.sent[0]["text"]
        self.assertIn(item.id, sent)
        self.assertIn(
            "recorded operator decision (does not submit or grant authorization)",
            sent,
        )
        self.assertEqual(result["resolved_ids"], [item.id])

        open_item = self.inbox.park(title="Another item", kind="scope")
        self.server.state.updates = [
            make_message(502, f"/resolve {open_item.id} steer do it"),
            make_message(503, f"/resolve {item.id} approve again"),
            make_message(504, "/resolve item_00000000000000000000000000000000 approve"),
        ]
        before_sent = len(self.server.state.sent)
        second = bridge.poll_once()
        self.assertTrue(second["ok"])
        self.assertEqual(second["processed"], 3)
        self.assertEqual(self.inbox.get(open_item.id).status, "open")
        replies = [m["text"] for m in self.server.state.sent[before_sent:]]
        self.assertIn("decision must be approve, deny, or ack", replies[0])
        self.assertIn("already resolved", replies[1])
        self.assertIn("rejected", replies[2])
        self.assertEqual(self.inbox.get(item.id).decision, "approve")

    def test_help_and_unknown_command_reply_with_help(self) -> None:
        bridge = self.make_bridge()
        self.server.state.updates = [
            make_message(601, "/help"),
            make_message(602, "/doesnotexist"),
        ]
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 2)
        self.assertEqual(result["replies"], 2)
        self.assertEqual(len(self.server.state.sent), 2)
        for message in self.server.state.sent:
            self.assertIn("/steer", message["text"])
            self.assertIn("/inbox", message["text"])
            self.assertIn("/resolve", message["text"])

    def test_outbound_redaction_fails_closed_when_redactor_raises(self) -> None:
        def broken(_text: str) -> str:
            raise RuntimeError(f"boom {TOKEN}")

        bridge = self.make_bridge(redactor=broken)
        self.server.state.updates = [make_message(701, "steer me")]
        result = bridge.poll_once()
        self.assertTrue(result["ok"])
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["replies"], 1)
        self.assertEqual(self.server.state.sent[0]["text"], "[REDACTED]")
        self.assertNotIn(TOKEN, str(self.server.state.sent))
        self.assertNotIn(TOKEN, str(result))
        self.assertEqual(
            [m.text for m in self.inbox.list_steering()], ["steer me"]
        )

    def test_notify_text_and_notify_parked_redact_and_bound(self) -> None:
        item = self.inbox.park(
            title="Review evil.example https://target.test/a?token=abc",
            kind="submit",
            action_needed="Check /srv/owner/notes",
        )
        redactor = Redactor(extra_terms=("CUSTOM_TERM",), strict=True)
        bridge = self.make_bridge(redactor=redactor)
        self.assertTrue(
            bridge.notify_text(
                f"note CUSTOM_TERM {TOKEN} https://evil.example/path"
                " /srv/owner/file api_key=secret123"
            )
        )
        sent_text = self.server.state.sent[-1]["text"]
        for secret in (
            "CUSTOM_TERM",
            TOKEN,
            "evil.example",
            "/path",
            "/srv/owner",
            "secret123",
        ):
            self.assertNotIn(secret, sent_text)

        before = len(self.server.state.sent)
        sent_count = bridge.notify_parked(limit=1)
        self.assertEqual(sent_count, 1)
        self.assertEqual(len(self.server.state.sent), before + 1)
        item_message = self.server.state.sent[-1]["text"]
        self.assertIn(item.id, item_message)
        self.assertIn("submit", item_message)
        self.assertNotIn("evil.example", item_message)
        self.assertNotIn("target.test", item_message)
        self.assertNotIn("/srv/owner", item_message)
        self.assertNotIn(TOKEN, item_message)

        self.assertFalse(bridge.notify_text("   "))
        before_long = len(self.server.state.sent)
        long_text = ("B" * 5000) + " tail"
        self.assertTrue(bridge.notify_text(long_text))
        new_messages = self.server.state.sent[before_long:]
        self.assertGreaterEqual(len(new_messages), 2)
        self.assertTrue(all(len(m["text"]) <= 4096 for m in new_messages))
        self.assertEqual(
            "".join(m["text"] for m in new_messages), long_text
        )

    def test_state_symlink_and_corrupt_state_fail_closed_safely(self) -> None:
        outside = Path(self.tmp.name) / "outside.json"
        outside_text = json.dumps(
            {
                "schema": 1,
                "offset": 0,
                "last_update_id": 0,
                "updated_at": "keep",
                "chats": {},
            }
        )
        outside.write_text(outside_text, encoding="utf-8")
        symlink_ws = Path(self.tmp.name) / "symlink_ws"
        state_dir = symlink_ws / "state" / "operator"
        state_dir.mkdir(parents=True)
        os.symlink(outside, state_dir / "telegram_state.json")
        self.server.state.updates = [make_message(801, "must not steer")]
        bridge = TelegramSteeringBridge(symlink_ws, self.config)
        result = bridge.poll_once()
        self.assertFalse(result["ok"])
        self.assertIn("symlink", result["error"].lower())
        self.assertEqual(outside.read_text(encoding="utf-8"), outside_text)
        self.assertEqual(
            OperatorInbox(symlink_ws).list_steering(), []
        )
        self.assertEqual(self.server.state.sent, [])

        corrupt_ws = Path(self.tmp.name) / "corrupt_ws"
        corrupt_dir = corrupt_ws / "state" / "operator"
        corrupt_dir.mkdir(parents=True)
        corrupt_file = corrupt_dir / "telegram_state.json"
        corrupt_file.write_text("{not json", encoding="utf-8")
        if os.name == "posix":
            os.chmod(corrupt_file, 0o600)
        corrupt_bridge = TelegramSteeringBridge(corrupt_ws, self.config)
        corrupt_result = corrupt_bridge.poll_once()
        self.assertFalse(corrupt_result["ok"])
        self.assertIn("telegram state", corrupt_result["error"].lower())
        self.assertNotIn(TOKEN, str(corrupt_result))
        self.assertEqual(
            corrupt_file.read_text(encoding="utf-8"), "{not json"
        )
        self.assertEqual(OperatorInbox(corrupt_ws).list_steering(), [])

    def test_run_loop_iterations_stop_event_and_error_safety(self) -> None:
        self.server.state.updates = [make_message(901, "run steering")]
        bridge = self.make_bridge()
        sleep_calls: list[float] = []
        stats = bridge.run(
            iterations=2,
            interval=1.0,
            sleep=sleep_calls.append,
        )
        self.assertTrue(stats["ok"])
        self.assertEqual(stats["iterations"], 2)
        self.assertEqual(stats["polls"], 2)
        self.assertEqual(stats["processed"], 1)
        self.assertEqual(stats["stopped"], "iterations")
        self.assertEqual(sum(sleep_calls), 1.0)
        self.assertEqual(len(self.inbox.list_steering()), 1)

        stop_event = threading.Event()
        events: list[dict[str, Any]] = []
        self.server.state.updates = [make_message(902, "second steering")]
        bridge2 = TelegramSteeringBridge(
            Path(self.tmp.name) / "ws2",
            self.config,
        )
        stats2 = bridge2.run(
            interval=5.0,
            stop_event=stop_event,
            on_message=lambda event: (
                events.append(event),
                stop_event.set(),
            ),
            sleep=lambda _seconds: None,
        )
        self.assertEqual(stats2["stopped"], "stop_event")
        self.assertEqual(stats2["iterations"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["action"], "steer")
        self.assertIn("Steering queued", events[0]["reply"])

        class FailingClient:
            def get_updates(self, offset=None, timeout=0):
                raise TelegramClientError(f"failed with {TOKEN}")

        fail_bridge = TelegramSteeringBridge(
            Path(self.tmp.name) / "ws3",
            self.config,
            client=FailingClient(),  # type: ignore[arg-type]
        )
        fail_stats = fail_bridge.run(iterations=2, interval=0.0)
        self.assertFalse(fail_stats["ok"])
        self.assertEqual(fail_stats["errors"], 2)
        self.assertNotIn(TOKEN, str(fail_stats))
        self.assertNotIn(TOKEN, repr(fail_stats))


if __name__ == "__main__":
    unittest.main()
