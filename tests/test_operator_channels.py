"""Offline tests for unified multi-channel operator notifications and steering."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.operator_channels import (  # noqa: E402
    ChannelConfigError,
    ChannelStateError,
    DiscordWebhookChannel,
    GenericWebhookChannel,
    InboundWebhookServer,
    NtfyChannel,
    OperatorChannelHub,
    SlackWebhookChannel,
    TelegramTransport,
    build_from_env,
    channels_from_env,
    sign_payload,
    validate_channel_url,
)
from bounty_hunter.autonomy.operator_inbox import OperatorInbox  # noqa: E402
from bounty_hunter.core.redaction import Redactor  # noqa: E402


class CaptureServer:
    """Loopback HTTP capture mock; never touches the network beyond 127.0.0.1."""

    def __init__(self, responses=None) -> None:
        self.requests: list[dict] = []
        self.responses = list(responses or [(200, {}, b"ok")])
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length)
                with outer.lock:
                    outer.requests.append(
                        {
                            "method": "POST",
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                    if len(outer.responses) > 1:
                        status, headers, resp_body = outer.responses.pop(0)
                    elif outer.responses:
                        status, headers, resp_body = outer.responses[0]
                    else:
                        status, headers, resp_body = 200, {}, b"ok"
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                try:
                    self.wfile.write(resp_body)
                except OSError:
                    pass

            def do_GET(self):  # noqa: N802
                with outer.lock:
                    outer.requests.append(
                        {
                            "method": "GET",
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": b"",
                        }
                    )
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _free_closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _post_raw(url: str, data: bytes, headers: dict | None = None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return int(resp.status), resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        finally:
            exc.close()
        return int(exc.code), body, dict(exc.headers)


class ValidationTests(unittest.TestCase):
    def test_validate_channel_url_accepts_https_and_loopback_http(self) -> None:
        self.assertEqual(
            validate_channel_url("https://hooks.example.com/services/ABC"),
            "https://hooks.example.com/services/ABC",
        )
        self.assertEqual(
            validate_channel_url("http://127.0.0.1:8080/hook"),
            "http://127.0.0.1:8080/hook",
        )
        self.assertEqual(
            validate_channel_url("http://localhost:9000/x"),
            "http://localhost:9000/x",
        )
        self.assertEqual(validate_channel_url("http://[::1]:9000/x"), "http://[::1]:9000/x")

    def test_validate_channel_url_rejects_unsafe_shapes_without_echo(self) -> None:
        bad_urls = [
            "http://example.com/hook",
            "http://10.0.0.5/hook",
            "ftp://example.com/hook",
            "https://" + "user" + ":" + "pass@example.com/hook",
            "https://example.com/hook#fragment",
            "https://example.com/hook\nX-Inject: 1",
            "https://example.com/ho ok",
            "https://example.com:99999/hook",
            "",
        ]
        for bad in bad_urls:
            with self.subTest(bad=bad):
                with self.assertRaises(ChannelConfigError) as ctx:
                    validate_channel_url(bad)
                message = str(ctx.exception)
                self.assertNotIn("example.com", message)
                self.assertNotIn("10.0.0.5", message)
                self.assertNotIn("user:pass", message)

    def test_repr_and_str_hide_tokens_secrets_and_urls(self) -> None:
        url = "https://hooks.example.com/services/TOPSECRETPATH"
        generic = GenericWebhookChannel(
            url, token="tok-" + "abc123", secret="hmac-" + "def456"
        )
        discord = DiscordWebhookChannel(url)
        ntfy = NtfyChannel(url, token="ntfy-" + "ghi789")
        for item in (generic, discord, ntfy):
            for rendered in (repr(item), str(item), json.dumps(item.describe())):
                self.assertNotIn("TOPSECRETPATH", rendered)
                self.assertNotIn("abc123", rendered)
                self.assertNotIn("def456", rendered)
                self.assertNotIn("ghi789", rendered)
                self.assertNotIn("hooks.example.com", rendered)
        self.assertEqual(generic.name, "generic")
        self.assertEqual(generic.kind, "generic")

    def test_invalid_tokens_rejected_without_echo(self) -> None:
        with self.assertRaises(ChannelConfigError) as ctx:
            GenericWebhookChannel("https://example.com/h", token="tok\r\nbad")
        self.assertNotIn("tok", str(ctx.exception).replace("token", ""))
        with self.assertRaises(ChannelConfigError):
            NtfyChannel("https://example.com/topic", token="bad\n")

    def test_env_parsing_and_validation(self) -> None:
        env = {
            "CYBERSNIPE_OPERATOR_DISCORD_WEBHOOK_URL": "https://discord.example.com/api/webhooks/1/x",
            "CYBERSNIPE_OPERATOR_SLACK_WEBHOOK_URL": "http://127.0.0.1:9999/slack",
            "CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_URL": "https://generic.example.com/hook",
            "CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_TOKEN": "tok",
            "CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_SECRET": "sec",
            "CYBERSNIPE_OPERATOR_NTFY_URL": "https://ntfy.example.com/topic",
            "BOUNTY_ALERT_WEBHOOK_URL": "https://generic.example.com/hook",
            "BOUNTY_ALERT_WEBHOOK_TOKEN": "legacy",
        }
        channels = channels_from_env(env)
        self.assertEqual(
            [(c.name, c.kind) for c in channels],
            [
                ("discord", "discord"),
                ("slack", "slack"),
                ("generic", "generic"),
                ("ntfy", "ntfy"),
            ],
        )
        # Distinct legacy URL adds a generic legacy channel; same URL is deduped.
        env2 = {
            "GENERIC_WEBHOOK_URL": "https://generic.example.com/hook",
            "BOUNTY_ALERT_WEBHOOK_URL": "https://legacy.example.com/hook",
        }
        channels2 = channels_from_env(env2)
        self.assertEqual([c.name for c in channels2], ["generic", "legacy-webhook"])

        bad_envs = [
            {"CYBERSNIPE_OPERATOR_DISCORD_WEBHOOK_URL": "http://example.com/hook"},
            {"DISCORD_WEBHOOK_URL": "https://" + "user" + ":" + "pw@example.com/hook"},
            {"DISCORD_WEBHOOK_URL": "https://example.com/hook#frag"},
            {"DISCORD_WEBHOOK_URL": "https://example.com/hook\x00"},
            {"CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_TOKEN": "tok"},
            {"CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_URL": "https://example.com/h", "CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_TOKEN": "bad\n"},
            {"BOUNTY_ALERT_WEBHOOK_TOKEN": "tok"},
        ]
        for bad_env in bad_envs:
            with self.subTest(env=bad_env):
                with self.assertRaises(ChannelConfigError) as ctx:
                    channels_from_env(bad_env)
                self.assertNotIn("example.com", str(ctx.exception))
        with tempfile.TemporaryDirectory() as tmp:
            hub = build_from_env(Path(tmp) / "ws", env={})
            self.assertEqual(hub.channels, ())
            hub2 = build_from_env(env={"BOUNTY_WORKSPACE": str(Path(tmp) / "ws2")})
            self.assertEqual(hub2.channels, ())


class TransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.redactor = Redactor(extra_terms=["AcmeSecretProject"], strict=True)
        self.raw_text = (
            "Found issue in AcmeSecretProject at https://secret-host.example.com/secret/path?token=abc123 "
            "using sk-live-ABCDEF1234567890 from /srv/alice/secret_project/notes.txt"
        )
        self.forbidden = [
            "AcmeSecretProject",
            "secret-host.example.com",
            "/secret/path",
            "abc123",
            "sk-live-ABCDEF1234567890",
            "/srv/alice",
        ]

    def _assert_redacted(self, body_text: str) -> None:
        for needle in self.forbidden:
            self.assertNotIn(needle, body_text)
        self.assertIn("REDACTED", body_text)

    def test_discord_send_shape_and_redaction(self) -> None:
        with CaptureServer() as server:
            channel = DiscordWebhookChannel(server.url, redactor=self.redactor)
            result = channel.send(self.raw_text)
            self.assertTrue(result["ok"])
            self.assertEqual(result["channel"], "discord")
            self.assertEqual(result["attempts"], 1)
            self.assertEqual(len(server.requests), 1)
            req = server.requests[0]
            self.assertEqual(req["method"], "POST")
            self.assertEqual(req["path"], "/hook")
            self.assertEqual(req["headers"]["content-type"], "application/json")
            payload = json.loads(req["body"])
            self.assertIn("content", payload)
            self.assertLessEqual(len(payload["content"]), 2000)
            self._assert_redacted(payload["content"])

    def test_slack_send_shape_and_bounds(self) -> None:
        with CaptureServer() as server:
            channel = SlackWebhookChannel(server.url, redactor=self.redactor)
            result = channel.send(self.raw_text + " " + "x" * 4000)
            self.assertTrue(result["ok"])
            req = server.requests[0]
            payload = json.loads(req["body"])
            self.assertEqual(req["headers"]["content-type"], "application/json")
            self.assertIn("text", payload)
            self.assertLessEqual(len(payload["text"]), 3000)
            self._assert_redacted(payload["text"])

    def test_generic_send_envelope_bearer_and_hmac(self) -> None:
        with CaptureServer() as server:
            channel = GenericWebhookChannel(
                server.url,
                token="bearer-" + "token-123",
                secret="hmac-" + "secret-456",
                redactor=self.redactor,
                clock=lambda: 1700000000,
            )
            result = channel.send(self.raw_text, metadata={"kind": "parked_items"})
            self.assertTrue(result["ok"])
            req = server.requests[0]
            payload = json.loads(req["body"])
            self.assertEqual(set(payload), {"text", "kind", "source", "timestamp"})
            self.assertEqual(payload["kind"], "parked_items")
            self.assertEqual(payload["source"], "cybersnipe")
            self.assertEqual(payload["timestamp"], "1700000000")
            self.assertEqual(req["headers"]["authorization"], "Bearer bearer-token-123")
            self.assertEqual(req["headers"]["x-cybersnipe-timestamp"], "1700000000")
            expected_sig = sign_payload(
                "hmac-secret-456", "1700000000", req["body"]
            )
            self.assertEqual(req["headers"]["x-cybersnipe-signature"], expected_sig)
            self.assertTrue(expected_sig.startswith("sha256="))
            # Recompute independently to pin the signing scheme: timestamp + body.
            independent = hmac.new(
                b"hmac-secret-456", b"1700000000" + req["body"], hashlib.sha256
            ).hexdigest()
            self.assertEqual(req["headers"]["x-cybersnipe-signature"], "sha256=" + independent)
            self._assert_redacted(payload["text"])
            self.assertNotIn("bearer-token-123", req["body"].decode())
            self.assertNotIn("hmac-secret-456", req["body"].decode())

    def test_ntfy_send_plain_body_safe_title_and_bearer(self) -> None:
        with CaptureServer() as server:
            channel = NtfyChannel(
                server.url,
                token="ntfy-token",
                title="Line1\r\nInjected: yes",
                redactor=self.redactor,
            )
            result = channel.send(self.raw_text, metadata={"title": "Evil\r\nHeader"})
            self.assertTrue(result["ok"])
            req = server.requests[0]
            self.assertTrue(req["headers"]["content-type"].startswith("text/plain"))
            self.assertEqual(req["headers"]["authorization"], "Bearer ntfy-token")
            self.assertNotIn("\r", req["headers"]["title"])
            self.assertNotIn("\n", req["headers"]["title"])
            body_text = req["body"].decode("utf-8")
            self._assert_redacted(body_text)
            self.assertLessEqual(len(body_text), 4096)

    def test_http_error_and_network_failure_are_safe(self) -> None:
        with CaptureServer(responses=[(500, {}, b"server error body")]) as server:
            channel = GenericWebhookChannel(
                server.url, token="tok-secret", secret="hmac-secret", redactor=self.redactor
            )
            result = channel.send("hello")
            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], 500)
            self.assertEqual(result["error"], "http_error")
            rendered = json.dumps(result)
            self.assertNotIn("tok-secret", rendered)
            self.assertNotIn("hmac-secret", rendered)
            self.assertNotIn("server error body", rendered)
            self.assertNotIn("127.0.0.1", rendered)

        closed = _free_closed_port()
        channel = DiscordWebhookChannel(
            f"http://127.0.0.1:{closed}/hook", timeout=0.5, redactor=self.redactor
        )
        result = channel.send("hello")
        self.assertFalse(result["ok"])
        self.assertIn(result["error"], ("network_error", "timeout"))
        self.assertNotIn("127.0.0.1", json.dumps(result))

    def test_no_redirects_followed(self) -> None:
        with CaptureServer() as target, CaptureServer() as source:
            source.responses = [(302, {"Location": target.url}, b"")]
            channel = SlackWebhookChannel(source.url, redactor=self.redactor)
            result = channel.send("do not redirect")
            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], 302)
            self.assertEqual(len(source.requests), 1)
            self.assertEqual(len(target.requests), 0)

    def test_bounded_retry_with_injected_sleep(self) -> None:
        with CaptureServer(responses=[(500, {}, b"no"), (200, {}, b"ok")]) as server:
            sleeps: list[float] = []
            channel = DiscordWebhookChannel(
                server.url,
                redactor=self.redactor,
                retries=1,
                sleep=sleeps.append,
            )
            result = channel.send("retry me")
            self.assertTrue(result["ok"])
            self.assertEqual(result["attempts"], 2)
            self.assertEqual(len(server.requests), 2)
            self.assertEqual(len(sleeps), 1)
            self.assertLessEqual(sleeps[0], 2.0)

    def test_telegram_transport_uses_callable_and_redacts(self) -> None:
        seen: list[tuple[str, dict]] = []

        def send_fn(text, metadata):
            seen.append((text, dict(metadata)))
            return {"ok": True, "status": 200}

        transport = TelegramTransport(send_fn, redactor=self.redactor)
        result = transport.send(self.raw_text, metadata={"kind": "info", "note": "AcmeSecretProject"})
        self.assertTrue(result["ok"])
        self.assertEqual(len(seen), 1)
        self._assert_redacted(seen[0][0])
        self.assertNotIn("AcmeSecretProject", json.dumps(seen[0][1]))
        # A raising callable yields a safe failure with no text leak.
        def boom(text, metadata):
            raise RuntimeError(self.raw_text)

        failing = TelegramTransport(boom, redactor=self.redactor).send("hello")
        self.assertFalse(failing["ok"])
        self.assertEqual(failing["error"], "send_failed")
        self.assertNotIn("AcmeSecretProject", json.dumps(failing))


class HubTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.inbox = OperatorInbox(self.workspace)
        self.redactor = Redactor(extra_terms=["AcmeSecretProject"], strict=True)

    def test_notify_redacts_bounds_and_dispatches_to_all_channels(self) -> None:
        with CaptureServer() as generic_srv, CaptureServer() as slack_srv:
            channels = [
                GenericWebhookChannel(generic_srv.url),
                SlackWebhookChannel(slack_srv.url),
            ]
            hub = OperatorChannelHub(
                self.workspace,
                channels,
                redactor=self.redactor,
                max_text_chars=120,
            )
            raw = "AcmeSecretProject " + "https://hidden.example.com/private?token=abc " + "Z" * 500
            result = hub.notify(raw, kind="test")
            self.assertTrue(result["ok"])
            self.assertEqual(result["sent"], 2)
            self.assertEqual(result["failed"], 0)
            self.assertEqual(len(result["results"]), 2)
            self.assertNotIn("AcmeSecretProject", json.dumps(result))
            self.assertNotIn("hidden.example.com", json.dumps(result))
            generic_payload = json.loads(generic_srv.requests[0]["body"])
            slash_payload = json.loads(slack_srv.requests[0]["body"])
            self.assertLessEqual(len(generic_payload["text"]), 120)
            self.assertLessEqual(len(slash_payload["text"]), 120)
            for payload in (generic_payload, slash_payload):
                self.assertNotIn("AcmeSecretProject", payload["text"])
                self.assertNotIn("hidden.example.com", payload["text"])

    def test_notify_failure_isolation_and_no_channels(self) -> None:
        closed = _free_closed_port()
        with CaptureServer() as healthy:
            failing = DiscordWebhookChannel(
                f"http://127.0.0.1:{closed}/hook", timeout=0.5
            )
            ok_channel = SlackWebhookChannel(healthy.url)
            hub = OperatorChannelHub(self.workspace, [failing, ok_channel])
            result = hub.notify("alert")
            self.assertEqual(result["sent"], 1)
            self.assertEqual(result["failed"], 1)
            self.assertFalse(result["ok"])
            self.assertEqual(len(healthy.requests), 1)
            by_name = {r["channel"]: r for r in result["results"]}
            self.assertFalse(by_name["discord"]["ok"])
            self.assertTrue(by_name["slack"]["ok"])

        empty_hub = OperatorChannelHub(self.workspace, [])
        result = empty_hub.notify("alert")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "no_channels")
        self.assertTrue(OperatorChannelHub(self.workspace, [ok_channel]).notify("x", send=False)["dry_run"])

    def test_notify_dedupe_and_state_permissions(self) -> None:
        with CaptureServer() as server:
            hub = OperatorChannelHub(
                self.workspace, [GenericWebhookChannel(server.url)]
            )
            first = hub.notify("first", dedupe_key="event-1")
            self.assertTrue(first["ok"])
            self.assertEqual(first["sent"], 1)
            state_path = self.workspace / "state" / "operator" / "channel_state.json"
            self.assertTrue(state_path.exists())
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(state_path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((self.workspace / "state").stat().st_mode), 0o700)
            second = hub.notify("first", dedupe_key="event-1")
            self.assertTrue(second["deduped"])
            self.assertEqual(second["sent"], 0)
            self.assertEqual(len(server.requests), 1)

    def test_notify_parked_items_new_changed_and_no_bodies(self) -> None:
        first = self.inbox.park(
            title="Review AcmeSecretProject finding",
            body="SECRET BODY MUST NOT BE SENT sk-live-ABCDEF1234567890",
            kind="submit",
            action_needed="Approve manual review",
            case_id="case-1",
        )
        second = self.inbox.park(title="Rotate VPN", kind="change_vpn")
        with CaptureServer() as server:
            hub = OperatorChannelHub(
                self.workspace,
                [GenericWebhookChannel(server.url)],
                redactor=self.redactor,
                inbox=self.inbox,
            )
            result = hub.notify_parked_items(limit=5)
            self.assertTrue(result["ok"])
            self.assertEqual(result["notified"], 2)
            self.assertEqual(result["new"], 2)
            self.assertEqual(result["changed"], 0)
            self.assertEqual(len(server.requests), 1)
            payload = json.loads(server.requests[0]["body"])
            body_text = payload["text"]
            self.assertIn(first.id, body_text)
            self.assertIn(second.id, body_text)
            self.assertIn("Rotate VPN", body_text)
            self.assertNotIn("SECRET BODY", body_text)
            self.assertNotIn("sk-live-ABCDEF1234567890", body_text)
            self.assertNotIn("AcmeSecretProject", body_text)
            # Parked items remain open and untouched.
            self.assertEqual(self.inbox.get(first.id).status, "open")
            self.assertEqual(hub.summary()["open"], 2)

            state_path = self.workspace / "state" / "operator" / "channel_state.json"
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
            self.assertNotIn("SECRET BODY", state_path.read_text(encoding="utf-8"))

            again = hub.notify_parked_items(limit=5)
            self.assertEqual(again["notified"], 0)
            self.assertEqual(again["reason"], "up_to_date")
            self.assertEqual(len(server.requests), 1)

            third = self.inbox.park(title="New item", kind="notify")
            third_result = hub.notify_parked_items(limit=5)
            self.assertEqual(third_result["notified"], 1)
            self.assertEqual(third_result["new"], 1)
            self.assertEqual(len(server.requests), 2)
            body_text = json.loads(server.requests[1]["body"])["text"]
            self.assertIn(third.id, body_text)
            self.assertNotIn(first.id, body_text)

            # Resolved items are included on request and detected as changed.
            self.inbox.resolve(second.id, "ack", note="seen", actor="owner")
            resolved_result = hub.notify_parked_items(limit=5, include_resolved=True)
            self.assertEqual(resolved_result["notified"], 1)
            self.assertEqual(resolved_result["changed"], 1)
            self.assertEqual(len(server.requests), 3)
            body_text = json.loads(server.requests[2]["body"])["text"]
            self.assertIn(second.id, body_text)
            self.assertIn("resolved", body_text)

    def test_symlink_state_rejected(self) -> None:
        with CaptureServer() as server:
            hub = OperatorChannelHub(
                self.workspace, [GenericWebhookChannel(server.url)]
            )
            self.inbox.park(title="Item", kind="notify")
            state_dir = self.workspace / "state" / "operator"
            state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            target = Path(self.tmp.name) / "outside.json"
            target.write_text("{}", encoding="utf-8")
            os.symlink(target, state_dir / "channel_state.json")
            with self.assertRaises(ChannelStateError):
                hub.notify_parked_items()
            self.assertEqual(len(server.requests), 0)

    def test_steer_queues_only(self) -> None:
        hub = OperatorChannelHub(self.workspace)
        ack = hub.steer("focus on IDOR", case_id="c1", task_id="t1", source="cli", actor="owner")
        self.assertTrue(ack["ok"])
        self.assertTrue(ack["steering_id"].startswith("steer_"))
        pending = self.inbox.list_steering()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].text, "focus on IDOR")
        self.assertEqual(pending[0].case_id, "c1")
        self.assertEqual(pending[0].task_id, "t1")
        self.assertEqual(pending[0].source, "cli")
        self.assertEqual(hub.summary(), {"open": 0, "resolved": 0, "pending_steering": 1})

    def test_handle_inbound_payload_steer_and_commands(self) -> None:
        hub = OperatorChannelHub(self.workspace, [], inbox=self.inbox)
        result = hub.handle_inbound_payload("focus on the IDOR", source="zapier")
        self.assertTrue(result["ok"])
        self.assertEqual(result["command"], "steer")
        self.assertEqual(result["source"], "zapier")
        drained = self.inbox.drain_steering()
        self.assertEqual([m.text for m in drained], ["focus on the IDOR"])
        self.assertEqual(drained[0].source, "zapier")
        self.assertEqual(self.inbox.drain_steering(), [])

        tagged = hub.handle_inbound_payload(
            {"message": "check authz", "case_id": "case-9", "task_id": "task-3", "source": "n8n"}
        )
        self.assertTrue(tagged["ok"])
        message = self.inbox.list_steering()[0]
        self.assertEqual(message.text, "check authz")
        self.assertEqual(message.case_id, "case-9")
        self.assertEqual(message.task_id, "task-3")
        self.assertEqual(message.source, "n8n")
        self.inbox.drain_steering()

        command = hub.handle_inbound_payload("/steer pause and rotate proxy", source="webhook")
        self.assertTrue(command["ok"])
        self.assertEqual(self.inbox.list_steering()[0].text, "pause and rotate proxy")
        self.inbox.drain_steering()

        explicit = hub.handle_inbound_payload(
            {"command": "steer", "text": "try the staging endpoint"}, source="webhook"
        )
        self.assertTrue(explicit["ok"])
        self.assertEqual(self.inbox.list_steering()[0].text, "try the staging endpoint")
        self.inbox.drain_steering()

        # Idempotency key prevents duplicate steering.
        one = hub.handle_inbound_payload(
            {"text": "idempotent"}, source="webhook", idempotency_key="req-1"
        )
        two = hub.handle_inbound_payload(
            {"text": "idempotent changed"}, source="webhook", idempotency_key="req-1"
        )
        self.assertEqual(one["steering_id"], two["steering_id"])
        self.assertTrue(two.get("duplicate"))
        self.assertEqual(len(self.inbox.list_steering()), 1)
        self.inbox.drain_steering()

    def test_handle_inbound_payload_ack_is_audit_only_and_rejections(self) -> None:
        hub = OperatorChannelHub(self.workspace, [], inbox=self.inbox)
        item = self.inbox.park(title="Needs ack", kind="notify")
        ack = hub.handle_inbound_payload(
            {"command": "ack", "item_id": item.id, "note": "Operator saw it"},
            source="webhook",
            actor="operator",
        )
        self.assertTrue(ack["ok"])
        self.assertTrue(ack["audit_only"])
        self.assertEqual(ack["decision"], "ack")
        resolved = self.inbox.get(item.id)
        self.assertEqual(resolved.status, "resolved")
        self.assertEqual(resolved.decision, "ack")
        self.assertEqual(hub.summary()["pending_steering"], 0)
        again = hub.handle_inbound_payload(
            {"command": "ack", "item_id": item.id}, source="webhook"
        )
        self.assertFalse(again["ok"])
        self.assertEqual(again["error"], "ack_failed")

        item2 = self.inbox.park(title="Second", kind="submit")
        for payload in (
            {"command": "approve", "item_id": item2.id},
            {"command": "deny", "item_id": item2.id},
            {"command": "resolve", "item_id": item2.id},
            {"text": "/approve submit it"},
            {"text": "/submit it"},
            {"text": ""},
            {"text": "   "},
            {"text": "bad\x00control"},
            {"text": "x" * 4001},
            {"text": "ok", "unknown": "field"},
            {"text": 123},
            "{not json",
        ):
            with self.subTest(payload=payload):
                result = hub.handle_inbound_payload(payload, source="webhook")
                self.assertFalse(result["ok"])
                self.assertIn("error", result)
        # Plain "approve ..." text is only steering; the item stays open.
        plain = hub.handle_inbound_payload("approve this is just steering text", source="webhook")
        self.assertTrue(plain["ok"])
        self.assertEqual(self.inbox.get(item2.id).status, "open")
        self.assertEqual(len(self.inbox.list_steering()), 1)


class InboundServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.inbox = OperatorInbox(self.workspace)
        self.hub = OperatorChannelHub(self.workspace, [], inbox=self.inbox)
        self.secret = "test-shared-secret-123"

    def test_non_loopback_bind_and_missing_secret_rejected(self) -> None:
        for host in ("0.0.0.0", "192.168.1.5", "example.com", "::", "10.0.0.1"):
            with self.subTest(host=host):
                with self.assertRaises(ChannelConfigError):
                    InboundWebhookServer(self.workspace, host=host, shared_secret=self.secret)
        for secret in ("", "   ", None):
            with self.subTest(secret=secret):
                server = InboundWebhookServer(
                    self.workspace, shared_secret=secret, hub=self.hub
                )
                with self.assertRaises(ChannelConfigError):
                    server.start()
                self.assertIsNone(server._server)
        with self.assertRaises(ChannelConfigError):
            InboundWebhookServer(self.workspace, path="steer", shared_secret=self.secret)
        with self.assertRaises(ChannelConfigError):
            InboundWebhookServer(self.workspace, path="/a?b", shared_secret=self.secret)
        with self.assertRaises(ChannelConfigError):
            InboundWebhookServer(self.workspace, shared_secret="bad\nsecret")

    def test_secret_header_and_bearer_accept_and_queue_once(self) -> None:
        with InboundWebhookServer(
            self.workspace, port=0, shared_secret=self.secret, hub=self.hub
        ) as server:
            self.assertGreater(server.port, 0)
            self.assertTrue(server.base_url.startswith("http://127.0.0.1:"))
            self.assertEqual(server.url, server.base_url + "/steer")
            body = json.dumps(
                {"text": "focus on IDOR", "case_id": "c1", "task_id": "t1"}
            ).encode("utf-8")
            status, resp_body, _ = _post_raw(
                server.url,
                body,
                {
                    "Content-Type": "application/json",
                    "X-CyberSnipe-Secret": self.secret,
                },
            )
            self.assertEqual(status, 200)
            payload = json.loads(resp_body)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["steering_id"].startswith("steer_"))
            self.assertNotIn(self.secret.encode(), resp_body)
            self.assertNotIn(b"focus on IDOR", resp_body)
            messages = self.inbox.drain_steering()
            self.assertEqual(len(messages), 1)
            self.assertEqual(messages[0].text, "focus on IDOR")
            self.assertEqual(messages[0].case_id, "c1")
            self.assertEqual(messages[0].source, "webhook")
            self.assertEqual(self.inbox.drain_steering(), [])

            status2, resp_body2, _ = _post_raw(
                server.url,
                b"go slower",
                {
                    "Content-Type": "text/plain",
                    "Authorization": f"Bearer {self.secret}",
                },
            )
            self.assertEqual(status2, 200)
            self.assertTrue(json.loads(resp_body2)["ok"])
            self.assertEqual(
                [m.text for m in self.inbox.list_steering()], ["go slower"]
            )

    def test_auth_method_path_and_media_rejections(self) -> None:
        with InboundWebhookServer(
            self.workspace,
            port=0,
            shared_secret=self.secret,
            hub=self.hub,
            max_body_bytes=64,
        ) as server:
            good_body = b'{"text":"hi"}'
            status, body, _ = _post_raw(
                server.url,
                good_body,
                {"Content-Type": "application/json", "X-CyberSnipe-Secret": "wrong-secret"},
            )
            self.assertEqual(status, 403)
            self.assertNotIn(self.secret.encode(), body)
            self.assertNotIn(b"wrong-secret", body)

            status, body, _ = _post_raw(
                server.url, good_body, {"Content-Type": "application/json"}
            )
            self.assertEqual(status, 401)
            self.assertNotIn(self.secret.encode(), body)

            status, _, _ = _post_raw(
                server.base_url + "/other",
                good_body,
                {"Content-Type": "application/json", "X-CyberSnipe-Secret": self.secret},
            )
            self.assertEqual(status, 404)

            status, _, headers = _post_raw(
                server.url,
                b"",
                {"X-CyberSnipe-Secret": self.secret},
            )
            self.assertEqual(status, 415)
            _ = headers
            req = urllib.request.Request(server.url, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = int(resp.status)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                exc.close()
            self.assertEqual(status, 405)

            status, body, _ = _post_raw(
                server.url,
                b"{invalid json",
                {"Content-Type": "application/json", "X-CyberSnipe-Secret": self.secret},
            )
            self.assertEqual(status, 400)
            self.assertEqual(json.loads(body)["error"], "invalid_json")
            self.assertNotIn(b"invalid json", body)

            oversized = json.dumps({"text": "a" * 200}).encode("utf-8")
            status, body, _ = _post_raw(
                server.url,
                oversized,
                {"Content-Type": "application/json", "X-CyberSnipe-Secret": self.secret},
            )
            self.assertEqual(status, 413)
            self.assertEqual(json.loads(body)["error"], "payload_too_large")

            status, body, _ = _post_raw(
                server.url,
                good_body,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-CyberSnipe-Secret": self.secret,
                },
            )
            self.assertEqual(status, 415)
            self.assertEqual(self.inbox.list_steering(), [])

    def test_signature_only_and_idempotency(self) -> None:
        with InboundWebhookServer(
            self.workspace, port=0, shared_secret=self.secret, hub=self.hub
        ) as server:
            body = b'{"text":"signed steering"}'
            timestamp = "1700000000"
            signature = sign_payload(self.secret, timestamp, body)
            status, resp_body, _ = _post_raw(
                server.url,
                body,
                {
                    "Content-Type": "application/json",
                    "X-CyberSnipe-Signature": signature,
                    "X-CyberSnipe-Timestamp": timestamp,
                    "Idempotency-Key": "idem-1",
                },
            )
            self.assertEqual(status, 200)
            first = json.loads(resp_body)
            self.assertTrue(first["ok"])
            status2, resp_body2, _ = _post_raw(
                server.url,
                body,
                {
                    "Content-Type": "application/json",
                    "X-CyberSnipe-Signature": signature,
                    "X-CyberSnipe-Timestamp": timestamp,
                    "Idempotency-Key": "idem-1",
                },
            )
            self.assertEqual(status2, 200)
            second = json.loads(resp_body2)
            self.assertEqual(first["steering_id"], second["steering_id"])
            self.assertTrue(second.get("duplicate"))
            self.assertEqual(len(self.inbox.list_steering()), 1)

            # Signature-only over raw body (no timestamp header) is accepted.
            raw_sig = hmac.new(self.secret.encode(), b"signed raw", hashlib.sha256).hexdigest()
            status3, _, _ = _post_raw(
                server.url,
                b"signed raw",
                {
                    "Content-Type": "text/plain",
                    "X-CyberSnipe-Signature": "sha256=" + raw_sig,
                },
            )
            self.assertEqual(status3, 200)

            status4, _, _ = _post_raw(
                server.url,
                body,
                {
                    "Content-Type": "application/json",
                    "X-CyberSnipe-Signature": "sha256=" + "0" * 64,
                    "X-CyberSnipe-Timestamp": timestamp,
                },
            )
            self.assertEqual(status4, 403)

    def test_stop_is_clean_and_idempotent(self) -> None:
        server = InboundWebhookServer(
            self.workspace, port=0, shared_secret=self.secret, hub=self.hub
        )
        server.start()
        port = server.port
        server.stop()
        server.stop()
        self.assertIsNone(server._server)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()


if __name__ == "__main__":
    unittest.main()

