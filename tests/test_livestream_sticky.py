"""Offline tests for the sticky livestream presentation/redaction surface."""

from __future__ import annotations

import json
import unittest

from bounty_hunter.core.livestream import (
    LivestreamChannel,
    RedactionState,
    StickyStream,
    redact_presentation,
    sticky_redactor,
)
from bounty_hunter.core.redaction import RedactionReport


class StickyActivationTests(unittest.TestCase):
    def test_state_sticky_one_way(self):
        state = RedactionState()
        self.assertFalse(state.active)
        self.assertFalse(state.sticky_locked)
        self.assertTrue(state.activate())
        self.assertTrue(state.active)
        self.assertTrue(state.sticky_locked)
        self.assertTrue(state.activate())  # idempotent
        self.assertFalse(state.deactivate())
        self.assertTrue(state.active)
        self.assertTrue(state.sticky_locked)
        snap = state.snapshot()
        self.assertEqual(snap, {"active": True, "sticky_locked": True})

        already = RedactionState(active=True)
        self.assertTrue(already.active)
        self.assertFalse(already.deactivate())
        self.assertTrue(already.active)

    def test_channel_activation_is_sticky_and_does_not_emit_raw(self):
        channel = LivestreamChannel()
        self.assertFalse(channel.active)
        self.assertEqual(channel.render("https://api.example.com/a"), "https://api.example.com/a")
        self.assertTrue(channel.activate())
        self.assertTrue(channel.active)
        self.assertTrue(channel.sticky_locked)
        rendered = channel.render("https://api.example.com/a")
        self.assertNotIn("api.example.com", rendered)
        self.assertFalse(channel.deactivate())
        self.assertTrue(channel.active)
        self.assertNotIn("api.example.com", channel.render("https://api.example.com/a"))

    def test_state_shared_between_channels(self):
        state = RedactionState()
        first = LivestreamChannel(state=state)
        second = LivestreamChannel(state=state, strict=True)
        self.assertFalse(first.active)
        self.assertFalse(second.active)
        first.activate()
        self.assertTrue(second.active)
        self.assertFalse(second.deactivate())
        self.assertTrue(first.active)
        self.assertNotIn("api.example.com", second.render("https://api.example.com/a"))

    def test_sticky_stream_reset_keeps_sticky_state(self):
        stream = StickyStream(active=True)
        self.assertTrue(stream.active)
        self.assertEqual(
            stream.feed("sk-abcdef1234567890\n"), "[REDACTED:SECRET:1]\n"
        )
        stream.reset()
        self.assertTrue(stream.active)
        self.assertTrue(stream.sticky_locked)
        self.assertFalse(stream.deactivate())
        self.assertTrue(stream.active)
        out = stream.feed("token=" + "sk-" + "abcdef1234567890" + "\n")
        self.assertNotIn("sk-abcdef1234567890", out)
        self.assertIn("[REDACTED:SECRET:", out)
        # A second reset never clears activation or managed secrets.
        stream.channel.register_secret("managed-value")
        stream.reset()
        self.assertTrue(stream.active)
        self.assertNotIn("managed-value", stream.feed("managed-value\n"))

    def test_activation_affects_future_renders_retroactively(self):
        channel = LivestreamChannel(managed_secrets=["managed-token"])
        self.assertEqual(
            channel.render("plain https://api.example.com/a managed-token"),
            "plain https://api.example.com/a [REDACTED:SECRET:1]",
        )
        channel.activate()
        later = channel.render("plain https://api.example.com/a managed-token")
        self.assertNotIn("api.example.com", later)
        self.assertNotIn("managed-token", later)
        self.assertIn("[REDACTED:", later)


class StrictRedactionCoverageTests(unittest.TestCase):
    def setUp(self):
        self.channel = LivestreamChannel(active=True)

    def test_secret_shapes_auth_schemes_and_jwt(self):
        jwt = ".".join(
            [
                "eyJhbGciOiJIUzI1NiJ9",
                "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            ]
        )
        text = (
            "sk-abcdef1234567890 ghp_1234567890abcdef "
            "github_pat_1234567890abcdefghij " + ("AKIA" + "IOSFODNN7EXAMPLE") + " "
            "AIzaSyA1234567890abcdefghijklmnopqrstu xoxb-1234567890-abcdef "
            + jwt
            + " Authorization: Bearer abcdefghijklmnop Basic dXNlcjpwYXNzd29yZA== "
            "api_key=supersecret password: \"hello world\""
        )
        out = self.channel.redact(text)
        for leaked in (
            "sk-abcdef1234567890",
            "ghp_1234567890abcdef",
            "github_pat_1234567890abcdefghij",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "AIzaSyA1234567890abcdefghijklmnopqrstu",
            "xoxb-1234567890-abcdef",
            jwt,
            "abcdefghijklmnop",
            "dXNlcjpwYXNzd29yZA==",
            "supersecret",
            "hello world",
        ):
            self.assertNotIn(leaked, out)
        self.assertIsInstance(self.channel.report(), RedactionReport)
        self.assertGreaterEqual(self.channel.report().total, 1)

    def test_url_userinfo_query_path_and_hosts_ips(self):
        text = (
            "https://" + "alice" + ":" + "s3cr3t" + "@" + "api.example.com:8443/v1/users/1"
            "?page=2&token=tok123#frag "
            "file:///etc/passwd http:// "
            "IPv4 192.168.1.10 IPv6 2001:db8::1 "
            "sub.test.co.uk mail alice@example.com "
            "uuid 123e4567-e89b-12d3-a456-426614174000 "
            "entropy abcdef0123456789abcdef0123456789"
        )
        out = self.channel.redact(text)
        for leaked in (
            "alice:s3cr3t",
            "api.example.com",
            "/v1/users/1",
            "page=2",
            "token=tok123",
            "tok123",
            "frag",
            "file:///etc/passwd",
            "http://",
            "192.168.1.10",
            "2001:db8::1",
            "sub.test.co.uk",
            "alice@example.com",
            "123e4567-e89b-12d3-a456-426614174000",
            "abcdef0123456789abcdef0123456789",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("[REDACTED:", out)

    def test_paths_absolute_and_relative_sensitive(self):
        text = (
            "abs /srv/alice/project/file.py /opt/local/secret.txt "
            "rel state/secrets/foo.json credentials.json .env .env.local "
            "creds ./secret/key.pem ~/.ssh/id_rsa C:\\Users\\bob\\AppData\\x.txt "
            "prose and/or TCP/IP"
        )
        out = self.channel.redact(text)
        for leaked in (
            "/srv/alice/project/file.py",
            "/opt/local/secret.txt",
            "state/secrets/foo.json",
            "credentials.json",
            ".env",
            "id_rsa",
            "C:\\Users\\bob",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("and/or", out)
        self.assertIn("TCP/IP", out)

    def test_redact_path_masks_sensitive_and_preserves_safe_label(self):
        for path in (
            "/srv/alice/x",
            "state/secrets/foo.json",
            "credentials.json",
            "credentials",
            ".env",
            ".env.local",
            "./secret/key.pem",
            "~/.ssh/id_rsa",
            "C:\\Users\\bob\\key.txt",
        ):
            out = self.channel.redact_path(path)
            self.assertTrue(out.startswith("[REDACTED:"), (path, out))
            self.assertNotIn(path, out)
        self.assertEqual(self.channel.redact_path("safe-label"), "safe-label")
        self.assertEqual(self.channel.redact_path("case-1"), "case-1")
        # Already-redacted paths stay stable.
        once = self.channel.redact_path("state/secrets/foo.json")
        self.assertEqual(self.channel.redact_path(once), once)

    def test_workspace_paths_are_redacted(self):
        channel = LivestreamChannel(active=True, workspace="/tmp/example-workspace")
        out = channel.render("workspace /tmp/example-workspace/state/secrets/x.json")
        self.assertNotIn("/tmp/example-workspace", out)
        self.assertNotIn("state/secrets", out)
        dumped = json.dumps(channel.snapshot())
        self.assertNotIn("example-workspace", dumped)
        self.assertNotIn("state/secrets", dumped)

    def test_custom_terms_leet_separator_and_managed_secrets(self):
        channel = LivestreamChannel(
            extra_terms=["Acme Corp"],
            managed_secrets=["managedSecret42"],
            active=True,
        )
        out = channel.render(
            "ACME CORP a.c.m.e c0rp Acm3 C0rp managedSecret42"
        )
        for leaked in ("ACME CORP", "a.c.m.e", "c0rp", "Acm3", "managedSecret42"):
            self.assertNotIn(leaked, out)
        self.assertTrue(channel.register_secret("lateSecret99"))
        self.assertTrue(channel.add_term("Widgets"))
        out = channel.render("lateSecret99 widgets w1dg3ts")
        self.assertNotIn("lateSecret99", out)
        self.assertNotIn("widgets", out)
        self.assertNotIn("w1dg3ts", out)
        self.assertFalse(channel.register_secret("lateSecret99"))

    def test_managed_secret_always_masked_even_when_inactive(self):
        channel = LivestreamChannel(managed_secrets=["managed-token"])
        out = channel.render("hello managed-token https://api.example.com/a")
        self.assertNotIn("managed-token", out)
        self.assertIn("https://api.example.com/a", out)
        out = channel.present("hello managed-token https://api.example.com/a")
        self.assertNotIn("managed-token", out)
        self.assertIn("https://api.example.com/a", out)
        self.assertNotIn("LIVESTREAM", out)

    def test_multiline_private_key_and_redact_json(self):
        key = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA1234567890abcdef\n"
            "-----END " + "RSA PRIVATE KEY-----"
        )
        out = self.channel.render(f"before\n{key}\nafter")
        self.assertNotIn("MIIEowIBAAKCAQEA1234567890abcdef", out)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", out)
        payload = {
            "email": "alice@example.com",
            "nested": [
                {"url": "https://" + "user" + ":" + "pass" + "@" + "api.example.com/a?token=t"},
                "Bearer abcdefghijklmnop",
                "state/secrets/key.json",
            ],
            "count": 2,
            "ok": True,
            "none": None,
        }
        redacted = self.channel.redact_json(payload)
        rendered = json.dumps(redacted)
        for leaked in (
            "alice@example.com",
            "user:pass",
            "api.example.com",
            "abcdefghijklmnop",
            "state/secrets",
        ):
            self.assertNotIn(leaked, rendered)
        self.assertEqual(redacted["count"], 2)
        self.assertIs(redacted["ok"], True)
        self.assertIsNone(redacted["none"])
        self.assertEqual(self.channel.redact_json(redacted), redacted)

    def test_stream_split_secrets_and_private_key_blocks(self):
        channel = LivestreamChannel(
            active=True,
            extra_terms=["Acme Corp"],
            managed_secrets=["managedSecret42"],
        )
        chunks = [
            "token=sk-abcdef",
            "1234567890 and Ac",
            "me Corp\n",
            "managedS",
            "ecret42\n",
            "-----BEGIN " + "RSA PRIVATE KEY-----\n",
            "MIIEsecretline\n",
            "-----END RSA PRIVATE KEY-----\n",
            "ok alice@ex",
            "ample.com\n",
        ]
        output = "".join(channel.stream(chunks))
        for leaked in (
            "sk-abcdef1234567890",
            "Acme Corp",
            "managedSecret42",
            "MIIEsecretline",
            "alice@example.com",
        ):
            self.assertNotIn(leaked, output)
        self.assertIn("ok", output)

        sticky = StickyStream(channel)
        out2 = "".join(sticky.chunks(["secret=sk-abc", "def1234567890\n"]))
        self.assertNotIn("sk-abcdef1234567890", out2)

    def test_idempotence_placeholder_and_mask_styles(self):
        text = (
            "https://" + "alice" + ":" + "pw" + "@" + "api.example.com/v1?token=t&page=2 "
            "/srv/alice/x state/secrets/foo.json .env credentials.json "
            "10.0.0.1 alice@example.com token=" + "sk-" + "abcdef1234567890"
        )
        first = self.channel.render(text)
        self.assertEqual(self.channel.render(first), first)
        self.assertEqual(LivestreamChannel(active=True).render(first), first)

        masked = LivestreamChannel(active=True, style="mask")
        once = masked.render(text)
        self.assertEqual(masked.render(once), once)
        self.assertEqual(LivestreamChannel(active=True, style="mask").render(once), once)
        self.assertNotIn("api.example.com", once)
        self.assertNotIn("alice", once)
        self.assertIn("\u2588", once)
        # Content length is preserved in mask style.
        self.assertEqual(len(once), len(text))

    def test_validation_errors_snapshots_and_reports_never_echo_raw(self):
        secret = "raw-super-" + "secret-token"
        host = "api.example.com"
        path = "/srv/alice/private/file"
        channel = LivestreamChannel(
            active=True, managed_secrets=[secret], extra_terms=["Acme Corp"]
        )
        channel.render(f"{secret} {host} {path} Acme Corp")
        dumped = json.dumps(channel.snapshot()) + json.dumps(
            channel.report().to_dict()
        )
        for leaked in (secret, host, path, "Acme Corp"):
            self.assertNotIn(leaked, dumped)
        for bad in (123, object(), "", "   "):
            with self.assertRaises((TypeError, ValueError)) as ctx:
                channel.register_secret(bad)  # type: ignore[arg-type]
            if isinstance(bad, str) and bad.strip():
                self.assertNotIn(bad, str(ctx.exception))
            self.assertNotIn(secret, str(ctx.exception))
        with self.assertRaises((TypeError, ValueError)) as ctx:
            channel.add_term("")  # type: ignore[arg-type]
        self.assertNotIn(secret, str(ctx.exception))


class PresentationTests(unittest.TestCase):
    def test_present_header_when_active_and_no_banner_when_inactive(self):
        active = LivestreamChannel(active=True)
        rendered = active.present("hello\nhttps://api.example.com/a")
        lines = rendered.splitlines()
        self.assertEqual(lines[0], "[LIVESTREAM REDACTED]")
        self.assertNotIn("LIVESTREAM", LivestreamChannel().present("hello"))
        self.assertNotIn("api.example.com", rendered)
        # header can be suppressed explicitly
        self.assertNotIn(
            "LIVESTREAM", active.present("hello", header=False)
        )

    def test_redacts_before_width_wrapping_and_truncation(self):
        channel = LivestreamChannel(active=True)
        secret = "sk-" + "abcdef1234567890"
        text = "A" * 19 + " " + secret + " tail"
        rendered = channel.present(text, width=20)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("sk-abcdef", rendered)
        self.assertNotIn("1234567890", rendered)
        for line in rendered.splitlines():
            self.assertLessEqual(len(line), 20)

        # Secret at the exact clipping boundary of a long token.
        boundary = "B" * 30 + secret
        bounded = channel.present(boundary, width=30)
        self.assertNotIn(secret, bounded)
        self.assertNotIn("sk-abc", bounded)
        for line in bounded.splitlines():
            self.assertLessEqual(len(line), 30)

        # truncate_safe redacts first, then truncates.
        truncated = channel.truncate_safe("prefix " + secret + " suffix", 16)
        self.assertNotIn(secret, truncated)
        self.assertNotIn("sk-abc", truncated)
        self.assertEqual(len(truncated), 16)

    def test_width_height_bounds_multiline_and_utf8(self):
        channel = LivestreamChannel(active=True)
        text = "line1\n" + ("é" * 40) + "\nline3\nline4"
        rendered = channel.present(text, width=12, height=5)
        lines = rendered.splitlines()
        self.assertLessEqual(len(lines), 5)
        for line in lines:
            self.assertLessEqual(len(line), 12)
        self.assertIn("é", rendered)
        # Multibyte truncation is codepoint-safe (no broken encoding).
        out = channel.truncate_safe("é" * 10, 5)
        self.assertEqual(out, "é" * 5)
        self.assertEqual(
            channel.truncate_safe("abc", 0), ""
        )

    def test_mask_style_preserves_width_and_does_not_leak(self):
        channel = LivestreamChannel(active=True, style="mask")
        line = "host api.example.com token=" + "sk-" + "abcdef1234567890"
        rendered = channel.present(line, header=False)
        self.assertNotIn("api.example.com", rendered)
        self.assertNotIn("sk-abcdef1234567890", rendered)
        self.assertIn("\u2588", rendered)
        self.assertEqual(len(rendered), len(line))
        for output_line in channel.present(line, width=15).splitlines():
            self.assertLessEqual(len(output_line), 15)
        self.assertNotIn("api.example.com", channel.present(line, width=15))

    def test_ansi_is_stripped_and_cannot_hide_secrets(self):
        channel = LivestreamChannel(active=True)
        text = "normal \x1b[31mred\x1b[0m http://api.example.com/a"
        out = channel.present(text, header=False)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("api.example.com", out)
        # ANSI inserted inside a secret is stripped before redaction.
        split_secret = "sk-abc\x1b[0mdef1234567890"
        out = channel.present(split_secret, header=False)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("sk-abc", out)
        self.assertNotIn("def1234567890", out)

    def test_fail_closed_on_redactor_error_and_weird_input(self):
        channel = LivestreamChannel(active=True, managed_secrets=["managed-token"])
        raw_secret = "sk-" + "should-never-leak-123456"

        def boom(_text):
            raise RuntimeError(f"failed on {raw_secret}")

        original = channel._redactor.redact_text
        channel._redactor.redact_text = boom  # type: ignore[method-assign]
        try:
            self.assertEqual(channel.redact(raw_secret), "[REDACTED]")
            self.assertEqual(channel.render(raw_secret), "[REDACTED]")
            self.assertNotIn(raw_secret, channel.redact(raw_secret))
            presented = channel.present(raw_secret, header=False)
            self.assertEqual(presented, "[REDACTED]")
            streamed = "".join(channel.stream([raw_secret + "\n"]))
            self.assertNotIn(raw_secret, streamed)
            self.assertEqual(channel.worst_case_fail_closed(), "[REDACTED]")
            self.assertEqual(
                channel.worst_case_fail_closed(raw_secret), "[REDACTED]"
            )
            truncated = channel.truncate_safe(raw_secret, 32)
            self.assertNotIn(raw_secret, truncated)
            self.assertNotIn("sk-should", truncated)
        finally:
            channel._redactor.redact_text = original  # type: ignore[method-assign]

        class Exploding:
            def __str__(self):
                raise RuntimeError("raw secret " + raw_secret)

        weird = Exploding()
        self.assertEqual(channel.redact(weird), "[REDACTED]")
        self.assertEqual(channel.render(weird), "[REDACTED]")
        self.assertEqual(channel.present(weird), "[REDACTED]")
        self.assertNotIn(raw_secret, channel.present(weird))
        self.assertEqual(channel.truncate_safe(weird, 10), "[REDACTED]")

    def test_redact_presentation_and_sticky_redactor_helpers(self):
        out = redact_presentation(
            "https://api.example.com/a managed-token",
            managed_secrets=["managed-token"],
        )
        self.assertIn("[LIVESTREAM REDACTED]", out)
        self.assertNotIn("api.example.com", out)
        self.assertNotIn("managed-token", out)
        channel = sticky_redactor(extra_terms=["Acme"])
        self.assertTrue(channel.active)
        self.assertTrue(channel.sticky_locked)
        self.assertNotIn("Acme", channel.render("Acme"))


if __name__ == "__main__":
    unittest.main()
