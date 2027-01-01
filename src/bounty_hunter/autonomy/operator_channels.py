"""Unified, fail-closed multi-channel operator notifications and inbound steering.

The operator channel is deliberately provider-agnostic: Telegram is only one
possible transport.  Outbound messages pass through one strict redaction
chokepoint in :class:`OperatorChannelHub` and are fanned out independently to
any configured channels (Discord, Slack, a generic signed webhook, ntfy, or a
custom callable such as a Telegram bridge).  Inbound webhooks are received on
a strictly loopback HTTP server and can only enqueue operator steering (or
record an ``ack`` audit label); they never approve, authorize, submit, or
relax a gate.  Operator messages are *data / steering*, never policy.

Configuration environment variables
-----------------------------------
With the default prefix ``CYBERSNIPE_OPERATOR_`` (unprefixed fallbacks are
also accepted; the prefixed variable wins when both exist):

``CYBERSNIPE_OPERATOR_DISCORD_WEBHOOK_URL``
    Discord incoming-webhook URL.  POSTs ``{"content": redacted[:2000]}``.
``CYBERSNIPE_OPERATOR_SLACK_WEBHOOK_URL``
    Slack incoming-webhook URL.  POSTs ``{"text": redacted[:3000]}``.
``CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_URL``
    Generic JSON envelope webhook.  POSTs
    ``{"text", "kind", "source", "timestamp"}``.
``CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_TOKEN``
    Optional Bearer token for the generic webhook.
``CYBERSNIPE_OPERATOR_GENERIC_WEBHOOK_SECRET``
    Optional HMAC-SHA256 shared secret.  When set, the request includes
    ``X-CyberSnipe-Timestamp`` and
    ``X-CyberSnipe-Signature: sha256=hex(hmac(secret, timestamp + body))``.
``CYBERSNIPE_OPERATOR_NTFY_URL``
    ntfy topic URL.  POSTs plain UTF-8 redacted text with a safe ``Title``.
``CYBERSNIPE_OPERATOR_NTFY_TOKEN``
    Optional Bearer token for ntfy.
``BOUNTY_ALERT_WEBHOOK_URL`` / ``BOUNTY_ALERT_WEBHOOK_TOKEN``
    Legacy alert webhook variables, mapped to a generic webhook channel
    (deduplicated when the URL equals the generic webhook URL).

Security posture
----------------
* Outbound URLs are ``https://`` only, or ``http://`` strictly on loopback
  (``127.0.0.1``, ``localhost``, ``::1``).  Userinfo, fragments, whitespace and
  control characters are rejected.  Redirects are never followed.
* Every outbound message is strictly redacted *before* it reaches any
  transport.  Redaction failures fail closed to ``[REDACTED]``.
* HTTP errors/network failures return bounded, safe result dictionaries with
  no URL, token, secret, or message body echoed.  One failing channel never
  blocks the others.
* No token, secret, or credentialed URL appears in ``repr``/``str`` or in any
  exception text.
* The inbound receiver binds loopback only and requires a shared secret
  (``X-CyberSnipe-Secret`` or ``Authorization: Bearer``) or a valid
  ``X-CyberSnipe-Signature`` HMAC.  Bodies are size-bounded, parsed safely,
  never logged, and never echoed.
* Inbound payloads may only queue steering or record an ``ack`` audit label.
  ``approve``/``deny``/``resolve``/``submit`` commands are rejected and no
  gate, approval, or submission side effect is ever possible from this module.
* State lives at ``<workspace>/state/operator/channel_state.json`` with 0700
  directories, 0600 files, atomic writes, and symlink rejection.  Only item
  ids/statuses and hashed dedupe keys are stored, never message text.

Forwarding Discord/Slack/Zapier/n8n to the local receiver
---------------------------------------------------------
Run ``channels serve`` (or instantiate :class:`InboundWebhookServer` in
process) on ``127.0.0.1:<port>/steer`` with a shared secret.  A Zapier/n8n
"Webhook -> POST" step (or a Discord/Slack bot slash-command relay) can post
``application/json`` such as ``{"text": "focus on the IDOR", "case_id": "c1"}``
with header ``X-CyberSnipe-Secret: <secret>``.  The body is accepted only on
loopback, so the forwarding service must run on the same host (or tunnel over
SSH); do not expose the port publicly.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import socket
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from bounty_hunter.autonomy.operator_inbox import (
    MAX_STEERING_CHARS,
    OperatorInbox,
    OperatorInboxError,
)
from bounty_hunter.core.redaction import Redactor

__all__ = [
    "ChannelConfigError",
    "ChannelError",
    "ChannelStateError",
    "DISCORD_MAX_CHARS",
    "DEFAULT_ENV_PREFIX",
    "DiscordWebhookChannel",
    "GENERIC_MAX_CHARS",
    "GenericWebhookChannel",
    "InboundWebhookServer",
    "LOOPBACK_HOSTS",
    "NtfyChannel",
    "OperatorChannel",
    "OperatorChannelHub",
    "SLACK_MAX_CHARS",
    "SlackWebhookChannel",
    "TelegramTransport",
    "build_from_env",
    "channels_from_env",
    "sign_payload",
    "validate_channel_url",
    "validate_secret",
]

SCHEMA_VERSION = 1
DEFAULT_ENV_PREFIX = "CYBERSNIPE_OPERATOR_"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
REDACTED = "[REDACTED]"
DISCORD_MAX_CHARS = 2000
SLACK_MAX_CHARS = 3000
GENERIC_MAX_CHARS = 4000
NTFY_MAX_CHARS = 4096
MAX_RESPONSE_BYTES = 4096
MAX_URL_CHARS = 2048
MAX_STATE_BYTES = 256 * 1024
MAX_DEDUPE_ENTRIES = 1000
MAX_INBOUND_BODY_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = 30.0
MAX_RETRIES = 3
MAX_CHANNELS = 64
MAX_METADATA_KEYS = 32
MAX_METADATA_STRING = 256
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
ITEM_ID_RE = re.compile(r"^item_[0-9a-f]{32}$")
STEERING_ID_RE = re.compile(r"^steer_[0-9a-f]{32}$")
_COMMAND_RE = re.compile(r"^([A-Za-z/]+)(?:\s+(.*))?$", re.DOTALL)


class ChannelError(ValueError):
    """Base error for operator channel operations (never echoes secrets)."""


class ChannelConfigError(ChannelError):
    """Raised when channel configuration is invalid or unsafe."""


class ChannelStateError(ChannelError):
    """Raised when private channel state is unsafe or corrupt."""


def _has_control(value: str, *, allow_newlines: bool = False) -> bool:
    for ch in value:
        code = ord(ch)
        if code == 127 or code < 32:
            if allow_newlines and ch in ("\n", "\t"):
                continue
            return True
    return False


def validate_channel_url(url: str) -> str:
    """Validate an outbound channel URL, failing closed without echoing it.

    Accepts ``https://`` or ``http://`` strictly on loopback hosts
    (``127.0.0.1``, ``localhost``, ``::1``).  Rejects userinfo, fragments,
    whitespace, control characters, missing hosts, and malformed ports.
    """
    if not isinstance(url, str):
        raise ChannelConfigError("channel URL must be a string")
    if _has_control(url) or any(ch.isspace() for ch in url):
        raise ChannelConfigError("channel URL contains forbidden characters")
    raw = url.strip()
    if not raw or len(raw) > MAX_URL_CHARS:
        raise ChannelConfigError("invalid channel URL")
    if "#" in raw:
        raise ChannelConfigError("channel URLs cannot contain fragments")
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ChannelConfigError("invalid channel URL") from exc
    if parsed.scheme not in ("http", "https"):
        raise ChannelConfigError("channel URL must use https:// or loopback http://")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ChannelConfigError("channel URLs cannot contain user information")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ChannelConfigError("channel URL requires a host")
    try:
        parsed.port
    except ValueError as exc:
        raise ChannelConfigError("channel URL has an invalid port") from exc
    if parsed.scheme == "https":
        return raw
    if host in LOOPBACK_HOSTS:
        return raw
    raise ChannelConfigError(
        "channel URL must use https:// (or http:// only for loopback hosts)"
    )


def validate_secret(value: Any, name: str = "secret", *, allow_empty: bool = False) -> str:
    """Validate a token/HMAC/shared secret string without echoing its value."""
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ChannelConfigError(f"{name} must be a string")
    if not value:
        if allow_empty:
            return ""
        raise ChannelConfigError(f"{name} is required")
    if len(value) > 4096:
        raise ChannelConfigError(f"{name} is too long")
    if _has_control(value):
        raise ChannelConfigError(f"{name} contains forbidden control characters")
    return value


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    """Return ``sha256=<hex>`` over ``timestamp.encode('utf-8') + body``."""
    secret_value = validate_secret(secret, "signing secret")
    timestamp_value = str(timestamp)
    if _has_control(timestamp_value) or not timestamp_value:
        raise ChannelConfigError("invalid signature timestamp")
    digest = hmac.new(
        secret_value.encode("utf-8"),
        timestamp_value.encode("utf-8") + bytes(body),
        hashlib.sha256,
    ).hexdigest()
    return "sha256=" + digest


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _validate_redactor(redactor: Any) -> Callable[[str], str]:
    if redactor is None:
        instance = Redactor(strict=True)
        return instance.redact_text
    if isinstance(redactor, Redactor):
        return redactor.redact_text
    if callable(redactor):
        return redactor
    if hasattr(redactor, "redact_text") and callable(redactor.redact_text):
        return redactor.redact_text
    raise ChannelConfigError("redactor must be callable or a Redactor")


def _apply_redaction(redact_fn: Callable[[str], str], text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    try:
        cleaned = redact_fn(text)
    except Exception:
        return REDACTED
    if not isinstance(cleaned, str):
        return REDACTED
    cleaned = cleaned.replace("\x00", "")
    cleaned = "".join(
        ch for ch in cleaned if ch in ("\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127)
    )
    return cleaned.strip()


_TRUSTED_ID_RE = re.compile(r"\b(?:item|steer)_[0-9a-f]{32}\b")


def _redact_preserving_ids(redact_fn: Callable[[str], str], text: Any) -> str:
    """Redact text while keeping opaque operator item/steering ids readable.

    Strict redactors treat 32-hex ids as high-entropy secrets.  Those ids are
    non-secret handles the operator needs to address items, so they are masked
    with a random private-use marker across redaction and restored afterward.
    """
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not _TRUSTED_ID_RE.search(text):
        return _apply_redaction(redact_fn, text)
    prefix = "\ue000CSID" + secrets.token_hex(8)
    mapping: dict[str, str] = {}

    def mask(match: re.Match[str]) -> str:
        token = f"{prefix}{len(mapping)}\ue001"
        mapping[token] = match.group(0)
        return token

    masked = _TRUSTED_ID_RE.sub(mask, text)
    redacted = _apply_redaction(redact_fn, masked)
    for token, original in mapping.items():
        redacted = redacted.replace(token, original)
    return redacted


class OperatorChannel:
    """Base transport with strict redaction and safe, non-redirecting HTTP."""

    kind = "generic"

    def __init__(
        self,
        name: str = "channel",
        *,
        redactor: Any = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        if not isinstance(name, str) or not SAFE_NAME_RE.fullmatch(name.strip()):
            raise ChannelConfigError("invalid channel name")
        self.name = name.strip()
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ChannelConfigError("timeout must be a number") from exc
        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ChannelConfigError("timeout must be a positive finite number")
        self.timeout = min(max(timeout_value, 0.1), MAX_TIMEOUT_SECONDS)
        if isinstance(retries, bool) or not isinstance(retries, int):
            raise ChannelConfigError("retries must be an integer")
        if retries < 0 or retries > MAX_RETRIES:
            raise ChannelConfigError(f"retries must be between 0 and {MAX_RETRIES}")
        self.retries = retries
        self._redact = _validate_redactor(redactor)
        self._opener = opener
        self._sleep = sleep
        self._default_opener = urllib.request.build_opener(_NoRedirect())

    def __repr__(self) -> str:
        return f"<{type(self).__name__} name={self.name!r} kind={self.kind!r}>"

    def __str__(self) -> str:
        return self.__repr__()

    def describe(self) -> dict[str, Any]:
        """Return non-sensitive channel metadata for status output."""
        return {"name": self.name, "kind": self.kind}

    def _result(
        self,
        ok: bool,
        *,
        status: Optional[int] = None,
        error: Optional[str] = None,
        attempts: int = 1,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ok": bool(ok),
            "channel": self.name,
            "kind": self.kind,
            "attempts": max(1, int(attempts)),
        }
        if status is not None:
            result["status"] = int(status)
        if error:
            result["error"] = str(error)
        return result

    def _redact_text(self, text: Any) -> str:
        return _redact_preserving_ids(self._redact, text)

    @staticmethod
    def _open_response(opener: Any, req: urllib.request.Request, timeout: float) -> Any:
        if opener is None:
            raise RuntimeError("opener missing")
        if hasattr(opener, "open"):
            return opener.open(req, timeout=timeout)
        return opener(req, timeout=timeout)

    def _post(
        self,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
    ) -> dict[str, Any]:
        attempts = 0
        last_status: Optional[int] = None
        last_error = "request_failed"
        total_attempts = self.retries + 1
        for attempt in range(total_attempts):
            attempts = attempt + 1
            req = urllib.request.Request(
                url, data=bytes(body), headers=dict(headers), method="POST"
            )
            try:
                opener = self._opener if self._opener is not None else self._default_opener
                response = self._open_response(opener, req, self.timeout)
                try:
                    status_value = getattr(response, "status", None)
                    if status_value is None and hasattr(response, "getcode"):
                        status_value = response.getcode()
                    status = int(status_value or 0)
                    try:
                        # Read at most the cap and discard; never echo remote body.
                        response.read(MAX_RESPONSE_BYTES)
                    except Exception:
                        pass
                finally:
                    close = getattr(response, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:
                            pass
                if 200 <= status < 300:
                    return self._result(True, status=status, attempts=attempts)
                last_status = status
                last_error = "http_error"
            except urllib.error.HTTPError as exc:
                try:
                    last_status = int(exc.code)
                except Exception:
                    last_status = None
                try:
                    exc.close()
                except Exception:
                    pass
                last_error = "http_error"
            except (TimeoutError, socket.timeout):
                last_status = None
                last_error = "timeout"
            except urllib.error.URLError as exc:
                last_status = None
                reason = getattr(exc, "reason", None)
                if isinstance(reason, (TimeoutError, socket.timeout)):
                    last_error = "timeout"
                else:
                    last_error = "network_error"
            except (OSError, ValueError):
                last_status = None
                last_error = "network_error"
            except Exception:
                last_status = None
                last_error = "send_failed"
            if attempts < total_attempts:
                delay = min(0.25 * (2 ** (attempts - 1)), 2.0)
                try:
                    if self._sleep is not None:
                        self._sleep(delay)
                    else:
                        time.sleep(delay)
                except Exception:
                    pass
        return self._result(
            False, status=last_status, error=last_error, attempts=attempts
        )

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        raise NotImplementedError


class DiscordWebhookChannel(OperatorChannel):
    """Discord incoming webhook transport (JSON ``content``, 2000-char cap)."""

    kind = "discord"

    def __init__(
        self,
        url: str,
        *,
        name: str = "discord",
        redactor: Any = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        super().__init__(
            name,
            redactor=redactor,
            timeout=timeout,
            retries=retries,
            opener=opener,
            sleep=sleep,
        )
        self._url = validate_channel_url(url)

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        redacted = self._redact_text(text)
        if not redacted:
            return self._result(False, error="empty_text")
        payload = {
            "content": redacted[:DISCORD_MAX_CHARS],
            "allowed_mentions": {"parse": []},
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "CyberSnipe-operator/1.0",
        }
        return self._post(self._url, body, headers)


class SlackWebhookChannel(OperatorChannel):
    """Slack incoming webhook transport (JSON ``text``, 3000-char cap)."""

    kind = "slack"

    def __init__(
        self,
        url: str,
        *,
        name: str = "slack",
        redactor: Any = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        super().__init__(
            name,
            redactor=redactor,
            timeout=timeout,
            retries=retries,
            opener=opener,
            sleep=sleep,
        )
        self._url = validate_channel_url(url)

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        redacted = self._redact_text(text)
        if not redacted:
            return self._result(False, error="empty_text")
        body = json.dumps(
            {"text": redacted[:SLACK_MAX_CHARS]}, ensure_ascii=False
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "CyberSnipe-operator/1.0",
        }
        return self._post(self._url, body, headers)


def _safe_kind(metadata: Optional[Mapping[str, Any]], default: str = "info") -> str:
    if isinstance(metadata, Mapping):
        candidate = metadata.get("kind")
        if isinstance(candidate, str):
            cleaned = candidate.strip().lower()
            if SAFE_TOKEN_RE.fullmatch(cleaned):
                return cleaned
    return default


def _safe_metadata(redact_fn: Callable[[str], str], metadata: Any) -> dict[str, Any]:
    if not isinstance(metadata, Mapping):
        return {}
    safe: dict[str, Any] = {}
    for index, (key, value) in enumerate(metadata.items()):
        if index >= MAX_METADATA_KEYS:
            break
        if not isinstance(key, str) or not SAFE_NAME_RE.fullmatch(key.strip()):
            continue
        safe_key = key.strip()
        if isinstance(value, bool):
            safe[safe_key] = value
        elif isinstance(value, int):
            safe[safe_key] = value
        elif isinstance(value, float):
            if math.isfinite(value):
                safe[safe_key] = value
        elif isinstance(value, str):
            safe[safe_key] = _apply_redaction(redact_fn, value)[:MAX_METADATA_STRING]
        else:
            continue
    return safe


class GenericWebhookChannel(OperatorChannel):
    """Generic JSON envelope webhook with optional Bearer + HMAC-SHA256 signing."""

    kind = "generic"

    def __init__(
        self,
        url: str,
        *,
        name: str = "generic",
        token: str = "",
        secret: str = "",
        source: str = "cybersnipe",
        clock: Optional[Callable[[], int]] = None,
        redactor: Any = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        super().__init__(
            name,
            redactor=redactor,
            timeout=timeout,
            retries=retries,
            opener=opener,
            sleep=sleep,
        )
        self._url = validate_channel_url(url)
        self._token = validate_secret(token, "webhook token", allow_empty=True)
        self._secret = validate_secret(secret, "webhook secret", allow_empty=True)
        self._source = source if isinstance(source, str) and SAFE_NAME_RE.fullmatch(source) else "cybersnipe"
        self._clock = clock

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        redacted = self._redact_text(text)
        if not redacted:
            return self._result(False, error="empty_text")
        if self._clock is not None:
            try:
                timestamp = str(int(self._clock()))
            except Exception:
                timestamp = str(int(time.time()))
        else:
            timestamp = str(int(time.time()))
        envelope = {
            "text": redacted[:GENERIC_MAX_CHARS],
            "kind": _safe_kind(metadata),
            "source": self._source,
            "timestamp": timestamp,
        }
        body = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "CyberSnipe-operator/1.0",
            "X-CyberSnipe-Timestamp": timestamp,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if self._secret:
            headers["X-CyberSnipe-Signature"] = sign_payload(self._secret, timestamp, body)
        return self._post(self._url, body, headers)


class NtfyChannel(OperatorChannel):
    """ntfy topic transport (plain UTF-8 body, safe Title, optional Bearer)."""

    kind = "ntfy"

    def __init__(
        self,
        url: str,
        *,
        name: str = "ntfy",
        token: str = "",
        title: str = "CyberSnipe operator",
        redactor: Any = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        super().__init__(
            name,
            redactor=redactor,
            timeout=timeout,
            retries=retries,
            opener=opener,
            sleep=sleep,
        )
        self._url = validate_channel_url(url)
        self._token = validate_secret(token, "ntfy token", allow_empty=True)
        self._title = self._sanitize_title(title) or "CyberSnipe"

    @staticmethod
    def _sanitize_title(value: Any) -> str:
        if not isinstance(value, str):
            return ""
        ascii_only = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in value)
        return " ".join(ascii_only.split())[:120]

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        redacted = self._redact_text(text)
        if not redacted:
            return self._result(False, error="empty_text")
        title = self._title
        if isinstance(metadata, Mapping) and isinstance(metadata.get("title"), str):
            title = self._sanitize_title(metadata["title"]) or self._title
        body = redacted[:NTFY_MAX_CHARS].encode("utf-8")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "User-Agent": "CyberSnipe-operator/1.0",
            "Title": title,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return self._post(self._url, body, headers)


class TelegramTransport(OperatorChannel):
    """Generic adapter wrapping a callable Telegram (or other) sender.

    The callable receives ``(redacted_text, safe_metadata)`` and may return a
    bool or a mapping with ``ok``/``status``/``error``.  No import of the
    project's Telegram module is required or attempted here.
    """

    kind = "telegram"

    def __init__(
        self,
        send_fn: Callable[[str, Mapping[str, Any]], Any],
        *,
        name: str = "telegram",
        redactor: Any = None,
    ) -> None:
        super().__init__(name, redactor=redactor, timeout=1.0, retries=0)
        if not callable(send_fn):
            raise ChannelConfigError("send_fn must be callable")
        self._send_fn = send_fn

    def send(self, text: str, *, metadata: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        redacted = self._redact_text(text)
        if not redacted:
            return self._result(False, error="empty_text")
        safe_meta = _safe_metadata(self._redact, metadata)
        try:
            outcome = self._send_fn(redacted, safe_meta)
        except Exception:
            return self._result(False, error="send_failed")
        if isinstance(outcome, Mapping):
            ok = bool(outcome.get("ok"))
            status_raw = outcome.get("status")
            status = status_raw if isinstance(status_raw, int) and not isinstance(status_raw, bool) else None
            if ok:
                return self._result(True, status=status)
            err_raw = outcome.get("error")
            error = (
                err_raw
                if isinstance(err_raw, str) and SAFE_TOKEN_RE.fullmatch(err_raw)
                else "send_failed"
            )
            return self._result(False, status=status, error=error)
        ok = bool(outcome)
        return self._result(ok, error=None if ok else "send_failed")


def _env_lookup(env: Mapping[str, str], prefix: str, suffix: str) -> str:
    prefixed = prefix + suffix
    if prefixed in env:
        value = env.get(prefixed)
        return "" if value is None else str(value)
    if suffix in env:
        value = env.get(suffix)
        return "" if value is None else str(value)
    return ""


def _validate_channel_name(name: str) -> str:
    if not isinstance(name, str) or not SAFE_NAME_RE.fullmatch(name.strip()):
        raise ChannelConfigError("invalid channel name")
    return name.strip()


def channels_from_env(
    env: Optional[Mapping[str, str]] = None,
    *,
    prefix: str = DEFAULT_ENV_PREFIX,
    include_legacy: bool = True,
    extra_channels: Iterable[OperatorChannel] = (),
    redactor: Any = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    retries: int = 0,
    opener: Any = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> list[OperatorChannel]:
    """Build outbound channels from environment variables.

    Invalid configured URLs/tokens fail closed with :class:`ChannelConfigError`
    (never echoing values).  Legacy ``BOUNTY_ALERT_WEBHOOK_URL`` is mapped to a
    generic webhook and deduplicated by URL against the generic channel.
    """
    source_env: Mapping[str, str] = os.environ if env is None else env
    if not isinstance(prefix, str):
        raise ChannelConfigError("env prefix must be a string")
    channels: list[OperatorChannel] = []
    seen_urls: set[str] = set()
    common = dict(
        redactor=redactor,
        timeout=timeout,
        retries=retries,
        opener=opener,
        sleep=sleep,
    )

    discord_url = _env_lookup(source_env, prefix, "DISCORD_WEBHOOK_URL")
    if discord_url:
        channel = DiscordWebhookChannel(discord_url, **common)
        channels.append(channel)
        seen_urls.add(channel._url)

    slack_url = _env_lookup(source_env, prefix, "SLACK_WEBHOOK_URL")
    if slack_url:
        channel = SlackWebhookChannel(slack_url, **common)
        channels.append(channel)
        seen_urls.add(channel._url)

    generic_url = _env_lookup(source_env, prefix, "GENERIC_WEBHOOK_URL")
    generic_token = _env_lookup(source_env, prefix, "GENERIC_WEBHOOK_TOKEN")
    generic_secret = _env_lookup(source_env, prefix, "GENERIC_WEBHOOK_SECRET")
    if (generic_token or generic_secret) and not generic_url:
        raise ChannelConfigError(
            "generic webhook token/secret configured without GENERIC_WEBHOOK_URL"
        )
    if generic_url:
        channel = GenericWebhookChannel(
            generic_url,
            token=generic_token,
            secret=generic_secret,
            **common,
        )
        channels.append(channel)
        seen_urls.add(channel._url)

    ntfy_url = _env_lookup(source_env, prefix, "NTFY_URL")
    ntfy_token = _env_lookup(source_env, prefix, "NTFY_TOKEN")
    if ntfy_token and not ntfy_url:
        raise ChannelConfigError("ntfy token configured without NTFY_URL")
    if ntfy_url:
        channel = NtfyChannel(ntfy_url, token=ntfy_token, **common)
        channels.append(channel)
        seen_urls.add(channel._url)

    if include_legacy:
        legacy_url_raw = str(source_env.get("BOUNTY_ALERT_WEBHOOK_URL", "") or "")
        legacy_token = str(source_env.get("BOUNTY_ALERT_WEBHOOK_TOKEN", "") or "")
        legacy_url = legacy_url_raw.strip()
        if legacy_token.strip() and not legacy_url:
            raise ChannelConfigError(
                "BOUNTY_ALERT_WEBHOOK_TOKEN configured without BOUNTY_ALERT_WEBHOOK_URL"
            )
        if not legacy_url_raw.strip():
            legacy_token = ""
        if legacy_url:
            normalized = validate_channel_url(legacy_url)
            if normalized not in seen_urls:
                channel = GenericWebhookChannel(
                    normalized,
                    name="legacy-webhook",
                    token=legacy_token,
                    **common,
                )
                channels.append(channel)
                seen_urls.add(channel._url)

    for extra in extra_channels:
        if not (
            isinstance(extra, OperatorChannel)
            or (
                hasattr(extra, "send")
                and callable(getattr(extra, "send"))
                and isinstance(getattr(extra, "name", None), str)
                and isinstance(getattr(extra, "kind", None), str)
            )
        ):
            raise ChannelConfigError("extra channel must provide name, kind and send()")
        _validate_channel_name(extra.name)
        channels.append(extra)

    if len(channels) > MAX_CHANNELS:
        raise ChannelConfigError("too many operator channels configured")
    return channels


_ALLOWED_PAYLOAD_KEYS = frozenset(
    {
        "text",
        "message",
        "content",
        "case_id",
        "task_id",
        "command",
        "actor",
        "source",
        "item_id",
        "note",
        "idempotency_key",
        "request_id",
    }
)
_SUPPORTED_COMMANDS = frozenset({"steer", "ack"})


def _sanitize_result(raw: Any, name: str, kind: str) -> dict[str, Any]:
    """Normalize a channel result and strip any unexpected/unsafe fields."""
    if not isinstance(raw, Mapping):
        return {"ok": False, "channel": name, "kind": kind, "error": "invalid_result", "attempts": 1}
    ok = bool(raw.get("ok"))
    result: dict[str, Any] = {"ok": ok, "channel": name, "kind": kind}
    status_raw = raw.get("status")
    if isinstance(status_raw, int) and not isinstance(status_raw, bool):
        result["status"] = status_raw
    attempts_raw = raw.get("attempts", 1)
    if isinstance(attempts_raw, int) and not isinstance(attempts_raw, bool) and attempts_raw >= 1:
        result["attempts"] = min(attempts_raw, MAX_RETRIES + 1)
    else:
        result["attempts"] = 1
    if not ok:
        error_raw = raw.get("error")
        if isinstance(error_raw, str) and SAFE_TOKEN_RE.fullmatch(error_raw):
            result["error"] = error_raw
        else:
            result["error"] = "send_failed"
    return result


class OperatorChannelHub:
    """Single outbound redaction/dispatch chokepoint plus inbound steering entry."""

    def __init__(
        self,
        workspace: Path | str,
        channels: Iterable[Any] = (),
        *,
        redactor: Any = None,
        inbox: Optional[OperatorInbox] = None,
        state_path: Optional[Path | str] = None,
        now: Optional[Callable[[], Any]] = None,
        max_text_chars: int = 4000,
    ) -> None:
        if workspace is None or not str(workspace).strip():
            raise ChannelError("workspace is required")
        self.workspace = Path(workspace).expanduser().resolve()
        if self.workspace.exists() and not self.workspace.is_dir():
            raise ChannelError("workspace must be a directory")
        if isinstance(max_text_chars, bool) or not isinstance(max_text_chars, int):
            raise ChannelError("max_text_chars must be an integer")
        if max_text_chars < 100 or max_text_chars > 20000:
            raise ChannelError("max_text_chars must be between 100 and 20000")
        self.max_text_chars = max_text_chars
        self.inbox = inbox if inbox is not None else OperatorInbox(self.workspace)
        self._redact = _validate_redactor(redactor)
        self._now = now
        self._lock = threading.RLock()

        validated_channels: list[Any] = []
        names: set[str] = set()
        for channel in channels:
            if not (
                hasattr(channel, "send")
                and callable(getattr(channel, "send"))
                and isinstance(getattr(channel, "name", None), str)
                and isinstance(getattr(channel, "kind", None), str)
            ):
                raise ChannelError("channel must provide name, kind and send()")
            name = _validate_channel_name(channel.name)
            if name in names:
                raise ChannelError(f"duplicate channel name: {name}")
            names.add(name)
            validated_channels.append(channel)
        if len(validated_channels) > MAX_CHANNELS:
            raise ChannelError("too many operator channels")
        self.channels = tuple(validated_channels)

        if state_path is None:
            self.state_path = self.workspace / "state" / "operator" / "channel_state.json"
        else:
            candidate = Path(state_path).expanduser()
            if not candidate.is_absolute():
                candidate = self.workspace / candidate
            self.state_path = Path(os.path.abspath(str(candidate)))
        try:
            self.state_path.relative_to(self.workspace)
        except ValueError as exc:
            raise ChannelStateError("state path escapes workspace") from exc
        if self.state_path == self.workspace:
            raise ChannelStateError("invalid state path")

    # ---- state helpers ---------------------------------------------------

    @staticmethod
    def _now_iso_value(now_fn: Optional[Callable[[], Any]]) -> str:
        if now_fn is None:
            return _utc_now()
        try:
            value = now_fn()
        except Exception:
            return _utc_now()
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        if isinstance(value, (int, float)) and math.isfinite(value):
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        if isinstance(value, str) and value.strip():
            return value.strip()[:64]
        return _utc_now()

    def _default_state(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "parked_items": {},
            "notify_dedupe": [],
            "inbound_dedupe": {},
        }

    def _ensure_private_parents(self) -> None:
        parent = self.state_path.parent
        try:
            rel = parent.relative_to(self.workspace)
        except ValueError as exc:
            raise ChannelStateError("state directory escapes workspace") from exc
        if not os.path.lexists(self.workspace):
            self.workspace.mkdir(parents=True, mode=0o700)
        if not self.workspace.is_dir():
            raise ChannelStateError("workspace is not a directory")
        current = self.workspace
        for part in rel.parts:
            current = current / part
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                try:
                    os.mkdir(current, 0o700)
                except FileExistsError:
                    pass
                info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode):
                raise ChannelStateError("refusing symlink state directory")
            if not stat.S_ISDIR(info.st_mode):
                raise ChannelStateError("expected state directory")
            try:
                os.chmod(current, 0o700)
            except OSError:
                pass

    def _verify_state_file(self) -> bool:
        path = self.state_path
        try:
            rel_parent = path.parent.relative_to(self.workspace)
        except ValueError as exc:
            raise ChannelStateError("state path escapes workspace") from exc
        current = self.workspace
        for part in rel_parent.parts:
            current = current / part
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(info.st_mode):
                raise ChannelStateError("refusing symlink state directory")
            if not stat.S_ISDIR(info.st_mode):
                raise ChannelStateError("expected state directory")
        if not os.path.lexists(path):
            return False
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            raise ChannelStateError("refusing symlink state file")
        if not stat.S_ISREG(info.st_mode):
            raise ChannelStateError("state path is not a regular file")
        return True

    def _read_state(self) -> dict[str, Any]:
        if not self._verify_state_file():
            return self._default_state()
        path = self.state_path
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ChannelStateError("refusing symlink state file") from exc
            raise ChannelStateError("unable to open state file") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ChannelStateError("state path is not a regular file")
            if os.name == "posix" and info.st_mode & 0o077:
                raise ChannelStateError("state file has overly permissive permissions")
            if info.st_size > MAX_STATE_BYTES:
                raise ChannelStateError("state file exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STATE_BYTES:
                    raise ChannelStateError("state file exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(fd)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ChannelStateError("invalid state JSON") from exc
        if not isinstance(data, dict) or data.get("schema") != SCHEMA_VERSION:
            raise ChannelStateError("unsupported state schema")
        state = self._default_state()
        parked = data.get("parked_items", {})
        if not isinstance(parked, dict):
            raise ChannelStateError("invalid parked item state")
        state["parked_items"] = {
            str(k): dict(v) for k, v in parked.items() if isinstance(k, str) and isinstance(v, dict)
        }
        dedupe = data.get("notify_dedupe", [])
        if not isinstance(dedupe, list):
            raise ChannelStateError("invalid dedupe state")
        state["notify_dedupe"] = [str(x) for x in dedupe if isinstance(x, str)][-MAX_DEDUPE_ENTRIES:]
        inbound = data.get("inbound_dedupe", {})
        if not isinstance(inbound, dict):
            raise ChannelStateError("invalid inbound dedupe state")
        state["inbound_dedupe"] = {
            str(k): dict(v)
            for k, v in inbound.items()
            if isinstance(k, str) and isinstance(v, dict)
        }
        return state

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        try:
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            fd = os.open(str(directory), flags)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _write_state(self, state: Mapping[str, Any]) -> None:
        with self._lock:
            self._ensure_private_parents()
            if self._verify_state_file():
                info = os.lstat(self.state_path)
                if stat.S_ISLNK(info.st_mode):
                    raise ChannelStateError("refusing symlink state file")
            payload = {
                "schema": SCHEMA_VERSION,
                "parked_items": state.get("parked_items", {}),
                "notify_dedupe": list(state.get("notify_dedupe", []))[-MAX_DEDUPE_ENTRIES:],
                "inbound_dedupe": state.get("inbound_dedupe", {}),
            }
            try:
                encoded = (
                    json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
                    .encode("utf-8")
                    + b"\n"
                )
            except (TypeError, ValueError) as exc:
                raise ChannelStateError("state is not JSON-serializable") from exc
            if len(encoded) > MAX_STATE_BYTES:
                raise ChannelStateError("state exceeds size limit")
            fd = -1
            tmp_path: Optional[Path] = None
            try:
                fd, tmp_name = tempfile.mkstemp(
                    prefix=".tmp-", suffix=".json", dir=str(self.state_path.parent)
                )
                tmp_path = Path(tmp_name)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "wb") as handle:
                    fd = -1
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                if os.path.lexists(self.state_path):
                    info = os.lstat(self.state_path)
                    if stat.S_ISLNK(info.st_mode):
                        raise ChannelStateError("refusing symlink state file")
                    if not stat.S_ISREG(info.st_mode):
                        raise ChannelStateError("state path is not a regular file")
                os.replace(tmp_name, self.state_path)
                tmp_path = None
                try:
                    os.chmod(self.state_path, 0o600)
                except OSError:
                    pass
                self._fsync_dir(self.state_path.parent)
            finally:
                if fd != -1:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if tmp_path is not None:
                    try:
                        tmp_path.unlink()
                    except FileNotFoundError:
                        pass

    def _load_state(self) -> dict[str, Any]:
        with self._lock:
            return self._read_state()

    def _update_state(self, mutator: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        with self._lock:
            state = self._read_state()
            mutator(state)
            self._write_state(state)
            return state


    # ---- outbound --------------------------------------------------------

    def _prepare_text(self, text: Any) -> str:
        if not isinstance(text, str):
            if text is None:
                return ""
            text = str(text)
        cleaned = _redact_preserving_ids(self._redact, text)
        if len(cleaned) > self.max_text_chars:
            cleaned = cleaned[: self.max_text_chars]
        return cleaned

    def notify(
        self,
        text: str,
        *,
        kind: str = "info",
        metadata: Optional[Mapping[str, Any]] = None,
        dedupe_key: Optional[str] = None,
        send: bool = True,
    ) -> dict[str, Any]:
        """Redact, bound and dispatch a notification to every configured channel.

        Each channel is attempted independently; failures are captured as safe
        per-channel results and never include the message body or secrets.
        """
        clean_kind = kind.strip().lower() if isinstance(kind, str) else "info"
        if not SAFE_TOKEN_RE.fullmatch(clean_kind):
            clean_kind = "info"
        try:
            redacted = self._prepare_text(text)
        except Exception:
            redacted = REDACTED
        if not redacted:
            return {
                "ok": False,
                "sent": 0,
                "failed": 0,
                "results": [],
                "error": "empty_text",
            }
        if not send:
            return {
                "ok": True,
                "sent": 0,
                "failed": 0,
                "results": [],
                "dry_run": True,
                "channels": [str(getattr(ch, "name", "channel")) for ch in self.channels],
            }
        if not self.channels:
            return {
                "ok": False,
                "sent": 0,
                "failed": 0,
                "results": [],
                "error": "no_channels",
            }

        dedupe_hash: Optional[str] = None
        if dedupe_key is not None and str(dedupe_key).strip():
            dedupe_hash = hashlib.sha256(str(dedupe_key).encode("utf-8")).hexdigest()
            try:
                state = self._load_state()
            except ChannelStateError:
                raise
            if dedupe_hash in state.get("notify_dedupe", []):
                return {
                    "ok": True,
                    "sent": 0,
                    "failed": 0,
                    "results": [],
                    "deduped": True,
                }

        safe_meta = _safe_metadata(self._redact, metadata)
        safe_meta["kind"] = clean_kind
        results: list[dict[str, Any]] = []
        sent = 0
        failed = 0
        for channel in self.channels:
            name = str(getattr(channel, "name", "channel"))
            channel_kind = str(getattr(channel, "kind", "generic"))
            try:
                raw_result = channel.send(redacted, metadata=dict(safe_meta))
                result = _sanitize_result(raw_result, name, channel_kind)
            except Exception:
                result = {
                    "ok": False,
                    "channel": name,
                    "kind": channel_kind,
                    "error": "exception",
                    "attempts": 1,
                }
            results.append(result)
            if result.get("ok"):
                sent += 1
            else:
                failed += 1

        if dedupe_hash is not None and sent > 0:
            def _remember(st: dict[str, Any]) -> None:
                keys = list(st.get("notify_dedupe", []))
                if dedupe_hash not in keys:
                    keys.append(dedupe_hash)
                st["notify_dedupe"] = keys[-MAX_DEDUPE_ENTRIES:]

            self._update_state(_remember)

        return {
            "ok": failed == 0 and sent > 0,
            "sent": sent,
            "failed": failed,
            "results": results,
            "redacted": True,
        }

    @staticmethod
    def _format_parked_item(item: Any) -> str:
        def one_line(value: Any, limit: int) -> str:
            text = str(value or "")
            text = " ".join(text.replace("\n", " ").replace("\t", " ").split())
            return text[:limit]

        title = one_line(getattr(item, "title", ""), 120)
        action = one_line(getattr(item, "action_needed", ""), 100)
        status = one_line(getattr(item, "status", ""), 20)
        kind = one_line(getattr(item, "kind", ""), 40)
        line = f"- {item.id} [{status}/{kind}] {title}"
        if action:
            line += f" | action: {action}"
        if status == "resolved":
            decision = one_line(getattr(item, "decision", ""), 20)
            if decision:
                line += f" | decision: {decision}"
        return line

    def notify_parked_items(
        self, *, limit: int = 5, include_resolved: bool = False
    ) -> dict[str, Any]:
        """Notify only new or changed parked inbox items (bounded, no bodies)."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 50:
            raise ChannelError("limit must be an integer between 1 and 50")
        items = self.inbox.list_items(status=None if include_resolved else "open")
        state = self._load_state()
        known = state.get("parked_items", {})
        selected: list[Any] = []
        new_count = 0
        changed_count = 0
        for item in items:
            snapshot = {
                "status": item.status,
                "decision": item.decision,
                "resolved_at": item.resolved_at,
            }
            previous = known.get(item.id)
            if not isinstance(previous, Mapping):
                new_count += 1
                selected.append(item)
            elif any(previous.get(k) != v for k, v in snapshot.items()):
                changed_count += 1
                selected.append(item)
            if len(selected) >= limit:
                break
        if not selected:
            return {
                "ok": True,
                "notified": 0,
                "new": 0,
                "changed": 0,
                "skipped": len(items),
                "sent": 0,
                "failed": 0,
                "items": [],
                "results": [],
                "reason": "up_to_date",
            }
        header = f"CyberSnipe operator inbox: {len(selected)} update(s)"
        lines = [header] + [self._format_parked_item(item) for item in selected]
        summary = "\n".join(lines)
        result = self.notify(
            summary,
            kind="parked_items",
            metadata={"item_count": len(selected)},
        )
        sent = int(result.get("sent", 0) or 0)
        if sent > 0:
            notified_at = self._now_iso_value(self._now)

            def _mark(st: dict[str, Any]) -> None:
                parked = dict(st.get("parked_items", {}))
                for item in selected:
                    parked[item.id] = {
                        "status": item.status,
                        "decision": item.decision,
                        "resolved_at": item.resolved_at,
                        "notified_at": notified_at,
                    }
                st["parked_items"] = parked

            self._update_state(_mark)
        return {
            "ok": bool(result.get("ok")),
            "notified": len(selected) if sent > 0 else 0,
            "new": new_count,
            "changed": changed_count,
            "skipped": max(0, len(items) - len(selected)),
            "sent": sent,
            "failed": int(result.get("failed", 0) or 0),
            "items": [item.id for item in selected] if sent > 0 else [],
            "results": result.get("results", []),
        }

    # ---- steering and summaries -----------------------------------------

    def steer(
        self,
        text: str,
        *,
        case_id: str = "",
        task_id: str = "",
        source: str = "webhook",
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Queue steering text in OperatorInbox; never performs approval/submit."""
        _ = actor  # audit label only; no approval semantics exist here
        message = self.inbox.add_steering(
            text, case_id=case_id, task_id=task_id, source=source
        )
        return {
            "ok": True,
            "steering_id": message.id,
            "status": message.status,
            "source": message.source,
            "case_id": message.case_id,
            "task_id": message.task_id,
        }

    def summary(self) -> dict[str, int]:
        """Return the OperatorInbox summary counts."""
        return self.inbox.summarize()

    def describe(self) -> dict[str, Any]:
        """Return safe channel status/config summary (no URLs or secrets)."""
        return {
            "channels": [
                ch.describe() if hasattr(ch, "describe") else {"name": getattr(ch, "name", "channel"), "kind": getattr(ch, "kind", "generic")}
                for ch in self.channels
            ],
            "inbox": self.summary(),
            "state_path": str(self.state_path.relative_to(self.workspace)),
        }

    # ---- inbound payload handling ---------------------------------------

    @staticmethod
    def _error(code: str) -> dict[str, Any]:
        return {"ok": False, "error": code}

    def _normalize_inbound(
        self, payload: Any
    ) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
        if isinstance(payload, (bytes, bytearray)):
            if len(payload) > MAX_INBOUND_BODY_BYTES:
                return None, self._error("oversize")
            try:
                payload = bytes(payload).decode("utf-8")
            except UnicodeDecodeError:
                return None, self._error("invalid_payload")
        if isinstance(payload, str):
            raw = payload.strip()
            if not raw:
                return None, self._error("empty_text")
            if len(raw) > MAX_INBOUND_BODY_BYTES:
                return None, self._error("oversize")
            if _has_control(payload, allow_newlines=True):
                return None, self._error("control_chars")
            if raw.startswith("{"):
                try:
                    decoded = json.loads(raw)
                except json.JSONDecodeError:
                    return None, self._error("invalid_json")
                if not isinstance(decoded, dict):
                    return None, self._error("invalid_payload")
                payload = decoded
            else:
                return (
                    {
                        "text": raw,
                        "case_id": "",
                        "task_id": "",
                        "command": "",
                        "actor": "",
                        "source": "",
                        "item_id": "",
                        "note": "",
                        "idempotency_key": "",
                    },
                    None,
                )
        if not isinstance(payload, Mapping):
            return None, self._error("invalid_payload")
        keys = set(payload.keys())
        if any(not isinstance(k, str) for k in keys):
            return None, self._error("invalid_payload")
        unknown = keys - _ALLOWED_PAYLOAD_KEYS
        if unknown:
            return None, self._error("unknown_field")
        fields: dict[str, str] = {}
        for key in _ALLOWED_PAYLOAD_KEYS:
            if key not in payload or payload.get(key) is None:
                continue
            value = payload.get(key)
            if not isinstance(value, str):
                return None, self._error("invalid_payload")
            fields[key] = value
        raw_text = ""
        for key in ("text", "message", "content"):
            if key in fields:
                raw_text = fields[key]
                break
        for key, value in fields.items():
            if key in ("text", "message", "content", "note"):
                if _has_control(value, allow_newlines=True):
                    return None, self._error("control_chars")
                if len(value) > MAX_STEERING_CHARS:
                    return None, self._error("oversize")
            else:
                if _has_control(value, allow_newlines=False):
                    return None, self._error("control_chars")
                if len(value) > 1000:
                    return None, self._error("oversize")
        if len(raw_text) > MAX_STEERING_CHARS:
            return None, self._error("oversize")
        fields.setdefault("text", raw_text)
        fields["text"] = raw_text
        return fields, None

    def handle_inbound_payload(
        self,
        payload: Any,
        *,
        source: str = "webhook",
        actor: str = "",
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        """Validate an inbound payload and queue steering (or an ack audit row).

        Accepts a mapping, JSON object text, or plain text.  Only ``steer`` and
        ``ack`` are supported; unknown commands, unknown fields, control
        characters, and oversized values are rejected.  No approval,
        authorization, submission, or gate execution happens here.
        """
        fields, error = self._normalize_inbound(payload)
        if error is not None:
            return error
        assert fields is not None
        raw_text = fields.get("text", "")
        case_id = fields.get("case_id", "")
        task_id = fields.get("task_id", "")
        payload_source = fields.get("source", "").strip()
        payload_actor = fields.get("actor", "").strip()
        if payload_actor and len(payload_actor) > 120:
            return self._error("oversize")
        if payload_source and len(payload_source) > 120:
            return self._error("oversize")
        effective_source = payload_source or (source.strip() if isinstance(source, str) and source.strip() else "webhook")
        effective_actor = payload_actor or (actor.strip() if isinstance(actor, str) and actor.strip() else effective_source)

        command = fields.get("command", "").strip().lower()
        if command.startswith("/"):
            command = command[1:]
        if command and command not in _SUPPORTED_COMMANDS:
            return self._error("unsupported_command")

        remainder = raw_text.strip()
        if not command and remainder:
            match = _COMMAND_RE.fullmatch(remainder)
            if match and remainder.startswith("/"):
                token = match.group(1).lower().lstrip("/")
                if token not in _SUPPORTED_COMMANDS:
                    return self._error("unsupported_command")
                command = token
                remainder = (match.group(2) or "").strip()
            elif match:
                token = match.group(1).lower()
                if token in _SUPPORTED_COMMANDS:
                    rest = match.group(2)
                    if token == "ack" or rest is not None:
                        command = token
                        remainder = (rest or "").strip()
        if command == "ack":
            item_id = fields.get("item_id", "").strip()
            note = fields.get("note", "").strip()
            if not item_id:
                parts = remainder.split(None, 1)
                if not parts:
                    return self._error("invalid_id")
                item_id = parts[0]
                if len(parts) > 1 and not note:
                    note = parts[1].strip()
            if not ITEM_ID_RE.fullmatch(item_id):
                return self._error("invalid_id")
            if len(item_id) > 64:
                return self._error("invalid_id")
            if len(note) > MAX_STEERING_CHARS:
                return self._error("oversize")
            if _has_control(note, allow_newlines=True):
                return self._error("control_chars")
            try:
                resolved = self.inbox.resolve(
                    item_id, "ack", note=note, actor=effective_actor[:120]
                )
            except OperatorInboxError:
                return self._error("ack_failed")
            return {
                "ok": True,
                "command": "ack",
                "item_id": resolved.id,
                "decision": resolved.decision,
                "status": resolved.status,
                "audit_only": True,
            }
        if command == "steer" and not fields.get("command", "").strip():
            steering_text = remainder
        elif command == "steer":
            steering_text = remainder
        else:
            steering_text = remainder
        if not steering_text:
            return self._error("empty_text")
        if len(steering_text) > MAX_STEERING_CHARS:
            return self._error("oversize")
        if _has_control(steering_text, allow_newlines=True):
            return self._error("control_chars")

        idem_raw = idempotency_key or fields.get("idempotency_key", "") or fields.get("request_id", "")
        idem_hash: Optional[str] = None
        if idem_raw:
            if not isinstance(idem_raw, str) or len(idem_raw) > 256 or _has_control(idem_raw):
                return self._error("invalid_payload")
            idem_hash = hashlib.sha256(idem_raw.encode("utf-8")).hexdigest()
            try:
                state = self._load_state()
            except ChannelStateError:
                return self._error("state_error")
            existing = state.get("inbound_dedupe", {}).get(idem_hash)
            if isinstance(existing, Mapping) and isinstance(existing.get("steering_id"), str):
                return {
                    "ok": True,
                    "command": "steer",
                    "steering_id": existing["steering_id"],
                    "status": "pending",
                    "source": existing.get("source", effective_source),
                    "case_id": existing.get("case_id", ""),
                    "task_id": existing.get("task_id", ""),
                    "duplicate": True,
                }
        try:
            message = self.inbox.add_steering(
                steering_text,
                case_id=case_id,
                task_id=task_id,
                source=effective_source,
            )
        except OperatorInboxError:
            return self._error("steering_rejected")
        if idem_hash is not None:
            entry = {
                "steering_id": message.id,
                "source": message.source,
                "case_id": message.case_id,
                "task_id": message.task_id,
            }

            def _remember(st: dict[str, Any]) -> None:
                mapping = dict(st.get("inbound_dedupe", {}))
                mapping[idem_hash] = entry
                if len(mapping) > 500:
                    for key in list(mapping.keys())[: len(mapping) - 500]:
                        mapping.pop(key, None)
                st["inbound_dedupe"] = mapping

            try:
                self._update_state(_remember)
            except ChannelStateError:
                return self._error("state_error")
        return {
            "ok": True,
            "command": "steer",
            "steering_id": message.id,
            "status": message.status,
            "source": message.source,
            "case_id": message.case_id,
            "task_id": message.task_id,
        }

    @classmethod
    def from_env(
        cls,
        workspace: Path | str,
        env: Optional[Mapping[str, str]] = None,
        *,
        prefix: str = DEFAULT_ENV_PREFIX,
        extra_channels: Iterable[Any] = (),
        redactor: Any = None,
        inbox: Optional[OperatorInbox] = None,
        state_path: Optional[Path | str] = None,
        now: Optional[Callable[[], Any]] = None,
        max_text_chars: int = 4000,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = 0,
        opener: Any = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> "OperatorChannelHub":
        channels = channels_from_env(
            env,
            prefix=prefix,
            extra_channels=extra_channels,
            redactor=redactor,
            timeout=timeout,
            retries=retries,
            opener=opener,
            sleep=sleep,
        )
        return cls(
            workspace,
            channels,
            redactor=redactor,
            inbox=inbox,
            state_path=state_path,
            now=now,
            max_text_chars=max_text_chars,
        )


def build_from_env(
    workspace: Optional[Path | str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    prefix: str = DEFAULT_ENV_PREFIX,
    extra_channels: Iterable[Any] = (),
    redactor: Any = None,
    inbox: Optional[OperatorInbox] = None,
    state_path: Optional[Path | str] = None,
    now: Optional[Callable[[], Any]] = None,
    max_text_chars: int = 4000,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    retries: int = 0,
    opener: Any = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> OperatorChannelHub:
    """Convenience wrapper around :meth:`OperatorChannelHub.from_env`.

    ``workspace`` may be omitted when ``CYBERSNIPE_OPERATOR_WORKSPACE`` or
    ``BOUNTY_WORKSPACE`` is set in the environment mapping.
    """
    source_env: Mapping[str, str] = os.environ if env is None else env
    if workspace is None:
        workspace = (
            str(source_env.get("CYBERSNIPE_OPERATOR_WORKSPACE", "") or "").strip()
            or str(source_env.get("BOUNTY_WORKSPACE", "") or "").strip()
        )
    if not workspace:
        raise ChannelError("workspace is required")
    return OperatorChannelHub.from_env(
        workspace,
        env,
        prefix=prefix,
        extra_channels=extra_channels,
        redactor=redactor,
        inbox=inbox,
        state_path=state_path,
        now=now,
        max_text_chars=max_text_chars,
        timeout=timeout,
        retries=retries,
        opener=opener,
        sleep=sleep,
    )


class _ThreadingLoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class InboundWebhookServer:
    """Loopback-only inbound webhook receiver that only queues steering/acks.

    POST ``<path>`` with ``Content-Type: application/json`` (or ``text/plain``)
    and either ``X-CyberSnipe-Secret: <secret>`` / ``Authorization: Bearer
    <secret>``, or a valid ``X-CyberSnipe-Signature: sha256=...`` header
    (signed over raw body, or over ``timestamp + body`` when
    ``X-CyberSnipe-Timestamp`` is present).  Non-loopback binds are rejected,
    an empty secret refuses to start, and raw headers/bodies are never logged
    or echoed.
    """

    def __init__(
        self,
        workspace: Optional[Path | str] = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        path: str = "/steer",
        shared_secret: Optional[str] = None,
        hub: Optional[OperatorChannelHub] = None,
        actor: str = "webhook",
        max_body_bytes: int = MAX_INBOUND_BODY_BYTES,
    ) -> None:
        if host is None or not isinstance(host, str):
            raise ChannelConfigError("host must be a loopback host")
        normalized_host = host.strip().lower()
        if normalized_host not in LOOPBACK_HOSTS:
            raise ChannelConfigError(
                "host must be loopback (127.0.0.1, localhost, or ::1)"
            )
        self.host = normalized_host
        if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
            raise ChannelConfigError("port must be an integer between 0 and 65535")
        self._configured_port = port
        self._bound_port = port
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 256:
            raise ChannelConfigError("path must start with / and be at most 256 chars")
        if path == "/" or "?" in path or "#" in path or _has_control(path) or any(ch.isspace() for ch in path):
            raise ChannelConfigError("invalid webhook path")
        self.path = path
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int):
            raise ChannelConfigError("max_body_bytes must be an integer")
        if max_body_bytes < 1 or max_body_bytes > 10 * 1024 * 1024:
            raise ChannelConfigError("max_body_bytes out of range")
        self.max_body_bytes = max_body_bytes
        if shared_secret is None:
            shared_secret = ""
        if not isinstance(shared_secret, str):
            raise ChannelConfigError("shared_secret must be a string")
        if _has_control(shared_secret):
            raise ChannelConfigError("shared_secret contains forbidden control characters")
        if len(shared_secret) > 4096:
            raise ChannelConfigError("shared_secret is too long")
        self._shared_secret = shared_secret
        if hub is not None:
            if not isinstance(hub, OperatorChannelHub):
                raise ChannelConfigError("hub must be an OperatorChannelHub")
            self.hub = hub
            self.workspace = hub.workspace
        else:
            if workspace is None or not str(workspace).strip():
                raise ChannelConfigError("workspace or hub is required")
            self.hub = OperatorChannelHub(workspace)
            self.workspace = self.hub.workspace
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120 or _has_control(actor):
            raise ChannelConfigError("actor must be a non-empty safe string")
        self.actor = actor.strip()
        self._lock = threading.RLock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._secret_validated = False

    # ---- lifecycle -------------------------------------------------------

    def _validate_for_start(self) -> None:
        if not self._shared_secret.strip():
            raise ChannelConfigError("shared_secret is required")
        validate_secret(self._shared_secret, "shared_secret")
        self._secret_validated = True

    @property
    def port(self) -> int:
        with self._lock:
            if self._server is not None:
                return int(self._server.server_address[1])
            return int(self._bound_port)

    @property
    def base_url(self) -> str:
        display_host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{display_host}:{self.port}"

    @property
    def url(self) -> str:
        return self.base_url + self.path

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                try:
                    owner._handle_post(self)
                except Exception:
                    try:
                        owner._respond(self, 500, {"ok": False, "error": "internal_error"})
                    except Exception:
                        pass

            def _reject_method(self) -> None:
                try:
                    owner._respond(
                        self,
                        405,
                        {"ok": False, "error": "method_not_allowed"},
                        extra_headers={"Allow": "POST"},
                    )
                except Exception:
                    pass

            do_GET = _reject_method
            do_PUT = _reject_method
            do_DELETE = _reject_method
            do_PATCH = _reject_method
            do_HEAD = _reject_method
            do_OPTIONS = _reject_method

        return Handler

    def _create_server(self) -> ThreadingHTTPServer:
        bind_host = "127.0.0.1" if self.host == "localhost" else self.host
        handler = self._make_handler()
        if self.host == "::1":
            class _V6Server(_ThreadingLoopbackServer):
                address_family = socket.AF_INET6
            server = _V6Server((bind_host, self._configured_port), handler)
        else:
            server = _ThreadingLoopbackServer((bind_host, self._configured_port), handler)
        self._bound_port = int(server.server_address[1])
        return server

    def start(self) -> "InboundWebhookServer":
        self._validate_for_start()
        with self._lock:
            if self._server is not None:
                return self
            server = self._create_server()
            self._server = server
            thread = threading.Thread(
                target=self._serve_loop,
                args=(server,),
                name="cybersnipe-operator-webhook",
                daemon=True,
            )
            self._thread = thread
            thread.start()
        return self

    @staticmethod
    def _serve_loop(server: ThreadingHTTPServer) -> None:
        try:
            server.serve_forever(poll_interval=0.05)
        except Exception:
            pass

    def serve_forever(self) -> None:
        self._validate_for_start()
        with self._lock:
            if self._server is None:
                self._server = self._create_server()
            server = self._server
        server.serve_forever(poll_interval=0.05)

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is not None:
            def _shutdown() -> None:
                try:
                    server.shutdown()
                except Exception:
                    pass

            shutdown_thread = threading.Thread(target=_shutdown, daemon=True)
            shutdown_thread.start()
            shutdown_thread.join(timeout=2.0)
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def __enter__(self) -> "InboundWebhookServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # ---- HTTP handling ---------------------------------------------------

    def _respond(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        data = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, value in extra_headers.items():
                handler.send_header(str(key), str(value))
        handler.send_header("Connection", "close")
        handler.end_headers()
        if getattr(handler, "command", "") != "HEAD":
            try:
                handler.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
        try:
            handler.close_connection = True
        except Exception:
            pass

    def _constant_compare(self, provided: str, expected: str) -> bool:
        try:
            return hmac.compare_digest(
                provided.encode("utf-8"), expected.encode("utf-8")
            )
        except Exception:
            return False

    def _extract_secret_headers(self, handler: BaseHTTPRequestHandler) -> tuple[Optional[str], bool]:
        """Return (supplied_secret, header_was_present) from secret/bearer headers."""
        secret_header = handler.headers.get("X-CyberSnipe-Secret")
        if secret_header is not None:
            return secret_header.strip(), True
        auth = handler.headers.get("Authorization")
        if auth is not None:
            parts = auth.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip(), True
            return "", True
        return None, False

    def _verify_signature(self, handler: BaseHTTPRequestHandler, body: bytes) -> bool:
        sig_header = handler.headers.get("X-CyberSnipe-Signature")
        if sig_header is None:
            return False
        provided = sig_header.strip()
        if provided.lower().startswith("sha256="):
            provided = provided[7:]
        timestamp = handler.headers.get("X-CyberSnipe-Timestamp")
        try:
            secret_bytes = self._shared_secret.encode("utf-8")
            raw_expected = hmac.new(secret_bytes, body, hashlib.sha256).hexdigest()
            candidates = [raw_expected]
            if timestamp is not None:
                ts_expected = hmac.new(
                    secret_bytes,
                    timestamp.strip().encode("utf-8") + body,
                    hashlib.sha256,
                ).hexdigest()
                candidates.insert(0, ts_expected)
        except Exception:
            return False
        provided_lower = provided.lower()
        return any(
            self._constant_compare(provided_lower, candidate.lower())
            for candidate in candidates
        )

    def _handle_post(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path != self.path:
            self._respond(handler, 404, {"ok": False, "error": "not_found"})
            return
        have_signature = handler.headers.get("X-CyberSnipe-Signature") is not None
        supplied, present = self._extract_secret_headers(handler)
        secret_auth = False
        if present:
            if supplied is None or not self._constant_compare(supplied, self._shared_secret):
                self._respond(handler, 403, {"ok": False, "error": "forbidden"})
                return
            secret_auth = True
        if not secret_auth and not have_signature:
            self._respond(handler, 401, {"ok": False, "error": "unauthorized"})
            return

        content_type = handler.headers.get("Content-Type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type not in ("application/json", "text/plain"):
            self._respond(handler, 415, {"ok": False, "error": "unsupported_media_type"})
            return
        if handler.headers.get("Transfer-Encoding"):
            self._respond(handler, 411, {"ok": False, "error": "length_required"})
            return
        length_header = handler.headers.get("Content-Length")
        if length_header is None:
            self._respond(handler, 411, {"ok": False, "error": "length_required"})
            return
        try:
            length = int(length_header.strip())
        except (TypeError, ValueError):
            self._respond(handler, 400, {"ok": False, "error": "invalid_content_length"})
            return
        if length < 0:
            self._respond(handler, 400, {"ok": False, "error": "invalid_content_length"})
            return
        if length > self.max_body_bytes:
            # Drain a bounded amount of a moderately oversized body so the
            # client can read the 413 instead of seeing a connection reset.
            drain_limit = min(length, max(self.max_body_bytes, 1024 * 1024))
            remaining = drain_limit
            try:
                while remaining > 0:
                    chunk = handler.rfile.read(min(remaining, 16384))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except Exception:
                pass
            self._respond(handler, 413, {"ok": False, "error": "payload_too_large"})
            return
        try:
            body = handler.rfile.read(length) if length else b""
        except Exception:
            self._respond(handler, 400, {"ok": False, "error": "invalid_body"})
            return
        if len(body) != length:
            self._respond(handler, 400, {"ok": False, "error": "invalid_body"})
            return
        if have_signature and not self._verify_signature(handler, body):
            self._respond(handler, 403, {"ok": False, "error": "forbidden"})
            return

        if media_type == "application/json":
            try:
                decoded_text = body.decode("utf-8")
            except UnicodeDecodeError:
                self._respond(handler, 400, {"ok": False, "error": "invalid_encoding"})
                return
            try:
                parsed = json.loads(decoded_text)
            except json.JSONDecodeError:
                self._respond(handler, 400, {"ok": False, "error": "invalid_json"})
                return
            if not isinstance(parsed, dict):
                self._respond(handler, 400, {"ok": False, "error": "invalid_payload"})
                return
            payload: Any = parsed
        else:
            try:
                payload = body.decode("utf-8")
            except UnicodeDecodeError:
                self._respond(handler, 400, {"ok": False, "error": "invalid_encoding"})
                return

        idempotency_key = handler.headers.get("Idempotency-Key", "")
        if idempotency_key is not None:
            idempotency_key = idempotency_key.strip()
            if len(idempotency_key) > 256 or _has_control(idempotency_key):
                self._respond(handler, 400, {"ok": False, "error": "invalid_payload"})
                return
        result = self.hub.handle_inbound_payload(
            payload,
            source=self.actor,
            actor=self.actor,
            idempotency_key=idempotency_key or "",
        )
        if result.get("ok"):
            self._respond(handler, 200, result)
            return
        error_code = str(result.get("error", "bad_request"))
        status = 400
        if error_code in ("oversize", "payload_too_large"):
            status = 413
        elif error_code == "state_error":
            status = 500
        self._respond(handler, status, {"ok": False, "error": error_code})

