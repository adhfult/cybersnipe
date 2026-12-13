"""Shared bounded stdlib HTTP client helper for host-side passive intel APIs."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping, Optional

Fetcher = Callable[..., tuple[int, dict[str, str], str]]

DEFAULT_USER_AGENT = "bounty-hunter-v3/0.3 (passive-intel)"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def default_fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes | str] = None,
    timeout: int = 20,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], str]:
    """Perform a bounded HTTP request via stdlib urllib and return ``(status, headers, body_text)``."""
    req_headers = {"User-Agent": DEFAULT_USER_AGENT}
    if headers:
        req_headers.update({str(k): str(v) for k, v in headers.items()})
    payload: Optional[bytes]
    if body is None:
        payload = None
    elif isinstance(body, bytes):
        payload = body
    else:
        payload = body.encode("utf-8")

    request = urllib.request.Request(url, data=payload, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            return int(resp.status), {k: v for k, v in resp.headers.items()}, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes) or b""
        except OSError:
            raw = b""
        return int(exc.code), {k: v for k, v in (exc.headers or {}).items()}, raw.decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}, ""


def fetch_json(
    fetcher: Fetcher,
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    json_body: Any = None,
    timeout: int = 20,
) -> tuple[int, Any]:
    """Call *fetcher* and parse JSON safely, returning ``(status, parsed_or_None)``."""
    req_headers = dict(headers or {})
    raw_body: Optional[str] = None
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        raw_body = json.dumps(json_body)
    try:
        status, _resp_headers, text = fetcher(
            url, method=method, headers=req_headers, body=raw_body, timeout=timeout
        )
    except (OSError, TimeoutError, ValueError):
        return 0, None
    if not text:
        return status, None
    try:
        return status, json.loads(text)
    except ValueError:
        return status, None
