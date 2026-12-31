"""Fail-closed source pin discovery and validation helpers.

This module normalizes source repository identifiers, filters bounty-eligible
source assets, and resolves immutable commit refs from explicit pins, local
cached repositories, or remote HEAD (only for concrete forge repositories).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from bounty_hunter.roles._common import source_url_for_identifier

_FORGE_HOSTS = frozenset({"github.com", "gitlab.com", "codeberg.org", "bitbucket.org"})
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+\Z")


def _valid_owner(owner: str, *, allow_dot: bool) -> bool:
    if not owner or owner in (".", ".."):
        return False
    if not _OWNER_RE.fullmatch(owner):
        return False
    if owner.endswith(".") or owner.startswith("."):
        return False
    if ".." in owner:
        return False
    if not allow_dot and "." in owner:
        return False
    return True


def _valid_repo(repo: str) -> bool:
    if not repo or repo in (".", ".."):
        return False
    if not _REPO_RE.fullmatch(repo):
        return False
    if repo.endswith("."):
        return False
    return True


def _parse_repo_identifier(identifier: str) -> Optional[tuple[str, str]]:
    raw = str(identifier or "").strip()
    if not raw or any(ch.isspace() for ch in raw) or "*" in raw:
        return None
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return None
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        if parsed.username or parsed.password or parsed.port:
            return None
        host = (parsed.hostname or "").lower()
        if host not in _FORGE_HOSTS:
            return None
        if parsed.query or parsed.fragment:
            return None
        path = parsed.path or ""
        if not path.startswith("/"):
            return None
        segments = path[1:].split("/")
        if segments and segments[-1] == "":
            segments = segments[:-1]
        if len(segments) != 2:
            return None
        owner, repo = segments
        if repo.lower().endswith(".git"):
            repo = repo[:-4]
        if not _valid_owner(owner, allow_dot=True) or not _valid_repo(repo):
            return None
        return owner.lower(), repo.lower()

    if raw.startswith("/") or ":" in raw:
        return None
    parts = raw.split("/")
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if len(parts) != 2:
        return None
    owner, repo = parts
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    # Reject hostname-like bare identifiers such as ``chat-api.example.com/graphql``.
    if not _valid_owner(owner, allow_dot=False) or not _valid_repo(repo):
        return None
    return owner.lower(), repo.lower()


def is_concrete_repo_identifier(identifier: str) -> bool:
    """Return True only for a concrete forge repository URL or ``owner/repo``."""
    return _parse_repo_identifier(identifier) is not None


def concrete_repo_slug(identifier: str) -> str:
    """Return a normalized lowercase ``owner/repo`` slug, or ``""`` if not concrete."""
    parts = _parse_repo_identifier(identifier)
    if parts is None:
        return ""
    return f"{parts[0]}/{parts[1]}"


def _identifier_of(identifier_or_asset: Any) -> str:
    if isinstance(identifier_or_asset, str):
        return identifier_or_asset.strip()
    return str(getattr(identifier_or_asset, "identifier", "") or "").strip()


def normalized_source_url(identifier_or_asset: Any) -> str:
    """Return an HTTPS source URL for a concrete repository identifier, else ``""``."""
    identifier = _identifier_of(identifier_or_asset)
    if not is_concrete_repo_identifier(identifier):
        return ""
    try:
        url = source_url_for_identifier(identifier).strip()
    except Exception:
        return ""
    return url if url.startswith("https://") else ""


def eligible_source_assets(program: Any) -> list[Any]:
    """Return source/contract assets that are explicitly bounty-eligible."""
    assets = getattr(program, "assets", ()) or ()
    eligible: list[Any] = []
    for asset in assets:
        asset_type = str(getattr(asset, "asset_type", "") or "").strip().lower()
        if asset_type not in ("source", "contract"):
            continue
        if getattr(asset, "bounty_eligible", False) is not True:
            continue
        eligible.append(asset)
    return eligible


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git(
    args: list[str],
    *,
    timeout: float,
    should_stop=None,
):
    if should_stop is None:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_git_env(),
            check=False,
        )
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_git_env(),
    )
    deadline = time.monotonic() + max(0.1, float(timeout))
    try:
        while proc.poll() is None:
            if should_stop() or time.monotonic() >= deadline:
                proc.kill()
                break
            time.sleep(0.05)
        stdout, stderr = proc.communicate(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        return None
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)


def _safe_cache_candidates(repo_cache_dir: Path | str, slug: str) -> list[Path]:
    raw_base = str(repo_cache_dir or "").strip()
    if not raw_base:
        return []
    try:
        base = Path(raw_base).expanduser().resolve()
    except OSError:
        return []
    if not base.is_dir():
        return []
    candidates: list[Path] = []
    for relative in (slug, slug.replace("/", "__")):
        if not relative or relative in (".", ".."):
            continue
        candidate = base / relative
        if candidate.is_symlink():
            continue
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved == base or not resolved.is_relative_to(base):
            continue
        if not resolved.is_dir():
            continue
        # Reject any symlinked component between the cache root and candidate.
        current = base
        symlinked = False
        for part in Path(relative).parts:
            current = current / part
            if current.is_symlink():
                symlinked = True
                break
        if symlinked:
            continue
        if resolved not in candidates:
            candidates.append(resolved)
    return candidates


def local_repo_head(
    repo_cache_dir: Path | str,
    slug: str,
    *,
    timeout: float = 10.0,
    should_stop=None,
) -> str:
    """Resolve ``HEAD`` from a cached local repository, returning ``""`` on any error."""
    concrete = concrete_repo_slug(str(slug or "").strip())
    if not concrete:
        return ""
    for repo_dir in _safe_cache_candidates(repo_cache_dir, concrete):
        if should_stop is not None and should_stop():
            return ""
        try:
            completed = _run_git(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                timeout=timeout,
                should_stop=should_stop,
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
        if completed is None or getattr(completed, "returncode", 1) != 0:
            continue
        output = str(getattr(completed, "stdout", "") or "").strip()
        if _SHA_RE.fullmatch(output):
            return output.lower()
    return ""


def remote_head_ref(url: str, *, timeout: float = 15.0, should_stop=None) -> str:
    """Resolve remote ``HEAD`` for a concrete forge HTTPS URL, returning ``""`` on error."""
    raw = str(url or "").strip()
    if not raw.startswith("https://"):
        return ""
    if not is_concrete_repo_identifier(raw):
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() != "https":
        return ""
    if (parsed.hostname or "").lower() not in _FORGE_HOSTS:
        return ""
    if should_stop is not None and should_stop():
        return ""
    try:
        completed = _run_git(
            ["git", "ls-remote", raw, "HEAD"],
            timeout=timeout,
            should_stop=should_stop,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    if completed is None or getattr(completed, "returncode", 1) != 0:
        return ""
    output = str(getattr(completed, "stdout", "") or "")
    lines = output.splitlines()
    if not lines:
        return ""
    first = lines[0].strip()
    if not first:
        return ""
    sha = first.split("\t", 1)[0].split()[0] if first.split("\t", 1)[0].split() else ""
    if _SHA_RE.fullmatch(sha):
        return sha.lower()
    return ""


@dataclass(frozen=True)
class PinResolution:
    """Outcome of resolving refs for all eligible source assets of a program."""

    refs: dict[str, str] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    complete: bool = False


class SourcePinResolver:
    """Deterministic, fail-closed source ref resolver with precedence and caching."""

    def __init__(
        self,
        *,
        pinned_refs: Mapping[str, str] | None = None,
        repo_cache_dir: Path | str | None = None,
        allow_remote: bool = True,
        timeout: float = 15.0,
        should_stop=None,
    ) -> None:
        self.pinned_refs: dict[str, str] = {}
        for raw_key, raw_value in (pinned_refs or {}).items():
            key = str(raw_key or "").strip().lower()
            value = str(raw_value or "").strip()
            if key and value:
                self.pinned_refs[key] = value
        self.repo_cache_dir = Path(repo_cache_dir) if repo_cache_dir is not None else None
        self.allow_remote = bool(allow_remote)
        self.timeout = float(timeout)
        self.should_stop = should_stop
        self._cache: dict[str, str] = {}

    def _stopping(self) -> bool:
        if self.should_stop is None:
            return False
        try:
            return bool(self.should_stop())
        except Exception:
            return False

    def _pin_lookup_keys(self, asset: Any) -> list[str]:
        identifier = _identifier_of(asset)
        keys: list[str] = []
        if identifier:
            keys.append(identifier.lower())
        try:
            raw_url = source_url_for_identifier(identifier).strip()
        except Exception:
            raw_url = ""
        if raw_url:
            keys.append(raw_url.lower())
        norm_url = normalized_source_url(asset)
        if norm_url:
            keys.append(norm_url.lower())
        origin = str(getattr(asset, "origin", "") or "").strip()
        if origin:
            keys.append(origin.lower())
        deduped: list[str] = []
        for key in keys:
            if key and key not in deduped:
                deduped.append(key)
        return deduped

    def resolve_asset(self, asset: Any) -> str:
        """Resolve one asset ref: explicit ref, pins, local cache, then remote HEAD."""
        direct = str(getattr(asset, "ref", "") or "").strip()
        if direct:
            return direct
        if self._stopping():
            return ""

        identifier = _identifier_of(asset)
        cache_key = identifier.lower() or str(getattr(asset, "asset_key", "") or "").strip()
        if cache_key and cache_key in self._cache:
            return self._cache[cache_key]

        resolved = ""
        for key in self._pin_lookup_keys(asset):
            pinned = self.pinned_refs.get(key, "")
            if pinned:
                resolved = pinned
                break

        if not resolved and not self._stopping():
            slug = concrete_repo_slug(identifier)
            if slug and self.repo_cache_dir is not None:
                resolved = local_repo_head(
                    self.repo_cache_dir,
                    slug,
                    timeout=self.timeout,
                    should_stop=self.should_stop,
                )

        if not resolved and self.allow_remote and not self._stopping():
            url = normalized_source_url(identifier)
            if url:
                resolved = remote_head_ref(
                    url,
                    timeout=self.timeout,
                    should_stop=self.should_stop,
                )

        if cache_key and resolved:
            self._cache[cache_key] = resolved
        return resolved

    def resolve_program(self, program: Any) -> PinResolution:
        """Resolve refs for every eligible source asset; fail closed if any are missing."""
        assets = eligible_source_assets(program)
        refs: dict[str, str] = {}
        missing: list[str] = []
        stopped = False

        for asset in assets:
            if self._stopping():
                stopped = True
                break
            identifier = _identifier_of(asset)
            ref = self.resolve_asset(asset)
            if not ref:
                missing.append(identifier or str(getattr(asset, "asset_key", "") or ""))
                continue

            try:
                raw_url = source_url_for_identifier(identifier).strip()
            except Exception:
                raw_url = ""
            norm_url = normalized_source_url(asset)
            keys: list[str] = []
            for candidate in (norm_url, raw_url, identifier):
                key = str(candidate or "").strip().lower()
                if key and key not in keys:
                    keys.append(key)
            for key in keys:
                refs[key] = ref

        complete = bool(assets) and not missing and not stopped
        return PinResolution(refs=refs, missing=missing, complete=complete)

    def pins_for_program(self, program: Any) -> PinResolution:
        """Convenience alias for :meth:`resolve_program`."""
        return self.resolve_program(program)
