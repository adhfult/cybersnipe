"""Unified CLI entry point for CyberSnipe."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.browser.engine import find_chromium_binary, find_lightpanda_binary
from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.config import (
    LoadedConfig,
    load_workspace_config,
    second_opinion_is_assigned,
    validate_configs,
)
from bounty_hunter.core.config_io import load_yaml_file
from bounty_hunter.core.diagnostics import INPUT_ERRORS, dispatch_policy
from bounty_hunter.core.env import load_workspace_env
from bounty_hunter.core.locking import LockContentionError, WorkspaceLock
from bounty_hunter.core.models import Role, TaskRecord, TaskStatus, utc_now
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox
from bounty_hunter.core.orchestrator import Orchestrator, TaskRunner, read_available_ram_mb
from bounty_hunter.core.policy import limits
from bounty_hunter.core.prompts import PromptComposer
from bounty_hunter.core.settings import default_repo_root
from bounty_hunter.core.state_machine import StateMachine, recover_dead_workers
from bounty_hunter.core.store import Store
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms import (
    BugcrowdAdapter,
    DirectVendorAdapter,
    HackenProofAdapter,
    HackerOneAdapter,
    HuntrAdapter,
    ImmunefiAdapter,
    IntigritiAdapter,
    ProgramRegistry,
    YesWeHackAdapter,
)
from bounty_hunter.roles import PipelineRunner
from bounty_hunter.roles.researcher import ResearcherRole
from bounty_hunter.roles.scout import ScoutRole
from bounty_hunter.sandboxes.bwrap import USR_MERGE_LINKS, SandboxPolicyError
from bounty_hunter.sandboxes.workspace import validate_case_id
from bounty_hunter.security import contracts, fix_guard, proxy_manager
from bounty_hunter.runtime import (
    _build_dispatcher,
    _build_registry,
    _build_task_runner,
    _locked_store,
)


def _default_workspace(workspace_arg: Optional[str] = None) -> Path:
    if workspace_arg:
        return Path(workspace_arg).expanduser().resolve()
    env_ws = os.environ.get("BOUNTY_WORKSPACE", "").strip()
    if env_ws:
        return Path(env_ws).expanduser().resolve()
    return (Path.home() / "bounty-workspace").resolve()


def _db_path(ws: Path) -> Path:
    return ws / "state" / "pipeline.db"


def _run_version_probe(cmd: Sequence[str], *, timeout: int = 5) -> tuple[bool, str]:
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    first = out[0] if out else f"exit={proc.returncode}"
    return proc.returncode == 0, first


def _bwrap_netns_smoke(bwrap_bin: str) -> tuple[bool, str]:
    argv = [bwrap_bin, "--unshare-all", "--unshare-net", "--ro-bind", "/usr", "/usr"]
    for link in USR_MERGE_LINKS:
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--", "/usr/bin/true"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, f"{bwrap_bin} (--unshare-all --unshare-net smoke ok)"
    err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
    return False, f"{bwrap_bin} smoke failed: {err}"


def _probe_llama_health(url: str, *, timeout: float = 3.0) -> tuple[bool, str]:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("https", "http") or not host:
        return False, f"invalid health URL scheme/host: {url!r}"
    if parsed.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        return False, f"refusing cleartext http:// for non-loopback host: {url!r}"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:200]
            return 200 <= resp.status < 300, f"HTTP {resp.status} ({body})"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)


def _discover_llama_health_url(
    explicit_url: Optional[str],
    *,
    workspace: Optional[Path] = None,
) -> Optional[str]:
    if explicit_url:
        return explicit_url.strip()
    env_url = os.environ.get("LLAMA_SERVER_URL", "").strip()
    if env_url:
        return env_url.rstrip("/") + ("/health" if not env_url.endswith("/health") else "")
    try:
        cfg = load_workspace_config(workspace or _default_workspace(), allow_example_fallback=False)
        for pcfg in (cfg.routing.get("providers") or {}).values():
            if isinstance(pcfg, Mapping) and pcfg.get("local") and pcfg.get("health_url"):
                return str(pcfg["health_url"])
    except Exception:  # noqa: BLE001
        pass
    return None


class _SetupError(Exception):
    """Expected, user-facing setup failure."""


_EXAMPLE_SECTIONS = ("pipeline", "routing", "platforms", "harnesses", "sandboxes")


def _setup_workspace(raw_workspace: Optional[str]) -> Path:
    raw = (raw_workspace or "").strip() or os.environ.get("BOUNTY_WORKSPACE", "").strip() or "~/bounty-workspace"
    expanded = Path(raw).expanduser()
    # abspath normalizes without resolving symlinks, so lstat can still see them.
    return Path(os.path.abspath(str(expanded)))


def _setup_dir_state(path: Path, label: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _SetupError(f"cannot inspect {label}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _SetupError(f"{label} must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise _SetupError(f"{label} must be a directory")
    return True


def _setup_destination_present(path: Path, rel: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _SetupError(f"cannot inspect destination: {rel}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise _SetupError(f"refusing non-regular destination: {rel}")
    return True


def _setup_example_roots() -> list[Path]:
    """Trusted roots that may hold config/*.example.yaml (never CWD or parents)."""
    roots: list[Path] = []
    for root in (default_repo_root(), Path(__file__).resolve().parents[1]):
        if root not in roots:
            roots.append(root)
    return roots


def _setup_example_dir() -> Path:
    searched: list[str] = []
    for root in _setup_example_roots():
        config = root / "config"
        searched.append(str(config))
        try:
            st = os.lstat(config)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise _SetupError("cannot inspect example configs") from exc
        if stat.S_ISLNK(st.st_mode):
            raise _SetupError("example config directory must not be a symlink")
        if stat.S_ISDIR(st.st_mode):
            return config
    raise _SetupError(
        "missing example configs; searched: "
        + ", ".join(searched)
        + " (run setup from the packaged app or a source checkout)"
    )


def _setup_read_regular_bytes(
    path: Path,
    label: str,
    limit: int = 2 * 1024 * 1024,
    *,
    kind: str = "example config",
) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise _SetupError(f"unreadable {kind}: {label}") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > limit:
            raise _SetupError(f"{kind} is not a regular file: {label}")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
    except _SetupError:
        raise
    except OSError as exc:
        raise _SetupError(f"unreadable {kind}: {label}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > limit:
        raise _SetupError(f"{kind} is too large: {label}")
    return data


def _setup_read_examples() -> dict[str, tuple[Path, bytes]]:
    config_dir = _setup_example_dir()
    examples: dict[str, tuple[Path, bytes]] = {}
    for name in _EXAMPLE_SECTIONS:
        src = config_dir / f"{name}.example.yaml"
        try:
            st = os.lstat(src)
        except OSError as exc:
            raise _SetupError(f"missing example config: {name}.example.yaml in {config_dir}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise _SetupError(f"example config is not a regular file: {name}.example.yaml")
        examples[name] = (src, _setup_read_regular_bytes(src, f"{name}.example.yaml"))
    return examples


def _setup_read_prompt_files() -> list[tuple[str, Path, bytes]]:
    """Read packaged config/prompts/** overlays without following symlinks."""
    config_dir = _setup_example_dir()
    root = config_dir / "prompts"
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise _SetupError("cannot inspect packaged prompts") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _SetupError("packaged prompts directory must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise _SetupError("packaged prompts path must be a directory")

    found: list[tuple[str, Path, bytes]] = []

    def walk(directory: Path, parts: tuple[str, ...]) -> None:
        try:
            names = sorted(os.listdir(directory))
        except OSError as exc:
            rel_dir = "/".join(("config", "prompts", *parts))
            raise _SetupError(f"cannot read packaged prompts directory: {rel_dir}") from exc
        for name in names:
            src = directory / name
            rel_parts = (*parts, name)
            rel = "/".join(("config", "prompts", *rel_parts))
            try:
                info = os.lstat(src)
            except OSError as exc:
                raise _SetupError(f"cannot inspect packaged prompt: {rel}") from exc
            if stat.S_ISLNK(info.st_mode):
                raise _SetupError(f"packaged prompt must not be a symlink: {rel}")
            if stat.S_ISDIR(info.st_mode):
                walk(src, rel_parts)
            elif stat.S_ISREG(info.st_mode):
                found.append((rel, src, _setup_read_regular_bytes(src, rel, kind="prompt overlay")))
            else:
                raise _SetupError(f"packaged prompt is not a regular file: {rel}")

    walk(root, ())
    found.sort(key=lambda item: item[0])
    return found


def _setup_prompt_dirs(ws: Path, rels: Sequence[str]) -> list[tuple[str, Path]]:
    """Return missing-checkable destination directories in parent-first order."""
    dirs: dict[str, Path] = {}
    for rel in rels:
        parent = Path(rel).parent
        while parent.as_posix() not in ("", ".", "config"):
            dirs[parent.as_posix()] = ws / parent
            parent = parent.parent
    return [(rel, dirs[rel]) for rel in sorted(dirs, key=lambda r: (len(Path(r).parts), r))]


def _setup_env_names(examples: Mapping[str, tuple[Path, bytes]]) -> list[str]:
    parsed: dict[str, Mapping[str, Any]] = {}
    for name in ("pipeline", "routing", "platforms"):
        src = examples[name][0]
        try:
            parsed[name] = load_yaml_file(src)
        except Exception as exc:  # noqa: BLE001
            raise _SetupError(f"invalid example config: {name}.example.yaml") from exc

    names: set[str] = set()

    def add(value: Any) -> None:
        if isinstance(value, str) and value.strip():
            names.add(value.strip())

    providers = parsed["routing"].get("providers") or {}
    if isinstance(providers, Mapping):
        for pcfg in providers.values():
            if isinstance(pcfg, Mapping):
                add(pcfg.get("api_key_env"))

    platforms = parsed["platforms"].get("platforms") or {}
    if isinstance(platforms, Mapping):
        for pcfg in platforms.values():
            if isinstance(pcfg, Mapping):
                add(pcfg.get("api_token_env"))
                add(pcfg.get("pat_env"))

    notifications = parsed["pipeline"].get("notifications") or {}
    if isinstance(notifications, Mapping):
        add(notifications.get("webhook_url_env"))
        add(notifications.get("webhook_token_env"))
    return sorted(names)


def _setup_env_template(names: Sequence[str]) -> bytes:
    lines = [
        "# CyberSnipe environment variables (template).",
        "# Copy to .env and keep it private (on POSIX: cp .env.example .env && chmod 600 .env;",
        "# on Windows restrict access to your user). The desktop app, direct CLI, and systemd",
        "# units load it; alternatively export these variables in your shell for direct CLI use.",
        "# Keep real values local only; never commit real credentials or put secrets in YAML.",
        "# Each line below is intentionally empty.",
        "",
    ]
    lines.extend(f"{name}=" for name in names)
    return ("\n".join(lines) + "\n").encode("utf-8")


def _setup_create_dir(path: Path, label: str, *, parents: bool = False) -> None:
    try:
        if parents:
            os.makedirs(str(path), mode=0o700, exist_ok=True)
        else:
            os.mkdir(str(path), 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise _SetupError(f"cannot create {label}") from exc
    if not _setup_dir_state(path, label):
        raise _SetupError(f"cannot create {label}")
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        if os.name == "posix":
            raise _SetupError(f"cannot secure {label} permissions") from exc


def _setup_write_new(path: Path, rel: str, data: bytes) -> bool:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        if _setup_destination_present(path, rel):
            return False
        raise _SetupError(f"cannot create destination: {rel}") from None
    except OSError as exc:
        raise _SetupError(f"cannot create destination: {rel}") from exc
    failed = False
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                if os.name == "posix":
                    raise
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
    except OSError as exc:
        failed = True
        raise _SetupError(f"cannot write destination: {rel}") from exc
    except BaseException:
        failed = True
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        if failed:
            try:
                os.unlink(path)
            except OSError:
                pass
    return True


def _setup_next_steps(ws: Path) -> list[str]:
    return [
        "Optional: add model providers and assign role models in config/routing.yaml or the desktop Setup page. Offline cases need no provider or key.",
        "Copy .env.example to .env only for integrations or provider keys you use; keep it private (on POSIX: chmod 600 .env; the systemd units load it) or export variables in your shell.",
        "Edit config/harnesses.yaml for external CLI harnesses.",
        "Edit config/sandboxes.yaml for sandboxes and the browser_lp profile.",
        f"Run: ./CyberSnipe doctor --workspace {ws} (or bounty-hunter doctor if installed on PATH).",
        f"Preview commands: ./CyberSnipe sync, status, board, prompt show (use --workspace {ws}).",
        "Autonomy stays off until explicitly enabled: dispatch_enabled=false, cron_paused=true, allow_active_testing_default=false.",
        "Public report submission is never autonomous; independent review and explicit owner approval are required.",
        "Browser automation is separate from the GUI Maintenance page; desktop builds bundle Lightpanda on Linux/macOS and Chromium Headless Shell on Windows; full Chromium is external.",
    ]


def _run_setup(args: argparse.Namespace) -> int:
    dry_run = bool(args.dry_run)
    try:
        ws = _setup_workspace(getattr(args, "workspace", None))
        examples = _setup_read_examples()
        prompt_files = _setup_read_prompt_files()
        env_names = _setup_env_names(examples)
        env_template = _setup_env_template(env_names)

        ws_exists = _setup_dir_state(ws, "workspace")
        config_dir = ws / "config"
        prompts_dir = ws / "prompts"
        config_exists = _setup_dir_state(config_dir, "workspace/config")
        prompts_exists = _setup_dir_state(prompts_dir, "workspace/prompts")

        planned_files: list[tuple[str, Path, bytes]] = []
        for name in _EXAMPLE_SECTIONS:
            rel = f"config/{name}.yaml"
            planned_files.append((rel, ws / rel, examples[name][1]))
        planned_files.append((".env.example", ws / ".env.example", env_template))
        for rel, _src, data in prompt_files:
            planned_files.append((rel, ws / rel, data))

        dirs_to_create: list[tuple[str, Path]] = []
        for rel_dir, dir_path in _setup_prompt_dirs(ws, [rel for rel, _src, _data in prompt_files]):
            if not _setup_dir_state(dir_path, f"workspace/{rel_dir}"):
                dirs_to_create.append((rel_dir, dir_path))

        skipped: list[str] = []
        to_create: list[tuple[str, Path, bytes]] = []
        for rel, dest, data in planned_files:
            if _setup_destination_present(dest, rel):
                skipped.append(rel)
            else:
                to_create.append((rel, dest, data))

        planned = [rel for rel, _dest, _data in to_create]
        created: list[str] = []

        if not dry_run:
            if not ws_exists:
                _setup_create_dir(ws, "workspace", parents=True)
            if not config_exists:
                _setup_create_dir(config_dir, "workspace/config")
            if not prompts_exists:
                _setup_create_dir(prompts_dir, "workspace/prompts")
            for rel_dir, dir_path in dirs_to_create:
                _setup_create_dir(dir_path, f"workspace/{rel_dir}")
            for rel, dest, data in to_create:
                if _setup_write_new(dest, rel, data):
                    created.append(rel)
                else:
                    skipped.append(rel)
    except _SetupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        message = "setup failed: workspace or config files could not be read or written"
        if args.json:
            print(json.dumps({"ok": False, "error": message}, indent=2))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 1

    safe_defaults = {
        "dispatch_enabled": False,
        "cron_paused": True,
        "allow_active_testing_default": False,
    }
    next_steps = _setup_next_steps(ws)
    payload = {
        "ok": True,
        "workspace": str(ws),
        "dry_run": dry_run,
        "created": created,
        "skipped": skipped,
        "planned": planned,
        "env_example": ".env.example",
        "safe_defaults": safe_defaults,
        "next_steps": next_steps,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Workspace: {ws}")
        if dry_run:
            print("Dry run: nothing was created or modified.")
        print("Created: " + (", ".join(created) if created else "none"))
        print("Skipped (existing files left unchanged): " + (", ".join(skipped) if skipped else "none"))
        if dry_run:
            print("Would create: " + (", ".join(planned) if planned else "none"))
        print("Existing files are never overwritten; skipped files were left unchanged.")
        print(
            "Safe defaults: dispatch_enabled=false, cron_paused=true, "
            "allow_active_testing_default=false (autonomy stays off until explicitly enabled)."
        )
        print("Next steps:")
        for step in next_steps:
            print(f"  - {step}")
    return 0


def _run_doctor(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    checks: list[dict[str, str]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "name": "python",
            "status": "ok" if py_ok else "fail",
            "detail": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        }
    )

    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin:
        ok, msg = _bwrap_netns_smoke(bwrap_bin)
        checks.append({"name": "bwrap", "status": "ok" if ok else "warn", "detail": msg})
    else:
        checks.append({"name": "bwrap", "status": "warn", "detail": "bwrap binary not found"})

    lp_bin = find_lightpanda_binary()
    if lp_bin:
        ok, ver = _run_version_probe([lp_bin, "version"])
        checks.append({"name": "lightpanda", "status": "ok" if ok else "warn", "detail": f"{lp_bin}: {ver}"})
    else:
        checks.append({"name": "lightpanda", "status": "warn", "detail": "lightpanda binary not found"})

    chromium_bin = find_chromium_binary()
    if chromium_bin:
        ok, ver = _run_version_probe([chromium_bin, "--version"])
        checks.append(
            {"name": "chromium", "status": "ok" if ok else "warn", "detail": f"{chromium_bin}: {ver}"}
        )
    else:
        checks.append({"name": "chromium", "status": "warn", "detail": "chromium/headless-shell binary not found"})

    ast_bin = shutil.which("ast-grep")
    sg_bin = shutil.which("sg")
    if ast_bin:
        ok, ver = _run_version_probe([ast_bin, "--version"])
        if ok and "ast-grep" in ver.lower():
            checks.append({"name": "ast-grep", "status": "ok", "detail": f"{ast_bin}: {ver}"})
        else:
            checks.append({"name": "ast-grep", "status": "warn", "detail": f"{ast_bin} unexpected version: {ver}"})
    elif sg_bin:
        checks.append(
            {
                "name": "ast-grep",
                "status": "warn",
                "detail": f"ast-grep not found; warning: {sg_bin} on Linux is shadow newgrp, NOT ast-grep (using Python fallback)",
            }
        )
    else:
        checks.append({"name": "ast-grep", "status": "warn", "detail": "ast-grep not found (using Python fallback)"})

    for name, bins, vflag in (
        ("rg", ("rg",), "--version"),
        ("gitleaks", ("gitleaks",), "version"),
        ("semgrep", ("semgrep",), "--version"),
        ("foundry", ("forge",), "--version"),
    ):
        found = next((shutil.which(b) for b in bins if shutil.which(b)), None)
        if found:
            ok, ver = _run_version_probe([found, vflag])
            checks.append({"name": name, "status": "ok" if ok else "warn", "detail": f"{found}: {ver}"})
        else:
            checks.append({"name": name, "status": "warn", "detail": f"{name} binary not found (optional)"})

    avail_ram = read_available_ram_mb()
    if avail_ram is not None:
        checks.append(
            {
                "name": "ram_budget",
                "status": "ok" if avail_ram >= 768 else "warn",
                "detail": f"{avail_ram} MiB available (768 MiB per worker floor)",
            }
        )
    else:
        checks.append({"name": "ram_budget", "status": "warn", "detail": "/proc/meminfo unreadable"})

    proxy_dir = ws / "state" / "researcher-proxies"
    ws_exists = ws.is_dir()
    perm_note = f"workspace={ws} ({'exists' if ws_exists else 'not initialized'})"
    perm_status = "ok"
    if proxy_dir.is_dir():
        if os.name == "posix":
            mode = stat.S_IMODE(os.lstat(proxy_dir).st_mode)
            if mode & 0o077:
                perm_status = "warn"
                perm_note += f"; proxy dir {proxy_dir} mode {oct(mode)} should be 0o700"
            else:
                perm_note += f"; proxy dir mode {oct(mode)} ok"
        else:
            perm_note += f"; proxy dir {proxy_dir} exists (POSIX mode bits not enforced on this platform)"
    checks.append({"name": "workspace_and_proxy", "status": perm_status, "detail": perm_note})

    llama_url = _discover_llama_health_url(args.llama_url, workspace=ws)
    if llama_url:
        ok, msg = _probe_llama_health(llama_url)
        checks.append({"name": "llama_cpp", "status": "ok" if ok else "warn", "detail": f"{llama_url}: {msg}"})

    for diag in validate_configs(ws):
        checks.append({"name": f"config:{diag.file}", "status": diag.level, "detail": diag.message})

    cli_bin = shutil.which("bounty-hunter") or (
        str(Path.home() / ".local" / "bin" / "bounty-hunter")
        if (Path.home() / ".local" / "bin" / "bounty-hunter").is_file()
        else None
    )
    if cli_bin:
        checks.append({"name": "cli_entrypoint", "status": "ok", "detail": cli_bin})
    else:
        checks.append(
            {
                "name": "cli_entrypoint",
                "status": "warn",
                "detail": (
                    "bounty-hunter not installed on PATH or ~/.local/bin (use the ./CyberSnipe launcher, "
                    "or run `pip install -e .` and `bounty-hunter setup` before enabling systemd)"
                ),
            }
        )

    composer = PromptComposer(workspace=ws)
    sample = composer.compose("researcher", family="deepseek", job_name=os.environ.get("BOUNTY_JOB_NAME") or "fix_bypass_miner")
    checks.append(
        {
            "name": "prompt_overlays",
            "status": "ok",
            "detail": f"{len(sample.layers)} layer(s) resolved for researcher/deepseek",
        }
    )

    has_fail = any(c["status"] == "fail" for c in checks)
    payload = {"ok": not has_fail, "workspace": str(ws), "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():4s}] {c['name']}: {c['detail']}")
    return 1 if has_fail else 0









def _run_sync(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    fdir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else None
    with _locked_store(ws, "sync") as store:
        if store is None:
            return 0
        reg = _build_registry(fixtures_dir=fdir, config=cfg)
        scout = ScoutRole(reg, store=store, job_name=getattr(args, "job", None), workspace=ws, config=cfg)
        snap_path = ws / "state" / "catalog_snapshot.json"
        summaries, diffs = asyncio.run(scout.sync_and_diff(snapshot_path=snap_path, limit=args.limit))

        # Persist verified or summary catalog rows & diffs into Store
        db_diff_keys: set[str] = set()
        for pid, adapter in reg.enabled_adapters().items():
            for summary in [s for s in summaries if s.platform == pid]:
                detail = adapter.fetch_program_detail(summary.handle, allow_mirror_fallback=False)
                up_diff = store.upsert_program(detail)
                if up_diff.added or up_diff.removed or up_diff.changed:
                    db_diff_keys.add(up_diff.program_key)

        if diffs:
            from bounty_hunter.core.store import _asset_to_dict, _iso

            with store.write_txn():
                for diff in diffs:
                    if diff.program_key in db_diff_keys:
                        continue
                    if store.get_program_row(diff.program_key) is None:
                        continue
                    store.conn.execute(
                        """
                        INSERT INTO scope_diffs (program_key, added_json, removed_json, changed_json, recorded_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            diff.program_key,
                            json.dumps([_asset_to_dict(a) for a in diff.added]),
                            json.dumps([_asset_to_dict(a) for a in diff.removed]),
                            json.dumps([_asset_to_dict(a) for a in diff.changed]),
                            _iso(diff.recorded_at) or "",
                        ),
                    )

        payload = {
            "programs_synced": len(summaries),
            "diffs_detected": len(diffs),
            "snapshot": str(snap_path),
            "platforms": sorted(reg.enabled_adapters().keys()),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Synced {len(summaries)} program(s) across {len(payload['platforms'])} platform(s); {len(diffs)} diff(s).")
        return 0


def _run_diff(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    with Store.preview(_db_path(ws)) as store:
        cutoff = (utc_now() - timedelta(hours=max(1, int(args.hours)))).isoformat()
        rows = store.conn.execute(
            "SELECT program_key, added_json, removed_json, changed_json, recorded_at "
            "FROM scope_diffs WHERE recorded_at >= ? ORDER BY id DESC",
            (cutoff,),
        ).fetchall() if store else []
        diffs = [
            {
                "program_key": r["program_key"],
                "added": json.loads(r["added_json"]),
                "removed": json.loads(r["removed_json"]),
                "changed": json.loads(r["changed_json"]),
                "recorded_at": r["recorded_at"],
            }
            for r in rows
        ]
    if args.json:
        print(json.dumps({"diffs": diffs, "count": len(diffs)}, indent=2))
    else:
        if not diffs:
            print("No scope diffs recorded in window.")
        for d in diffs:
            print(f"{d['recorded_at']} {d['program_key']}: +{len(d['added'])} ~{len(d['changed'])} -{len(d['removed'])}")
    return 0


def _queue_check(store, fsm):
    queued = store.list_tasks(status=TaskStatus.QUEUED)
    dispatchable: list[str] = []
    blocked: list[dict[str, str]] = []
    for task in queued:
        try:
            fsm.pre_dispatch_barrier(task.task_id)
            dispatchable.append(task.task_id)
        except Exception as exc:  # noqa: BLE001
            blocked.append({"task_id": task.task_id, "reason": str(exc)})

    return queued, dispatchable, blocked


def _preview(args, ws, cfg, gate):
    payload = {
        "dispatch_enabled": gate == "Enabled", "dispatch_gate": gate, "dry_run": True,
        "job": getattr(args, "job", None) or os.environ.get("BOUNTY_JOB_NAME") or None,
        "recovered_dead_workers": [], "alerts_delivered": 0, "alerts_failed": 0,
    }
    try:
        with Store.preview(_db_path(ws)) as view:
            queued, ready, blocked = _queue_check(view, StateMachine(view, scope_age=limits(cfg).scope)) if view else ([], [], [])
            payload.update(queued_total=len(queued), dispatchable=ready, blocked=blocked)
            if args.command == "run":
                payload["queued_tasks"] = [t.task_id for t in queued]
                payload["effective_concurrency"] = Orchestrator(
                    view, StateMachine(view, scope_age=limits(cfg).scope),
                    max_workers=args.max_workers if args.max_workers is not None else cfg.max_concurrent_workers,
                    min_free_ram_mb_per_worker=cfg.min_free_ram_mb_per_worker,
                ).effective_concurrency()
    except INPUT_ERRORS:
        payload = {"dry_run": True, "dispatch_enabled": False, "error": "preview_unavailable"}
        print(json.dumps(payload) if args.json else "[DRY-RUN] Cannot read a stable, current queue.")
        return 1
    print(json.dumps(payload, indent=2) if args.json else
          f"[DRY-RUN] dispatch gate={gate} queued={len(queued)} dispatchable={len(ready)}")
    return int(gate == "Blocked")


def _run_queue_command(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    try:
        cfg = load_workspace_config(ws)
        gate = dispatch_policy(cfg)["effective"]
    except Exception:
        # Parser errors may echo secrets from configuration files.
        error = {"dispatch_enabled": False, "error": "invalid_configuration"}
        print(json.dumps(error) if args.json else "Dispatch blocked. Check workspace configuration.")
        return 1
    if args.dry_run or gate != "Enabled":
        return _preview(args, ws, cfg, gate)
    return _run_tick(args, ws, cfg) if args.command == "tick" else _run_orchestrator(args, ws, cfg)


def _run_tick(args, ws, cfg) -> int:
    with _locked_store(ws, "tick") as store:
        if store is None:
            return 0
        fsm = StateMachine(store, scope_age=limits(cfg).scope)
        recovered = recover_dead_workers(store)
        queued, dispatchable, blocked = _queue_check(store, fsm)
        delivery = _build_dispatcher(ws, store, cfg).flush()
        payload = {
            "dispatch_enabled": True,
            "dry_run": False,
            "job": getattr(args, "job", None) or os.environ.get("BOUNTY_JOB_NAME", "") or None,
            "recovered_dead_workers": recovered,
            "queued_total": len(queued),
            "dispatchable": dispatchable,
            "blocked": blocked,
            "alerts_delivered": delivery.delivered,
            "alerts_failed": delivery.failed,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"[LIVE] queued={len(queued)} dispatchable={len(dispatchable)} recovered={len(recovered)}")
        return 0


def _run_orchestrator(args, ws, cfg) -> int:
    job_name = getattr(args, "job", None) or os.environ.get("BOUNTY_JOB_NAME", "").strip() or None
    max_workers = args.max_workers if args.max_workers is not None else cfg.max_concurrent_workers
    poll_interval = (
        float(args.poll_interval)
        if getattr(args, "poll_interval", None) is not None
        else cfg.poll_interval_seconds
    )

    with _locked_store(ws, "orchestrator") as store:
        if store is None:
            return 0
        fsm = StateMachine(store, scope_age=limits(cfg).scope)
        recovered = recover_dead_workers(store)
        dispatcher = _build_dispatcher(ws, store, cfg)
        runner = _build_task_runner(ws, store, fsm, cfg, job_name=job_name)
        orch = Orchestrator(
            store,
            fsm,
            runner=runner,
            max_workers=max_workers,
            min_free_ram_mb_per_worker=cfg.min_free_ram_mb_per_worker,
        )

        async def _execute_live() -> None:
            if args.once:
                try:
                    await orch.run_until_empty()
                finally:
                    dispatcher.flush()
                    proxy_manager.reap_stale_proxies(set(), workspace=ws)
                return

            stop_event = asyncio.Event()
            loop = asyncio.get_running_loop()
            installed_sigs: list[int] = []
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop_event.set)
                    installed_sigs.append(sig)
                except (NotImplementedError, RuntimeError):
                    pass
            try:
                await orch.run_forever(
                    poll_interval_seconds=poll_interval,
                    stop_event=stop_event,
                    on_cycle=dispatcher.flush,
                    on_shutdown=lambda: proxy_manager.reap_stale_proxies(set(), workspace=ws),
                )
            finally:
                for sig in installed_sigs:
                    try:
                        loop.remove_signal_handler(sig)
                    except (NotImplementedError, RuntimeError):
                        pass

        try:
            asyncio.run(_execute_live())
        except ExceptionGroup:
            print(json.dumps({"error": "orchestrator_failed"}) if args.json else
                  "Orchestration failed. Check the task state before resuming.")
            return 1
        payload = {
            "dispatch_enabled": True,
            "dry_run": False,
            "once": bool(args.once),
            "job": job_name,
            "recovered_dead_workers": recovered,
            "status": "drained" if args.once else "stopped",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("Orchestrator drained queued tasks." if args.once else "Orchestrator stopped cleanly.")
        return 0


def _run_campaign(args: argparse.Namespace) -> int:
    if bool(getattr(args, "enable", False)) and bool(getattr(args, "disable", False)):
        result = {
            "ok": False,
            "status": "error",
            "error": "--enable and --disable are mutually exclusive",
            "cycles": 0,
            "last_cycle": None,
        }
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print("ERROR: --enable and --disable are mutually exclusive", file=sys.stderr)
        return 1
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter import campaign as campaign_module

        campaign_kwargs = {
            "once": bool(getattr(args, "once", False)),
            "interval": getattr(args, "interval", None),
            "enable": bool(getattr(args, "enable", False)),
            "disable": bool(getattr(args, "disable", False)),
            "fixtures_dir": getattr(args, "fixtures_dir", None),
            "max_leads": getattr(args, "max_leads", None),
        }
        job_name = getattr(args, "job", None)
        if job_name:
            campaign_kwargs["job_name"] = job_name
        result = campaign_module.run_campaign(ws, **campaign_kwargs)
    except KeyboardInterrupt:
        result = {
            "ok": True,
            "status": "stopped",
            "cycles": 0,
            "last_cycle": None,
        }
    except Exception as exc:
        result = {
            "ok": False,
            "status": "error",
            "error": type(exc).__name__,
            "cycles": 0,
            "last_cycle": None,
        }
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        status = result.get("status", "error")
        if result.get("ok"):
            print(f"Campaign {status} (cycles={result.get('cycles', 0)}).")
        else:
            print(f"Campaign {status}: {result.get('error') or 'failed'}")
    return 0 if result.get("ok") else 1


def _sanitize_status_text(value: Any, *, limit: int = 200) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|authorization)\b\s*[:=]\s*\S+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _format_campaign_status(status: Mapping[str, Any]) -> str:
    payload: Mapping[str, Any] = status if isinstance(status, Mapping) else {}
    raw_runtime = payload.get("campaign")
    runtime: Mapping[str, Any] = raw_runtime if isinstance(raw_runtime, Mapping) else {}
    raw_findings = payload.get("findings")
    findings_count = len(raw_findings) if isinstance(raw_findings, (list, tuple)) else 0

    lines = [
        f"Workspace: {payload.get('workspace')} | Ready: {payload.get('ready')} | "
        f"Dispatch: {payload.get('dispatch_gate')} | Running: {runtime.get('running', False)} | "
        f"Tasks: {payload.get('tasks_total', 0)} | Findings: {findings_count}"
    ]

    def _field(key: str) -> Any:
        value = runtime.get(key)
        return payload.get(key) if value is None else value

    progress: list[str] = []
    cycle = _field("cycle")
    if cycle is not None:
        progress.append(f"Cycle: {_sanitize_status_text(cycle, limit=40)}")
    active_cycle = runtime.get("active_cycle")
    if active_cycle is not None:
        progress.append(f"Active cycle: {_sanitize_status_text(active_cycle, limit=40)}")
    active_phase = runtime.get("active_phase")
    if active_phase:
        progress.append(f"Active phase: {_sanitize_status_text(active_phase, limit=60)}")
    last_status = _field("last_status")
    if last_status:
        progress.append(f"Last status: {_sanitize_status_text(last_status, limit=80)}")
    last_error = _field("last_error")
    if last_error:
        progress.append(f"Last error: {_sanitize_status_text(last_error, limit=200)}")
    if progress:
        lines.append("Campaign: " + " | ".join(progress))

    last_cycle = _field("last_cycle")
    if isinstance(last_cycle, Mapping):
        count_fields = (
            ("status", "status"),
            ("cycle", "cycle"),
            ("programs_synced", "programs_synced"),
            ("diffs_detected", "diffs_detected"),
            ("leads_generated", "leads_generated"),
            ("leads_qualified", "leads_qualified"),
            ("leads_enqueued", "leads_enqueued"),
            ("leads_skipped", "leads_skipped"),
            ("tasks_queued", "tasks_queued"),
        )
        counts: list[str] = []
        for key, label in count_fields:
            value = last_cycle.get(key)
            if value is None or isinstance(value, (Mapping, list, tuple, set)):
                continue
            counts.append(f"{label}={_sanitize_status_text(value, limit=40)}")
        if counts:
            lines.append("Last cycle: " + " | ".join(counts))
        errors = last_cycle.get("errors")
        if isinstance(errors, (list, tuple)) and errors:
            bounded = [
                _sanitize_status_text(err, limit=160) or "unknown"
                for err in list(errors)[:3]
            ]
            if len(errors) > 3:
                bounded.append(f"+{len(errors) - 3} more")
            lines.append("Last cycle errors: " + "; ".join(bounded))
        rejected = last_cycle.get("rejected")
        if isinstance(rejected, (list, tuple)) and rejected:
            reason_counts: dict[str, int] = {}
            for entry in rejected:
                raw_reason: Any = entry
                if isinstance(entry, Mapping):
                    raw_reason = entry.get("reason") or entry.get("code")
                reason = _sanitize_status_text(raw_reason, limit=120) or "unknown"
                reason_counts[reason] = reason_counts.get(reason, 0) + 1
            top = sorted(reason_counts.items(), key=lambda item: (-item[1], item[0]))[:3]
            if top:
                rendered = "; ".join(f"{reason} (x{count})" for reason, count in top)
                if len(reason_counts) > len(top):
                    rendered += f"; +{len(reason_counts) - len(top)} more"
                lines.append("Rejected: " + rendered)
    return "\n".join(lines)


def _run_campaign_status(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    # Validate the database binding through the read-only preview path first so
    # malformed/legacy stores fail closed with the standard preview error.
    with Store.preview(_db_path(ws)):
        pass
    from bounty_hunter import campaign as campaign_module

    status = campaign_module.campaign_status(ws)
    if args.json:
        print(json.dumps(status, indent=2, default=str))
    else:
        print(_format_campaign_status(status))
    return 0


def _run_status(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    with Store.preview(_db_path(ws)) as store:
        tasks = store.list_tasks() if store else []
        by_status: dict[str, int] = {}
        for t in tasks:
            by_status[t.status.value] = by_status.get(t.status.value, 0) + 1
        prog_count, cash_count = store.conn.execute(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE cash_paying = 1) FROM programs"
        ).fetchone() if store else (0, 0)
        daily_spend = store.get_daily_spend() if store else 0.0
        payload = {
            "workspace": str(ws),
            "dispatch_enabled": dispatch_policy(load_workspace_config(ws))["effective"] == "Enabled",
            "tasks_total": len(tasks),
            "tasks_by_status": by_status,
            "programs_total": prog_count,
            "programs_cash_paying": cash_count,
            "daily_spend_usd": round(daily_spend, 4),
        }
    try:
        from bounty_hunter import campaign as campaign_module

        campaign_data = campaign_module.campaign_status(ws)
        runtime = campaign_data.get("campaign") if isinstance(campaign_data, Mapping) else None
        if isinstance(runtime, Mapping):
            for key in ("running", "cycle", "last_cycle", "last_status", "last_error"):
                campaign_data.setdefault(key, runtime.get(key))
        payload["campaign"] = campaign_data
    except Exception:
        payload["campaign"] = None
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"Workspace: {ws} | Dispatch: {'ON' if payload['dispatch_enabled'] else 'OFF'}\n"
            f"Tasks: {len(tasks)} {by_status}\n"
            f"Programs: {prog_count} ({cash_count} cash-paying) | Daily LLM spend: ${daily_spend:.4f}"
        )
    return 0


def _run_board(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    with Store.preview(_db_path(ws)) as store:
        status_filter = TaskStatus(args.status) if args.status else None
        tasks = store.list_tasks(case_id=args.case_id, status=status_filter) if store else []
        if args.role:
            tasks = [t for t in tasks if t.role.value == args.role.strip().lower()]
        if args.platform:
            plat = args.platform.strip().lower()
            filtered = []
            for t in tasks:
                case = store.get_case(t.case_id)
                if case and case.program_key.startswith(f"{plat}:"):
                    filtered.append(t)
            tasks = filtered
        edges = store.list_edges(args.case_id) if store else []
        rows = [
            {
                "task_id": t.task_id,
                "case_id": t.case_id,
                "role": t.role.value,
                "status": t.status.value,
                "assignee": t.assignee,
                "priority": t.priority,
                "ev_score": t.ev_score,
                "budget_tier": t.budget_tier.value,
                "idempotency_key": t.idempotency_key,
            }
            for t in tasks
        ]
    if args.json:
        print(json.dumps({"tasks": rows, "edges": edges}, indent=2))
    else:
        if not rows:
            print("Board has no matching tasks.")
        for r in rows:
            print(f"{r['task_id']} [{r['status']}] {r['role']} case={r['case_id']} prio={r['priority']} ev={r['ev_score']}")
    return 0


def _run_approve(args: argparse.Namespace) -> int:
    from bounty_hunter.security import disclosure
    ws = _default_workspace(args.workspace).resolve()
    try:
        case = ws / "cases" / validate_case_id(args.case_id.strip())
        finding = case / "findings" / validate_case_id(args.finding_id.strip())
        second_opinion_required = second_opinion_is_assigned(
            load_workspace_config(ws, allow_example_fallback=False)
        )
        with closing(Store(_db_path(ws))) as store:
            result = disclosure.approve(
                store, case, finding, args.accept, utc_now(),
                second_opinion_required=second_opinion_required,
            )
    except Exception:
        print(json.dumps({"error": "approval_denied"}) if args.json else
              "DENIED: verify the workspace, scope, independent review and material digest.")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    kind = args.kind
    case_dir = Path(args.case_dir).resolve() if args.case_dir else None
    finding_dir = Path(args.finding_dir).resolve() if args.finding_dir else None

    ok = False
    message = ""
    try:
        if kind == "scout":
            if case_dir is None:
                raise contracts.ContractDenied("--case-dir is required for scout verification")
            cid = args.case_id or case_dir.name
            ok, message = contracts.verify_handoff_or_explain(case_dir, cid)
        elif kind == "fix":
            if finding_dir is None:
                raise contracts.ContractDenied("--finding-dir is required for fix verification")
            ok, message = fix_guard.verify_or_explain(finding_dir)
        elif kind == "pipeline":
            if case_dir is None or finding_dir is None:
                raise contracts.ContractDenied("--case-dir and --finding-dir are required for pipeline verification")
            from bounty_hunter.core.policy import limits
            cfg = load_workspace_config(case_dir.parent.parent)
            fid = contracts.check_pipeline(case_dir, finding_dir, max_age=limits(cfg).scope)
            ok, message = True, f"pipeline packet valid: {fid}"
        elif kind == "submit":
            from bounty_hunter.security import disclosure
            if case_dir is None or finding_dir is None or args.case_id not in (None, case_dir.name):
                raise contracts.ContractDenied("exact case and finding required")
            workspace = case_dir.parent.parent
            second_opinion_required = second_opinion_is_assigned(
                load_workspace_config(workspace, allow_example_fallback=False)
            )
            with closing(Store(_db_path(workspace))) as store:
                disclosure.verify(
                    store, case_dir, finding_dir, utc_now(), author=args.author,
                    family=args.researcher_family,
                    second_opinion_required=second_opinion_required,
                )
            ok, message = True, "Current approval verified for manual review only"
    except Exception as exc:  # noqa: BLE001
        ok = False
        message = str(exc)

    if args.json:
        print(json.dumps({"ok": ok, "kind": kind, "message": message}, indent=2))
    else:
        print(("OK: " if ok else "DENIED: ") + message)
    return 0 if ok else 1


def _run_prompt(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    family = args.family
    model = args.model
    if (not family or not model) and cfg.routing:
        rcfg = (cfg.routing.get("roles") or {}).get(args.role)
        providers = cfg.routing.get("providers") or {}
        if isinstance(rcfg, Mapping):
            prov_name = str(rcfg.get("provider") or "")
            if not model and rcfg.get("model"):
                model = str(rcfg["model"])
            if not family:
                family = str(rcfg.get("family") or (providers.get(prov_name) or {}).get("family") or "") or None
    composer = PromptComposer(workspace=ws, config=cfg)
    composed = composer.compose(
        args.role,
        family=family,
        model=model,
        job_name=args.job,
        extra_files=tuple(args.extra_file or ()),
        inline_append=args.append or "",
    )
    if args.json:
        print(
            json.dumps(
                {
                    "role": args.role,
                    "family": family,
                    "model": model,
                    "job": args.job,
                    "layers": [{"kind": ly.kind, "source": ly.source} for ly in composed.layers],
                    "text": composed.text,
                },
                indent=2,
            )
        )
    else:
        print(f"Layers ({len(composed.layers)}):")
        for ly in composed.layers:
            print(f"  - [{ly.kind}] {ly.source}")
        print("\n" + composed.text)
    return 0


def _run_notify(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    store = Store(_db_path(ws))
    try:
        summary = _build_dispatcher(ws, store, cfg).flush()
        payload = {
            "delivered": summary.delivered,
            "failed": summary.failed,
            "requeued": summary.requeued,
            "alerts_log": summary.alerts_log,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Notifications flushed: delivered={summary.delivered} "
                f"failed={summary.failed} requeued={summary.requeued}"
            )
        return 0
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bounty-hunter",
        description="CyberSnipe for authorized bug bounty research and review",
    )
    parser.add_argument("--version", action="version", version="bounty-hunter 0.4.2")
    sub = parser.add_subparsers(dest="command")

    p_setup = sub.add_parser(
        "setup",
        help="Create a safe workspace with example configs and .env.example (never overwrites existing files)",
    )
    p_setup.add_argument("--workspace", help="Workspace root override")
    p_setup.add_argument("--dry-run", action="store_true")
    p_setup.add_argument("--json", action="store_true")

    p_doc = sub.add_parser("doctor", help="Check sandbox, toolchains, RAM budget, and optional llama.cpp health")
    p_doc.add_argument("--workspace", help="Workspace root override")
    p_doc.add_argument("--llama-url", help="Optional local llama.cpp /health URL")
    p_doc.add_argument("--json", action="store_true")

    p_sync = sub.add_parser("sync", help="Sync multi-platform program catalogs and compute diffs")
    p_sync.add_argument("--workspace", help="Workspace root override")
    p_sync.add_argument("--fixtures-dir", help="Offline fixtures directory")
    p_sync.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_sync.add_argument("--limit", type=int, default=50)
    p_sync.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Show Day-0 newly added/changed scopes")
    p_diff.add_argument("--workspace", help="Workspace root override")
    p_diff.add_argument("--hours", type=int, default=24)
    p_diff.add_argument("--json", action="store_true")

    p_tick = sub.add_parser("tick", help="Check the queue, reconcile dead workers and flush notifications")
    p_tick.add_argument("--workspace", help="Workspace root override")
    p_tick.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_tick.add_argument("--dry-run", action="store_true")
    p_tick.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="Run the async event-driven orchestrator loop")
    p_run.add_argument("--workspace", help="Workspace root override")
    p_run.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--max-workers", type=int, default=None)
    p_run.add_argument("--poll-interval", type=float, default=None)
    p_run.add_argument("--json", action="store_true")

    p_campaign = sub.add_parser("campaign", help="Run the autonomous fail-closed campaign (discovery, qualification, enqueue, drain)")
    p_campaign.add_argument("--workspace", help="Workspace root override")
    p_campaign.add_argument("--once", action="store_true", help="Run exactly one campaign cycle")
    p_campaign.add_argument("--enable", action="store_true", help="Explicitly enable dispatch before running")
    p_campaign.add_argument("--disable", action="store_true", help="Explicitly disable dispatch and stop")
    p_campaign.add_argument("--interval", type=float, default=None, help="Seconds between continuous cycles")
    p_campaign.add_argument("--fixtures-dir", help="Offline platform fixtures directory")
    p_campaign.add_argument("--max-leads", type=int, default=None, help="Cap leads enqueued per cycle")
    p_campaign.add_argument("--job", default=None, help="Job name used in role prompt context")
    p_campaign.add_argument("--json", action="store_true")

    p_campaign_status = sub.add_parser("campaign-status", help="Read-only campaign, config, provider, and findings status")
    p_campaign_status.add_argument("--workspace", help="Workspace root override")
    p_campaign_status.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="Show board, worker, cost ledger, and catalog summary")
    p_status.add_argument("--workspace", help="Workspace root override")
    p_status.add_argument("--json", action="store_true")

    p_board = sub.add_parser("board", help="List tasks and edges with filters")
    p_board.add_argument("--workspace", help="Workspace root override")
    p_board.add_argument("--status")
    p_board.add_argument("--role")
    p_board.add_argument("--platform")
    p_board.add_argument("--case-id")
    p_board.add_argument("--json", action="store_true")

    p_app = sub.add_parser("approve", help="Preview material or explicitly approve the reviewed digest")
    p_app.add_argument("--workspace", help="Workspace root override")
    p_app.add_argument("--case-id", required=True)
    p_app.add_argument("--finding-id", required=True)
    p_app.add_argument("--accept", help="Exact SHA-256 from the reviewed preview")
    p_app.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify scout handoff, fix packet, pipeline packet, or submit_gate")
    p_ver.add_argument("--kind", choices=("scout", "fix", "pipeline", "submit"), required=True)
    p_ver.add_argument("--case-dir")
    p_ver.add_argument("--case-id")
    p_ver.add_argument("--finding-dir")
    p_ver.add_argument("--author", default="bounty")
    p_ver.add_argument("--researcher-family")
    p_ver.add_argument("--json", action="store_true")

    p_prompt = sub.add_parser("prompt", help="Inspect composed per-role, per-model, and per-job prompts")
    p_prompt_sub = p_prompt.add_subparsers(dest="prompt_command")
    p_pshow = p_prompt_sub.add_parser("show", help="Preview the exact composed prompt for a role/model/job")
    p_pshow.add_argument("--role", required=True)
    p_pshow.add_argument("--family")
    p_pshow.add_argument("--model")
    p_pshow.add_argument("--job")
    p_pshow.add_argument("--extra-file", action="append", default=[])
    p_pshow.add_argument("--append", default="")
    p_pshow.add_argument("--workspace", help="Workspace root override")
    p_pshow.add_argument("--json", action="store_true")

    p_notify = sub.add_parser("notify", help="Deliver pending alerts from the receipt-acked outbox")
    p_notify_sub = p_notify.add_subparsers(dest="notify_command")
    p_nflush = p_notify_sub.add_parser("flush", help="Flush pending notifications to alerts.jsonl and optional webhook")
    p_nflush.add_argument("--workspace", help="Workspace root override")
    p_nflush.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command
    if cmd is None:
        parser.print_help()
        return 0
    if cmd == "setup":
        return _run_setup(args)
    env_ws = _default_workspace(getattr(args, "workspace", None))
    try:
        load_workspace_env(env_ws)
    except ValueError:
        if getattr(args, "json", False):
            print(json.dumps({"error": "invalid_env"}))
        else:
            print("Invalid workspace .env file. Refusing to continue.", file=sys.stderr)
        return 1
    if cmd == "doctor":
        return _run_doctor(args)
    if cmd == "sync":
        return _run_sync(args)
    if cmd == "campaign":
        return _run_campaign(args)
    readers = {
        "diff": _run_diff,
        "status": _run_status,
        "board": _run_board,
        "campaign-status": _run_campaign_status,
    }
    if cmd in readers:
        try:
            return readers[cmd](args)
        except INPUT_ERRORS:
            print(json.dumps({"error": "preview_unavailable"}) if args.json else
                  "Cannot read a stable, current database. Check the schema and workspace.")
            return 1
    if cmd in ("tick", "run"):
        return _run_queue_command(args)
    if cmd == "approve":
        return _run_approve(args)
    if cmd == "verify":
        return _run_verify(args)
    if cmd == "prompt":
        if getattr(args, "prompt_command", None) == "show":
            return _run_prompt(args)
        parser.parse_args(["prompt", "--help"])
    if cmd == "notify":
        if getattr(args, "notify_command", None) == "flush":
            return _run_notify(args)
        parser.parse_args(["notify", "--help"])
    parser.error(f"unknown command: {cmd}")


if __name__ == "__main__":
    raise SystemExit(main())
