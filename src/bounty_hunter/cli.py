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
from bounty_hunter.core.setup_presets import (
    PresetError,
    build_preset_plan,
    build_preset_routing_yaml,
    preset_ids,
)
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
    preset_requested = False
    preset_id: Optional[str] = None
    preset_applied = False
    preset_warnings: list[str] = []
    preset_model: Optional[str] = None
    preset_provider: Optional[str] = None
    preset_base_url: Optional[str] = None
    discovered_models: list[str] = []
    try:
        raw_preset = str(getattr(args, "preset", "") or "").strip()
        raw_model = getattr(args, "model", None)
        raw_base_url = getattr(args, "base_url", None)
        discover_local = bool(getattr(args, "discover_local", False))
        if not raw_preset and (raw_model or raw_base_url or discover_local):
            raise PresetError(
                "--model, --base-url, and --discover-local require --preset (choose one of: "
                + ", ".join(preset_ids())
                + ")"
            )

        ws = _setup_workspace(getattr(args, "workspace", None))
        examples = dict(_setup_read_examples())
        prompt_files = _setup_read_prompt_files()
        env_names = _setup_env_names(examples)

        ws_exists = _setup_dir_state(ws, "workspace")
        config_dir = ws / "config"
        prompts_dir = ws / "prompts"
        config_exists = _setup_dir_state(config_dir, "workspace/config")
        prompts_exists = _setup_dir_state(prompts_dir, "workspace/prompts")

        routing_rel = "config/routing.yaml"
        routing_present = _setup_destination_present(ws / routing_rel, routing_rel)
        preset_plan: Optional[dict[str, Any]] = None
        if raw_preset:
            preset_requested = True
            preset_plan = build_preset_plan(
                raw_preset,
                model=raw_model,
                base_url=raw_base_url,
                discover_local=discover_local,
            )
            preset_id = str(preset_plan["preset"])
            preset_model = str(preset_plan["model"])
            preset_provider = str(preset_plan["provider_name"])
            preset_base_url = str(preset_plan["base_url"])
            discovered_models = list(preset_plan.get("discovered_models") or [])
            if routing_present:
                preset_warnings = [
                    (
                        f"preset {preset_id!r} was not applied because config/routing.yaml already exists; "
                        "the existing routing file was left unchanged. Edit it directly or use the desktop "
                        "Setup page to change providers and role assignments."
                    )
                ]
            else:
                preset_applied = True
                routing_bytes = build_preset_routing_yaml(examples["routing"][1], preset_plan)
                examples["routing"] = (examples["routing"][0], routing_bytes)
                preset_key_env = str(preset_plan.get("api_key_env") or "").strip()
                if preset_key_env:
                    env_names = sorted({*env_names, preset_key_env})
                preset_warnings = list(preset_plan.get("warnings") or [])

        env_template = _setup_env_template(env_names)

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
    except (PresetError, _SetupError) as exc:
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
    next_steps = list(_setup_next_steps(ws))
    if preset_plan is not None and preset_applied:
        next_steps = list(preset_plan.get("next_steps") or []) + next_steps
    elif preset_plan is not None and not preset_applied:
        next_steps = [
            (
                "config/routing.yaml already exists and was preserved; edit it directly or use the desktop "
                "Setup page to change providers, models, and role assignments."
            )
        ] + next_steps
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
        "preset": preset_id if preset_requested else None,
        "preset_applied": bool(preset_applied),
        "preset_model": preset_model if preset_requested else None,
        "preset_provider": preset_provider if preset_requested else None,
        "preset_base_url": preset_base_url if preset_requested else None,
        "preset_warnings": preset_warnings,
        "discovered_models": discovered_models,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Workspace: {ws}")
        if preset_requested:
            if preset_applied and preset_plan is not None:
                print(
                    f"Preset: {preset_id} applied (provider {preset_provider}, model {preset_model}, "
                    f"base_url {preset_base_url})."
                )
            else:
                print(
                    f"Preset: {preset_id} not applied (config/routing.yaml already exists and was left unchanged)."
                )
            for warning in preset_warnings:
                print(f"Preset warning: {warning}")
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


def _doctor_remediation(name: str, status: str, detail: str) -> str:
    """Return a plain string next step for every doctor check."""
    if status == "ok":
        return "No action needed."
    if name == "python":
        return "Install Python 3.11 or newer and rerun ./CyberSnipe doctor."
    if name == "bwrap":
        return (
            "Install bubblewrap (for example `sudo apt install bubblewrap`) and verify "
            "`bwrap --ro-bind / / --unshare-net true`; on Ubuntu 24.04 add the AppArmor profile "
            "from docs/SETUP.md."
        )
    if name == "lightpanda":
        return (
            "Install the Lightpanda browser runtime on PATH or ~/.local/bin (or use the bundled "
            "desktop runtime) and rerun doctor."
        )
    if name == "chromium":
        return (
            "Install Chromium or Chrome Headless Shell on PATH (or use the bundled runtime on Windows) "
            "and rerun doctor."
        )
    if name == "ast-grep":
        return (
            "Install ast-grep (`npm install -g @ast-grep/cli` or your package manager) and ensure "
            "`ast-grep` (not Linux `sg`) is on PATH; the Python fallback remains available."
        )
    if name == "rg":
        return "Install ripgrep (`rg`) from your package manager for faster source scanning."
    if name == "gitleaks":
        return "Install gitleaks from your package manager or release page to enable optional secret scanning."
    if name == "semgrep":
        return "Install semgrep (`pipx install semgrep` or your package manager) for optional static scanning."
    if name == "foundry":
        return "Install Foundry (`forge`) from your package manager or foundryup for optional Solidity builds/tests."
    if name == "ram_budget":
        return (
            "Free memory or lower concurrency.max_concurrent_workers / "
            "concurrency.min_free_ram_mb_per_worker in config/pipeline.yaml, then rerun doctor."
        )
    if name == "workspace_and_proxy":
        if "should be 0o700" in detail:
            match = re.search(r"proxy dir (.*) mode 0o[0-7]+ should be 0o700", detail)
            target = match.group(1) if match else "the workspace proxy directory"
            return f"Restrict the private proxy directory: chmod 700 {target}"
        if "not initialized" in detail:
            return "Create or initialize the workspace with ./CyberSnipe setup --workspace <workspace>."
        return "Check workspace and state/researcher-proxies permissions, then rerun doctor."
    if name == "llama_cpp":
        return (
            "Start llama.cpp llama-server (or another local OpenAI-compatible server) with a healthy "
            "/health endpoint, or pass --llama-url <url>; no API key is required for local endpoints."
        )
    if name == "cli_entrypoint":
        return (
            "Use ./CyberSnipe directly, or run `pip install -e .` so `bounty-hunter` is available on "
            "PATH or ~/.local/bin before enabling systemd."
        )
    if name == "prompt_overlays":
        return (
            "Check config/prompts/ and workspace prompts/ for unreadable, missing, or symlinked overlay "
            "files, then rerun doctor."
        )
    if name.startswith("config:"):
        if "expects env var" in detail:
            match = re.search(r"expects env var ([A-Za-z_][A-Za-z0-9_]*)", detail)
            env_name = match.group(1) if match else "the named variable"
            return (
                f"Set {env_name} in the workspace .env (mode 0600) or export it in your shell; "
                ".env.example lists variable names only, never values."
            )
        if "failed to parse" in detail:
            return "Repair the malformed workspace configuration file, then rerun ./CyberSnipe doctor."
        return (
            "Review the reported workspace configuration, update config/*.yaml or the desktop Setup "
            "page, then rerun ./CyberSnipe doctor."
        )
    return "Review the check detail, resolve the issue, and rerun ./CyberSnipe doctor."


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

    for check in checks:
        check["remediation"] = _doctor_remediation(
            str(check["name"]),
            str(check["status"]),
            str(check.get("detail") or ""),
        )

    has_fail = any(c["status"] == "fail" for c in checks)
    payload = {"ok": not has_fail, "workspace": str(ws), "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():4s}] {c['name']}: {c['detail']}")
            if c["status"] in ("warn", "fail"):
                print(f"    -> fix: {c['remediation']}")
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
    details: dict[str, Any] = {}

    ok = False
    message = ""
    try:
        if kind == "scout":
            if case_dir is None:
                raise contracts.ContractDenied("--case-dir is required for scout verification")
            cid = args.case_id or case_dir.name
            ok, message = contracts.verify_handoff_or_explain(case_dir, cid)
        elif kind == "finding":
            if case_dir is None:
                raise contracts.ContractDenied("--case-dir is required for finding verification")
            if finding_dir is None:
                fid = getattr(args, "finding_id", None)
                if not fid or "/" in fid or "\\" in fid or ".." in fid:
                    raise contracts.ContractDenied("--finding-dir or safe --finding-id is required")
                finding_dir = (case_dir / "findings" / fid).resolve()
                try:
                    finding_dir.relative_to(case_dir)
                except ValueError:
                    raise contracts.ContractDenied("finding path escapes case directory") from None
            if finding_dir.is_symlink() or not finding_dir.is_dir():
                raise contracts.ContractDenied("finding directory is missing or unsafe")
            fpath = finding_dir / "finding.json"
            if fpath.is_symlink() or not fpath.is_file():
                raise contracts.ContractDenied("finding.json is missing or unsafe")
            raw_finding = json.loads(fpath.read_text(encoding="utf-8"))
            if not isinstance(raw_finding, dict):
                raise contracts.ContractDenied("finding.json must be a JSON object")
            from bounty_hunter.roles.finding_gate import evaluate_finding, resolve_evidence_paths

            try:
                ev_paths = resolve_evidence_paths(finding_dir, raw_finding)
            except ValueError:
                ev_paths = []
            gate = evaluate_finding(
                raw_finding,
                evidence_paths=ev_paths,
                finding_dir=finding_dir,
                strict=bool(getattr(args, "strict", False)),
            )
            details["gate"] = {
                "ok": gate.ok,
                "errors": list(gate.errors),
                "warnings": list(gate.warnings),
                "claimed_severity": gate.claimed_severity,
                "effective_severity": gate.effective_severity,
                "severity_cap": gate.severity_cap,
                "evidence_tier": gate.evidence_tier,
                "duplicate_ok": gate.duplicate_ok,
                "score": gate.score,
            }
            ok = bool(gate.ok)
            if ok:
                message = (
                    f"finding gate passed: score={gate.score} "
                    f"effective_severity={gate.effective_severity} evidence_tier={gate.evidence_tier}"
                )
            else:
                message = "finding gate failed: " + "; ".join(gate.errors)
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
        payload: dict[str, Any] = {"ok": ok, "kind": kind, "message": message}
        if details:
            payload.update(details)
        print(json.dumps(payload, indent=2))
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


def _run_inbox(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    try:
        from bounty_hunter.autonomy.operator_inbox import OperatorInbox

        inbox = OperatorInbox(ws)
        sub = getattr(args, "inbox_command", None)
        if sub == "list":
            items = inbox.list_items(status=getattr(args, "status", None))
            payload = {"items": [item.to_dict() for item in items]}
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                if not items:
                    print("Inbox empty.")
                for item in items:
                    print(f"{item.id} [{item.kind}/{item.status}] {item.title}")
            return 0
        if sub == "park":
            item = inbox.park(
                title=args.title,
                body=args.body or "",
                kind=args.kind,
                action_needed=args.action_needed or "",
                recommendation=args.recommendation or "",
                case_id=args.case_id or "",
                task_id=args.task_id or "",
            )
            if args.json:
                print(json.dumps(item.to_dict(), indent=2))
            else:
                print(f"Parked {item.id} ({item.status}) — operator action recorded, nothing executed.")
            return 0
        if sub == "resolve":
            item = inbox.resolve(
                args.item_id,
                args.decision,
                note=args.note or "",
                actor=args.actor,
            )
            if args.json:
                print(json.dumps(item.to_dict(), indent=2))
            else:
                print(f"Resolved {item.id}: {item.decision} (operator record only)")
            return 0
        if sub == "steer":
            message = inbox.add_steering(
                args.text,
                case_id=args.case_id or "",
                task_id=args.task_id or "",
                source=args.source,
            )
            if args.json:
                print(json.dumps(message.to_dict(), indent=2))
            else:
                print(f"Queued steering {message.id}")
            return 0
        if sub == "drain":
            messages = inbox.drain_steering(
                case_id=getattr(args, "case_id", None),
                task_id=getattr(args, "task_id", None),
            )
            payload = {"messages": [m.to_dict() for m in messages]}
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Drained {len(messages)} steering message(s).")
                for message in messages:
                    print(f"- {message.id}: {message.text}")
            return 0
        if sub == "summary":
            summary = inbox.summarize()
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                print(
                    f"Open: {summary['open']} | Resolved: {summary['resolved']} | "
                    f"Pending steering: {summary['pending_steering']}"
                )
            return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Inbox error: {exc}", file=sys.stderr)
        return 1
    return 1


def _telegram_extra_channels(ws: Path) -> list[Any]:
    """Build an adapter channel for Telegram when its env vars are configured."""
    env = os.environ
    configured = any(
        env.get(key)
        for key in (
            "CYBERSNIPE_TELEGRAM_BOT_TOKEN",
            "CYBERSNIPE_TELEGRAM_OWNER_CHAT_ID",
            "CYBERSNIPE_TELEGRAM_OWNER_CHAT_IDS",
        )
    )
    if not configured:
        return []
    from bounty_hunter.autonomy.operator_channels import TelegramTransport
    from bounty_hunter.autonomy.telegram import TelegramConfig, TelegramSteeringBridge

    cfg = TelegramConfig.from_env()
    bridge = TelegramSteeringBridge(ws, cfg)
    return [
        TelegramTransport(
            lambda text, _meta: {"ok": bridge.notify_text(text)},
            name="telegram",
        )
    ]


def _build_operator_hub(ws: Path):
    from bounty_hunter.autonomy.operator_channels import OperatorChannelHub

    return OperatorChannelHub.from_env(
        ws,
        extra_channels=_telegram_extra_channels(ws),
    )


def _run_channels(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    sub = getattr(args, "channels_command", None)
    try:
        from bounty_hunter.autonomy.operator_channels import (
            ChannelError,
            InboundWebhookServer,
        )

        if sub == "status":
            hub = _build_operator_hub(ws)
            payload = hub.describe()
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                channels = payload.get("channels") or []
                if not channels:
                    print("Operator channels: none configured (set CYBERSNIPE_OPERATOR_* env vars).")
                else:
                    print("Operator channels:")
                    for item in channels:
                        print(f"- {item.get('name')} ({item.get('kind')})")
                inbox = payload.get("inbox") or {}
                print(
                    f"Inbox open={inbox.get('open', 0)} resolved={inbox.get('resolved', 0)} "
                    f"pending_steering={inbox.get('pending_steering', 0)}"
                )
            return 0
        if sub == "notify":
            hub = _build_operator_hub(ws)
            result = hub.notify(
                args.text,
                kind=args.kind,
                dedupe_key=getattr(args, "dedupe_key", None),
            )
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(
                    f"Notified: sent={result.get('sent', 0)} failed={result.get('failed', 0)}"
                    + (f" error={result.get('error')}" if result.get("error") else "")
                )
            return 0 if result.get("ok") else 1
        if sub == "notify-parked":
            hub = _build_operator_hub(ws)
            result = hub.notify_parked_items(
                limit=int(getattr(args, "limit", 5) or 5),
                include_resolved=bool(getattr(args, "include_resolved", False)),
            )
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(
                    f"Notified parked items: notified={result.get('notified', 0)} "
                    f"sent={result.get('sent', 0)} failed={result.get('failed', 0)}"
                )
            return 0 if result.get("ok", True) else 1
        if sub == "serve":
            env_name = getattr(args, "secret_env", None) or "CYBERSNIPE_OPERATOR_INBOUND_SECRET"
            secret = os.environ.get(env_name, "")
            if not secret.strip():
                payload = {
                    "ok": False,
                    "error": "missing_secret",
                    "message": f"set {env_name} before starting the inbound webhook server",
                }
                if args.json:
                    print(json.dumps(payload, indent=2))
                else:
                    print(payload["message"], file=sys.stderr)
                return 1
            hub = _build_operator_hub(ws)
            server = InboundWebhookServer(
                ws,
                host=getattr(args, "host", "127.0.0.1") or "127.0.0.1",
                port=int(getattr(args, "port", 0) or 0),
                path=getattr(args, "path", "/steer") or "/steer",
                shared_secret=secret,
                hub=hub,
                actor=getattr(args, "actor", "webhook") or "webhook",
            )
            server.start()
            info = {"ok": True, "url": server.url, "loopback_only": True}
            if args.json:
                print(json.dumps(info, indent=2), flush=True)
            else:
                print(f"Inbound operator webhook listening on {server.url} (loopback only).", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.stop()
            return 0
    except ChannelError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": "channel_error", "message": str(exc)}))
        else:
            print(f"Channels error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Channels error: {exc}", file=sys.stderr)
        return 1
    return 1


def _run_telegram(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    sub = getattr(args, "telegram_command", None)
    try:
        from bounty_hunter.autonomy.telegram import (
            TelegramConfig,
            TelegramSteeringBridge,
        )

        if sub == "status":
            env = os.environ
            configured = any(
                env.get(key)
                for key in (
                    "CYBERSNIPE_TELEGRAM_BOT_TOKEN",
                    "CYBERSNIPE_TELEGRAM_OWNER_CHAT_ID",
                    "CYBERSNIPE_TELEGRAM_OWNER_CHAT_IDS",
                )
            )
            payload: dict[str, Any] = {"configured": configured}
            if configured:
                cfg = TelegramConfig.from_env()
                payload.update(
                    {
                        "api_base": cfg.api_base,
                        "owner_count": len(cfg.owner_chat_ids),
                        "timeout": cfg.timeout,
                    }
                )
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                if not configured:
                    print("Telegram: not configured (set CYBERSNIPE_TELEGRAM_* env vars).")
                else:
                    print(
                        f"Telegram: configured owners={payload.get('owner_count')} "
                        f"api_base={payload.get('api_base')}"
                    )
            return 0
        cfg = TelegramConfig.from_env()
        bridge = TelegramSteeringBridge(ws, cfg)
        if sub == "poll":
            result = bridge.poll_once(
                timeout=float(getattr(args, "timeout", 0) or 0),
                discard_backlog=bool(getattr(args, "discard_backlog", False)),
            )
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(
                    f"Telegram poll: ok={result.get('ok')} processed={result.get('processed', 0)} "
                    f"ignored={result.get('ignored', 0)} replies={result.get('replies', 0)} "
                    f"offset={result.get('offset', 0)}"
                )
            return 0 if result.get("ok") else 1
        if sub == "run":
            iterations = getattr(args, "iterations", None)
            if getattr(args, "once", False) and iterations is None:
                iterations = 1
            result = bridge.run(
                iterations=iterations,
                interval=float(getattr(args, "interval", 0) or 0),
                timeout=float(getattr(args, "timeout", 0) or 0),
            )
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(
                    f"Telegram relay stopped ({result.get('stopped')}): polls={result.get('polls', 0)} "
                    f"processed={result.get('processed', 0)} errors={result.get('errors', 0)}"
                )
            return 0 if result.get("ok") else 1
        if sub == "notify":
            ok = bridge.notify_text(args.text)
            result = {"ok": bool(ok), "redacted": True}
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print("Telegram notification sent." if ok else "Telegram notification failed.")
            return 0 if ok else 1
        if sub == "notify-parked":
            sent = bridge.notify_parked(limit=int(getattr(args, "limit", 5) or 5))
            result = {"ok": True, "sent": sent, "redacted": True}
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Telegram parked notifications sent: {sent}")
            return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Telegram error: {exc}", file=sys.stderr)
        return 1
    return 1


def _autonomy_payload(value: Any) -> Any:
    if value is None:
        return None
    if hasattr(value, "to_dict") and callable(value.to_dict):
        try:
            return value.to_dict()
        except Exception:  # noqa: BLE001
            pass
    from dataclasses import asdict, is_dataclass

    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, (list, tuple)):
        return [_autonomy_payload(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): _autonomy_payload(v) for k, v in value.items()}
    return value


def _run_skills(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy.skills import SkillCatalog

        roots: list[Path] = [ws / "skills"]
        try:
            from bounty_hunter.core.settings import default_repo_root

            repo_skills = Path(default_repo_root()) / "skills"
            if repo_skills.is_dir() and repo_skills not in roots:
                roots.append(repo_skills)
        except Exception:  # noqa: BLE001
            pass
        catalog = SkillCatalog(ws, roots=roots)
        sub = getattr(args, "skills_command", None)
        if sub == "list":
            entries = [dict(entry) for entry in catalog.list_skills()]
            if args.json:
                print(json.dumps({"skills": entries}, indent=2))
            else:
                if not entries:
                    print("No skills found.")
                for entry in entries:
                    print(f"{entry['name']}: {entry['description']}")
            return 0
        if sub == "show":
            doc = catalog.load(args.name)
            if args.json:
                print(
                    json.dumps(
                        {
                            "name": doc.name,
                            "description": doc.description,
                            "body": doc.body,
                            "untrusted": True,
                        },
                        indent=2,
                    )
                )
            else:
                print(catalog.render_prompt_block(args.name))
            return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Skills error: {exc}", file=sys.stderr)
        return 1
    return 1


def _run_rules(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    as_json = bool(getattr(args, "json", False))
    try:
        from bounty_hunter.autonomy.security_checks import (
            filter_rules,
            load_security_checks,
            render_rule_prompt_block,
            snapshot_rules,
            validate_snapshot,
        )

        explicit = getattr(args, "rules_dir", None)
        candidates: list[Path] = []
        if explicit:
            candidates.append(Path(explicit).expanduser())
        else:
            try:
                from bounty_hunter.core.settings import default_repo_root

                candidates.append(Path(default_repo_root()) / "rules" / "security-checks")
            except Exception:  # noqa: BLE001
                pass
            candidates.append(ws / "rules" / "security-checks")
        rules_dir = next((path for path in candidates if path.is_dir()), candidates[0])
        rules = load_security_checks(rules_dir)
        sub = getattr(args, "rules_command", None)
        if sub == "list":
            selected = filter_rules(
                rules,
                category=getattr(args, "category", None),
                search=getattr(args, "search", None),
            )
            entries = [rule.to_dict(include_body=False) for rule in selected]
            if as_json:
                print(
                    json.dumps(
                        {"rules": entries, "count": len(entries), "rules_dir": str(rules_dir)},
                        indent=2,
                    )
                )
            else:
                if not entries:
                    print("No security-check rules found.")
                for entry in entries:
                    print(
                        f"{entry['id']} [{entry['category']}] {entry['name']} "
                        f"({entry['version'][:12]})"
                    )
            return 0
        if sub == "show":
            raw_id = str(getattr(args, "rule_id", "") or "").strip()
            rule = next((item for item in rules if item.id == raw_id), None)
            if rule is None:
                raise ValueError(f"unknown security-check rule: {raw_id}")
            if as_json:
                print(json.dumps(rule.to_dict(include_body=True), indent=2))
            else:
                print(render_rule_prompt_block(rule))
            return 0
        if sub == "validate":
            snapshot = snapshot_rules(rules)
            errors = validate_snapshot(snapshot)
            payload = {
                "ok": not errors,
                "rules_dir": str(rules_dir),
                "count": len(rules),
                "snapshot_digest": snapshot["snapshot_digest"],
                "errors": errors,
            }
            if as_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Validated {len(rules)} rule(s); digest {snapshot['snapshot_digest']}")
                for error in errors:
                    print(f"  error: {error}")
            return 0 if not errors else 1
        if sub == "snapshot":
            selected = filter_rules(
                rules,
                category=getattr(args, "category", None),
                search=getattr(args, "search", None),
            )
            snapshot = snapshot_rules(selected)
            print(json.dumps(snapshot, indent=2))
            return 0
    except Exception as exc:  # noqa: BLE001
        if as_json:
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Rules error: {exc}", file=sys.stderr)
        return 1
    return 1


def _run_memory(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy.memory import WorkspaceMemory

        memory = WorkspaceMemory(ws)
        sub = getattr(args, "memory_command", None)
        if sub == "remember":
            entry = memory.remember(
                args.content,
                key=getattr(args, "key", None),
                tags=list(getattr(args, "tag", None) or []),
                source="operator",
            )
            payload = {
                "key": entry.key,
                "content": entry.content,
                "tags": list(entry.tags),
                "updated_at": entry.updated_at,
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Stored memory {entry.key}")
            return 0
        if sub == "recall":
            entries = memory.recall(args.query, limit=int(getattr(args, "limit", 5) or 5))
            payload = {
                "entries": [
                    {
                        "key": e.key,
                        "content": e.content,
                        "tags": list(e.tags),
                        "updated_at": e.updated_at,
                    }
                    for e in entries
                ]
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                if not entries:
                    print("No matching memory entries.")
                for entry in entries:
                    print(f"{entry.key}: {entry.content}")
            return 0
        if sub == "list":
            entries = memory.list_entries()
            payload = {
                "entries": [
                    {
                        "key": e.key,
                        "content": e.content,
                        "tags": list(e.tags),
                        "updated_at": e.updated_at,
                    }
                    for e in entries
                ]
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                if not entries:
                    print("Memory empty.")
                for entry in entries:
                    print(f"{entry.key}: {entry.content}")
            return 0
        if sub == "forget":
            removed = memory.forget(args.key)
            if args.json:
                print(json.dumps({"ok": True, "removed": bool(removed), "key": args.key}, indent=2))
            else:
                print(f"{'Removed' if removed else 'Not found'}: {args.key}")
            return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Memory error: {exc}", file=sys.stderr)
        return 1
    return 1


def _bounded_limit(value: Any, *, default: int = 5, upper: int = 50) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    if parsed < 1:
        return 1
    return min(parsed, upper)


def _fp_source_from_args(args: argparse.Namespace) -> Any:
    finding_path = getattr(args, "finding", None)
    text = getattr(args, "text", None)
    if finding_path:
        source = _field_trial_read_record(Path(finding_path).expanduser())
    elif text is not None:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("--text must be a non-empty string")
        source = text[:16000]
    else:
        raise ValueError("provide --finding <json> or --text <text>")
    if isinstance(source, Mapping):
        return source
    if isinstance(source, str):
        return source[:16000]
    raise ValueError("finding must be a JSON object or text")


def _run_fp(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    as_json = bool(getattr(args, "json", False))
    try:
        from bounty_hunter.discovery.fp_ledger import (
            FalsePositiveLedger,
            catalog,
            false_positive_scan,
            lookup_killed_false_positives,
            record_finding_false_positive,
        )

        sub = getattr(args, "fp_command", None)
        limit = _bounded_limit(getattr(args, "limit", 5))
        if sub == "catalog":
            payload: dict[str, Any] = {
                "ok": True,
                "catalog": [pattern.to_dict() for pattern in catalog()],
            }
        elif sub == "scan":
            source = _fp_source_from_args(args)
            matches = false_positive_scan(source, workspace=ws, limit=limit)
            payload = {"ok": True, "matches": matches, "count": len(matches)}
        elif sub == "record":
            if not getattr(args, "finding", None):
                raise ValueError("record requires --finding <json>")
            finding = _field_trial_read_record(Path(args.finding).expanduser())
            if not isinstance(finding, Mapping):
                raise ValueError("finding must be a JSON object")
            entry = record_finding_false_positive(
                FalsePositiveLedger(ws),
                finding,
                reason=str(getattr(args, "reason", "") or ""),
                category=str(getattr(args, "category", "") or ""),
            )
            payload = {"ok": True, "entry": entry.to_dict()}
        elif sub == "lookup":
            query = getattr(args, "query", None)
            if getattr(args, "finding", None):
                query = _field_trial_read_record(Path(args.finding).expanduser())
            if query is None:
                raise ValueError("lookup requires --query <text> or --finding <json>")
            matches = lookup_killed_false_positives(ws, query, limit=limit)
            payload = {"ok": True, "matches": matches, "count": len(matches)}
        elif sub == "list":
            entries = [
                entry.to_dict()
                for entry in FalsePositiveLedger(ws).list_entries()[:limit]
            ]
            payload = {"ok": True, "entries": entries, "count": len(entries)}
        else:
            raise ValueError("unknown fp subcommand")
        if as_json:
            print(json.dumps(_autonomy_payload(payload), indent=2, default=str))
        else:
            if sub == "catalog":
                for item in payload["catalog"]:
                    print(f"{item['id']}: {item['title']}")
            elif sub in {"scan", "lookup"}:
                matches = payload.get("matches", [])
                if not matches:
                    print("No matching false-positive patterns.")
                for match in matches:
                    print(
                        f"{match.get('kind', 'catalog')}:{match.get('id')} "
                        f"- {match.get('title', match.get('reason', ''))}"
                    )
            elif sub == "record":
                print(f"Recorded killed false positive: {payload['entry']['id']}")
            else:
                entries = payload.get("entries", [])
                if not entries:
                    print("False-positive ledger empty.")
                for entry in entries:
                    print(f"{entry['id']}: {entry['reason']}")
        return 0
    except Exception as exc:  # noqa: BLE001
        if as_json:
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"False-positive error: {exc}", file=sys.stderr)
        return 1


_RESPONSE_KEYS = frozenset(
    {
        "status",
        "headers",
        "body",
        "url",
        "method",
        "request_url",
        "request_headers",
        "request_body",
        "request_query",
        "request_inputs",
        "content_type",
        "approved_hosts",
        "owner_markers",
        "other_owner_markers",
        "public_markers",
        "sample_markers",
        "shared_markers",
        "guest_markers",
        "expected_owner_label",
        "expected_total",
        "authenticated",
        "extra_secrets",
        "max_body_bytes",
        "max_fields",
    }
)
_OAUTH_KEYS = frozenset(
    {
        "redirect_uri",
        "policy",
        "approved_origins",
        "approved_hosts",
        "approved_redirect_uris",
        "allow_localhost",
        "query",
        "duplicate_values",
    }
)
_MASS_ASSIGNMENT_KEYS = frozenset(
    {
        "field_name",
        "phase",
        "status_code",
        "response_body",
        "echoed",
        "accepted",
        "rejected",
        "state_before",
        "state_after",
        "cleanup",
    }
)


def _evaluate_payload(args: argparse.Namespace) -> dict[str, Any]:
    raw = getattr(args, "input", None)
    if raw:
        data = _field_trial_read_record(Path(raw).expanduser())
        if not isinstance(data, Mapping):
            raise ValueError("--input must be a JSON object")
        return dict(data)
    return {}


def _run_evaluate(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    try:
        sub = getattr(args, "evaluate_command", None)
        if sub == "response":
            from bounty_hunter.discovery import response_semantics

            payload = _evaluate_payload(args)
            unknown = set(payload) - _RESPONSE_KEYS
            if unknown:
                raise ValueError(f"unsupported response fields: {', '.join(sorted(unknown))}")
            if "status" not in payload:
                raise ValueError("response input requires status")
            result = response_semantics.classify_response(**payload)
        elif sub == "oauth-redirect":
            from bounty_hunter.discovery import oauth_redirects

            payload = _evaluate_payload(args)
            if getattr(args, "url", None):
                payload["redirect_uri"] = args.url
            unknown = set(payload) - _OAUTH_KEYS
            if unknown:
                raise ValueError(f"unsupported oauth-redirect fields: {', '.join(sorted(unknown))}")
            result = oauth_redirects.evaluate_redirect_uri(
                payload.pop("redirect_uri", ""),
                payload.pop("policy", None),
                **payload,
            )
        elif sub == "risky-surfaces":
            from bounty_hunter.discovery import risky_surfaces

            payload = _evaluate_payload(args)
            text = getattr(args, "text", None)
            if text is None:
                text = payload.pop("text", "")
            specs = payload.pop("specs", None)
            config = payload.pop("config", None)
            if payload:
                raise ValueError(
                    f"unsupported risky-surfaces fields: {', '.join(sorted(payload))}"
                )
            if specs is not None:
                surfaces = risky_surfaces.detect_surfaces(specs, text=str(text or ""))
            else:
                surfaces = risky_surfaces.detect_text_surfaces(str(text or ""))
            result: dict[str, Any] = {
                "surfaces": [surface.to_dict() for surface in surfaces],
                "count": len(surfaces),
            }
            if config is not None:
                forbidden = risky_surfaces.find_forbidden_actions(config)
                result["forbidden_actions"] = list(forbidden)
                result["blocked"] = bool(forbidden)
        elif sub == "mass-assignment":
            from bounty_hunter.discovery import mass_assignment

            payload = _evaluate_payload(args)
            unknown = set(payload) - _MASS_ASSIGNMENT_KEYS
            if unknown:
                raise ValueError(
                    f"unsupported mass-assignment fields: {', '.join(sorted(unknown))}"
                )
            if "field_name" not in payload:
                raise ValueError("mass-assignment input requires field_name")
            cleanup_raw = payload.get("cleanup")
            if isinstance(cleanup_raw, Mapping):
                payload["cleanup"] = mass_assignment.CleanupResult(
                    attempted=bool(cleanup_raw.get("attempted", False)),
                    ok=bool(cleanup_raw.get("ok", True)),
                    detail=str(cleanup_raw.get("detail", "") or ""),
                )
            result = mass_assignment.evaluate_variant(**payload).to_dict()
        elif sub == "tip-evidence":
            from bounty_hunter.discovery import fp_ledger

            finding_path = getattr(args, "input", None) or getattr(args, "finding", None)
            if not finding_path:
                raise ValueError("tip-evidence requires --input <finding.json>")
            finding = _field_trial_read_record(Path(finding_path).expanduser())
            if not isinstance(finding, Mapping):
                raise ValueError("finding must be a JSON object")
            tip, errors = fp_ledger.extract_tip_evidence(finding)
            gate_errors = fp_ledger.tip_evidence_gate_errors(tip, finding=finding)
            result = {
                "tip_evidence": tip,
                "errors": list(errors),
                "gate_errors": list(gate_errors),
                "ok": not errors and not gate_errors,
            }
        elif sub == "signals":
            from bounty_hunter.discovery import response_signals

            payload = _evaluate_payload(args)
            unknown = set(payload) - {"text", "args_text", "result_text", "playbooks"}
            if unknown:
                raise ValueError(
                    f"unsupported signals fields: {', '.join(sorted(unknown))}"
                )
            text = getattr(args, "text", None)
            if text is None:
                text = payload.get("text", "")
            args_text = getattr(args, "args", None)
            if args_text is None:
                args_text = payload.get("args_text", "")
            result_text = getattr(args, "result", None)
            if result_text is None:
                result_text = payload.get("result_text", "")
            result = response_signals.evaluate_signals(
                str(text or ""),
                args_text=str(args_text or ""),
                result_text=str(result_text or ""),
                playbooks=payload.get("playbooks"),
            )
        elif sub == "cvss":
            from bounty_hunter.security import cvss

            payload = _evaluate_payload(args)
            if getattr(args, "vector", None):
                payload["vector"] = args.vector
            unknown = set(payload) - {
                "vector",
                "metrics",
                "capabilities",
                "max_score",
                "dubious",
            }
            if unknown:
                raise ValueError(f"unsupported cvss fields: {', '.join(sorted(unknown))}")
            result = cvss.evaluate_cvss(**payload)
        else:
            raise ValueError("unknown evaluate subcommand")
        if as_json:
            print(json.dumps(_autonomy_payload(result), indent=2, default=str))
        else:
            print(json.dumps(_autonomy_payload(result), indent=2, default=str))
        return 0
    except Exception as exc:  # noqa: BLE001
        if as_json:
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Evaluate error: {exc}", file=sys.stderr)
        return 1


def _run_schedule(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy.scheduling import HuntScheduler

        scheduler = HuntScheduler(ws)
        sub = getattr(args, "schedule_command", None)
        if sub == "add":
            metadata = None
            if getattr(args, "metadata", None):
                metadata = json.loads(args.metadata)
                if not isinstance(metadata, dict):
                    raise ValueError("--metadata must be a JSON object")
            schedule = scheduler.add_schedule(
                args.goal,
                args.interval,
                enabled=False,
                paused=True,
                schedule_id=getattr(args, "id", None) or None,
                metadata=metadata,
            )
            payload = schedule.to_dict()
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Added schedule {schedule.id} (disabled, paused): {schedule.goal}")
            return 0
        if sub == "list":
            schedules = [item.to_dict() for item in scheduler.list_schedules()]
            if args.json:
                print(json.dumps({"schedules": schedules}, indent=2))
            else:
                if not schedules:
                    print("No schedules.")
                for item in schedules:
                    state = "enabled" if item["enabled"] and not item["paused"] else (
                        "paused" if item["paused"] else "disabled"
                    )
                    print(f"{item['id']} [{state}] every {item['interval_seconds']}s: {item['goal']}")
            return 0
        if sub == "show":
            schedule = scheduler.get_schedule(args.id)
            if schedule is None:
                raise KeyError(f"schedule not found: {args.id}")
            payload = schedule.to_dict()
            print(json.dumps(payload, indent=2) if args.json else json.dumps(payload, indent=2))
            return 0
        if sub in ("enable", "disable"):
            schedule = scheduler.set_enabled(args.id, sub == "enable")
            if args.json:
                print(json.dumps(schedule.to_dict(), indent=2))
            else:
                print(f"Schedule {schedule.id} enabled={schedule.enabled}")
            return 0
        if sub == "pause":
            schedule = scheduler.set_paused(args.id, True)
            if args.json:
                print(json.dumps(schedule.to_dict(), indent=2))
            else:
                print(f"Schedule {schedule.id} paused")
            return 0
        if sub == "resume":
            schedule = scheduler.set_paused(args.id, False, enabled=True)
            if args.json:
                print(json.dumps(schedule.to_dict(), indent=2))
            else:
                print(f"Schedule {schedule.id} enabled and unpaused")
            return 0
        if sub == "remove":
            removed = scheduler.remove(args.id)
            if args.json:
                print(json.dumps({"ok": True, "removed": bool(removed), "id": args.id}, indent=2))
            else:
                print(f"{'Removed' if removed else 'Not found'}: {args.id}")
            return 0
        if sub == "due":
            now = getattr(args, "now", None) or None
            due = [item.to_dict() for item in scheduler.due(now=now)]
            if args.json:
                print(json.dumps({"due": due}, indent=2))
            else:
                if not due:
                    print("No due schedules.")
                for item in due:
                    print(f"{item['id']}: {item['goal']}")
            return 0
        if sub == "run-due":
            from bounty_hunter.autonomy.hunt_runtime import format_goal_outcome, run_hunt

            results: list[dict[str, Any]] = []

            def _runner(schedule: Any) -> Any:
                max_iter = getattr(args, "max_iterations", None) or 1
                outcome = run_hunt(
                    ws,
                    schedule.goal,
                    max_iterations=max_iter,
                    fixtures_dir=getattr(args, "fixtures_dir", None),
                )
                return outcome

            current = getattr(args, "now", None) or None
            due_items = scheduler.due(now=current)
            for item in due_items:
                outcome = _runner(item)
                updated = scheduler.mark_run(item.id, now=current)
                results.append(
                    {
                        "schedule_id": item.id,
                        "next_run_at": updated.next_run_at,
                        "status": str(getattr(outcome, "status", "")),
                        "summary": format_goal_outcome(outcome),
                    }
                )
            if args.json:
                print(
                    json.dumps(
                        {"executed": len(results), "results": results},
                        indent=2,
                        default=str,
                    )
                )
            else:
                print(f"Executed {len(results)} due schedule(s).")
                for item in results:
                    print(f"- {item['schedule_id']}: {item['status']}")
            return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Schedule error: {exc}", file=sys.stderr)
        return 1
    return 1


def _run_live(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    cmd = getattr(args, "command", "")
    try:
        from bounty_hunter.autonomy import live_ops

        if cmd == "live-status":
            payload = live_ops.live_status(ws)
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                pre = payload.get("preflight") or {}
                print(
                    f"Live hunting: {'ENABLED' if payload.get('enabled') else 'disabled'} "
                    f"(dispatch_gate={payload.get('dispatch_gate')})"
                )
                print(
                    f"Preflight ready={pre.get('ready')} blockers={pre.get('blockers')} "
                    f"warnings={pre.get('warnings')}"
                )
                if payload.get("last_action"):
                    print(f"Last action: {payload.get('last_action')} at {payload.get('last_action_at')}")
            return 0 if payload.get("ok", True) else 1
        if cmd == "live-off":
            payload = live_ops.disable_live_hunting(ws, now=getattr(args, "now", None))
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                print(
                    "Live hunting disabled; safe defaults restored."
                    if payload.get("ok")
                    else f"Live disable failed: {payload.get('error')}"
                )
            return 0 if payload.get("ok") else 1
        if cmd == "live-preflight":
            report = live_ops.live_preflight(
                ws,
                now=getattr(args, "now", None),
                scope_path=getattr(args, "scope_path", None),
                grant_path=getattr(args, "grant_path", None),
            )
            if args.json:
                print(json.dumps(report.to_dict(), indent=2, default=str))
            else:
                print(live_ops.format_preflight(report))
            return 0 if report.ready else 1
        if cmd == "live-guide":
            guide = live_ops.readiness_guide(
                ws,
                now=getattr(args, "now", None),
                scope_path=getattr(args, "scope_path", None),
                grant_path=getattr(args, "grant_path", None),
                active_testing=bool(getattr(args, "active_testing", False)),
            )
            if args.json:
                print(json.dumps(guide, indent=2, default=str))
            else:
                print(
                    live_ops.format_readiness_guide(
                        ws,
                        now=getattr(args, "now", None),
                        scope_path=getattr(args, "scope_path", None),
                        grant_path=getattr(args, "grant_path", None),
                        active_testing=bool(getattr(args, "active_testing", False)),
                    )
                )
            return 0 if guide.get("ready") else 1
        if cmd == "go-live":
            payload = live_ops.enable_live_hunting(
                ws,
                acknowledge_authorized_scope=bool(
                    getattr(args, "acknowledge_authorized_scope", False)
                ),
                allow_active_testing=bool(getattr(args, "active_testing", False)),
                unpause_cron=bool(getattr(args, "unpause_cron", False)),
                now=getattr(args, "now", None),
                scope_path=getattr(args, "scope_path", None),
                grant_path=getattr(args, "grant_path", None),
                create_persistent_approval=bool(
                    getattr(args, "create_persistent_approval", False)
                ),
            )
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                if payload.get("ok"):
                    print(
                        f"Live hunting enabled (dispatch={payload.get('dispatch_enabled')} "
                        f"active_testing={payload.get('allow_active_testing_default')} "
                        f"cron_paused={payload.get('cron_paused')})."
                    )
                    if payload.get("unpause_cron_requested"):
                        print("Cron jobs were explicitly unpaused as requested.")
                    if payload.get("persistent_approval_created"):
                        print(
                            "Persistent blanket approval created at "
                            f"{payload.get('persistent_approval_path')}."
                        )
                else:
                    print(f"Live enable blocked: {payload.get('error')}", file=sys.stderr)
                    pre = payload.get("preflight") or {}
                    for blocker in pre.get("blockers") or []:
                        print(f"- {blocker}", file=sys.stderr)
            return 0 if payload.get("ok") else 1
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Live command error: {exc}", file=sys.stderr)
        return 1
    return 1


def _tui_history_provider(ws: Path, model: Any) -> dict[str, Any]:
    """Adapter over autonomy.context history windows for the live TUI."""
    from bounty_hunter.autonomy import context as ctx

    def _resolve_task_id(task_id: Any = None) -> str:
        candidate = str(task_id or getattr(model, "task", "") or "").strip()
        if candidate:
            try:
                return ctx.validate_task_id(candidate)
            except Exception:
                pass
        try:
            windows_dir = ws / "state" / "autonomy" / "windows"
            if windows_dir.is_dir() and not windows_dir.is_symlink():
                candidates = []
                for item in windows_dir.iterdir():
                    if item.suffix != ".json" or item.is_symlink() or not item.is_file():
                        continue
                    try:
                        valid = ctx.validate_task_id(item.stem)
                    except Exception:
                        continue
                    candidates.append((item.stat().st_mtime_ns, valid))
                if candidates:
                    candidates.sort(reverse=True)
                    return candidates[0][1]
        except Exception:
            pass
        return "default"

    def list_windows(workspace: Any, task_id: Any = None, **_kwargs: Any) -> Any:
        return ctx.list_history_windows(workspace, _resolve_task_id(task_id))

    def search(
        workspace: Any,
        query: str,
        *,
        task_id: Any = None,
        window_id: Any = None,
        limit: int = 20,
        **_kwargs: Any,
    ) -> Any:
        return ctx.search_history(
            workspace,
            _resolve_task_id(task_id),
            query,
            window_id=int(window_id) if window_id is not None else None,
            limit=int(limit or 20),
        )

    def read(
        workspace: Any,
        window_id: Any,
        item: Any = None,
        offset: int = 0,
        *,
        task_id: Any = None,
        **_kwargs: Any,
    ) -> Any:
        return ctx.read_history_item(
            workspace,
            _resolve_task_id(task_id),
            int(window_id),
            int(item or 0),
            offset=int(offset or 0),
        )

    return {"list": list_windows, "search": search, "read": read}


def _run_live_console(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy.tui import (
            LiveTuiModel,
            WorkspaceEventSource,
            run_live_tui,
        )

        model = LiveTuiModel(
            ws,
            livestream=bool(getattr(args, "livestream", False)),
        )
        model.history_provider = _tui_history_provider(ws, model)
        source = WorkspaceEventSource(ws)
        max_frames = getattr(args, "max_frames", None)
        if getattr(args, "once", False) and max_frames is None:
            max_frames = 1
        result_model = run_live_tui(
            model,
            source,
            max_frames=max_frames,
            poll_interval=float(getattr(args, "poll_interval", 0.05) or 0.0),
            width=int(getattr(args, "width", 100) or 100),
        )
        if args.json:
            payload = {
                "ok": True,
                "status": result_model.status,
                "iteration": result_model.iteration,
                "turn": result_model.turn,
                "findings_count": result_model.findings_count,
                "redaction_active": result_model.redaction_active,
            }
            print(json.dumps(payload, indent=2))
        return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Live TUI error: {exc}", file=sys.stderr)
        return 1


def _run_hunt(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy.hunt_runtime import format_goal_outcome, run_hunt

        if getattr(args, "livestream", False):
            os.environ["BOUNTY_REDACTED_LIVESTREAM"] = "1"
        max_iterations = getattr(args, "max_iterations", None)
        if getattr(args, "once", False) and max_iterations is None:
            max_iterations = 1
        kwargs: dict[str, Any] = {}
        if getattr(args, "fixtures_dir", None):
            kwargs["fixtures_dir"] = args.fixtures_dir

        if bool(getattr(args, "tui", False)):
            import threading

            from bounty_hunter.autonomy.tui import (
                LiveTuiModel,
                WorkspaceEventSource,
                run_live_tui,
            )

            outcome_holder: dict[str, Any] = {}
            done = threading.Event()

            def _worker() -> None:
                try:
                    outcome_holder["outcome"] = run_hunt(
                        ws, args.goal, max_iterations=max_iterations, **kwargs
                    )
                except BaseException as exc:  # noqa: BLE001
                    outcome_holder["error"] = exc
                finally:
                    done.set()

            class _HuntSource:
                def __init__(self, workspace: Path) -> None:
                    self._inner = WorkspaceEventSource(workspace)
                    self._done_polled = False
                    self.closed = False

                def poll(self) -> list[Any]:
                    events = self._inner.poll()
                    if done.is_set() and not self._done_polled:
                        self._done_polled = True
                        extra = self._inner.poll()
                        if extra:
                            events = list(events) + list(extra)
                        self.closed = True
                    return events

                def close(self) -> None:
                    self.closed = True
                    self._inner.close()

            model = LiveTuiModel(
                ws,
                livestream=bool(getattr(args, "livestream", False)),
            )
            model.history_provider = _tui_history_provider(ws, model)
            source = _HuntSource(ws)
            thread = threading.Thread(target=_worker, daemon=True)
            thread.start()
            try:
                run_live_tui(
                    model,
                    source,
                    poll_interval=float(getattr(args, "poll_interval", 0.05) or 0.05),
                )
            finally:
                thread.join()
            if "error" in outcome_holder:
                raise outcome_holder["error"]
            outcome = outcome_holder.get("outcome")
        else:
            outcome = run_hunt(ws, args.goal, max_iterations=max_iterations, **kwargs)
        status = str(getattr(outcome, "status", "") or "")
        if args.json:
            print(json.dumps(_autonomy_payload(outcome), indent=2, default=str))
        else:
            print(format_goal_outcome(outcome))
        return 0 if status not in ("error",) else 1
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Hunt error: {exc}", file=sys.stderr)
        return 1



def _run_redact(args: argparse.Namespace) -> int:
    try:
        from bounty_hunter.core.redaction import Redactor

        if getattr(args, "text", None) is not None:
            text = args.text
        elif getattr(args, "file", None):
            if args.file == "-":
                text = sys.stdin.read()
            else:
                path = Path(args.file)
                if path.is_symlink() or not path.is_file():
                    raise ValueError("input file must be a regular non-symlink file")
                text = path.read_text(encoding="utf-8", errors="replace")
        else:
            raise ValueError("provide --text or --file")
        extra_terms = list(getattr(args, "extra_term", None) or [])
        if bool(getattr(args, "present", False)):
            from bounty_hunter.core.livestream import LivestreamChannel

            channel = LivestreamChannel(
                extra_terms=extra_terms,
                active=True,
                strict=True,
            )
            rendered = channel.present(
                text,
                width=getattr(args, "width", None),
                height=getattr(args, "height", None),
                header=True,
            )
            if args.json:
                print(
                    json.dumps(
                        {
                            "redacted": rendered,
                            "livestream": True,
                            "active": True,
                            "sticky_locked": True,
                            "report": channel.report().to_dict(),
                        },
                        indent=2,
                    )
                )
            else:
                print(rendered)
            return 0
        redactor = Redactor(extra_terms=extra_terms, strict=bool(getattr(args, "strict", False)))
        redacted, report = redactor.redact_text_with_report(text)
        if args.json:
            print(json.dumps({"redacted": redacted, "report": report.to_dict()}, indent=2))
        else:
            print(redacted)
        return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Redact error: {exc}", file=sys.stderr)
        return 1


def _run_benchmark(args: argparse.Namespace) -> int:
    ws = _default_workspace(getattr(args, "workspace", None))
    try:
        from bounty_hunter.autonomy import benchmark as bench_module

        if bool(getattr(args, "methodology", False)):
            from bounty_hunter.autonomy import methodology_benchmark as method_module

            report = method_module.run_methodology_benchmark()
            payload = _autonomy_payload(report)
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                meta = report.get("metadata", {})
                print(
                    f"methodology benchmark: {report.get('passed_scenarios', 0)}/"
                    f"{report.get('scenario_count', 0)} scenarios passed"
                )
                print(f"evidence_kind: {meta.get('evidence_kind')}")
                print(
                    "live_target_validated: "
                    f"{str(bool(meta.get('live_target_validated'))).lower()}"
                )
                print(
                    f"detection_rate: {report.get('detection_rate', 0.0):.2f} "
                    f"false_positive_rate: {report.get('false_positive_rate', 0.0):.2f}"
                )
                for item in report.get("scenarios", []):
                    status = "pass" if item.get("passed") else "fail"
                    print(
                        f"  [{status}] {item.get('scenario_id')}: "
                        f"{item.get('tip_class')} - {item.get('description')}"
                    )
                print(str(meta.get("disclaimer", "")))
            return 0 if report.get("failed_scenarios", 0) == 0 else 1
        if bool(getattr(args, "scenarios", False)):
            report = bench_module.run_scenario_suite(
                ws,
                fixture_port=int(getattr(args, "fixture_port", 0) or 0),
                policy=str(getattr(args, "policy", "reference") or "reference"),
            )
            if args.json:
                print(json.dumps(_autonomy_payload(report), indent=2, default=str))
            else:
                print(bench_module.format_scenario_report(report))
            return 0 if report.get("ok", True) else 1
        report = bench_module.run_benchmark(
            ws,
            fixture_port=int(getattr(args, "fixture_port", 0) or 0),
        )
        payload = _autonomy_payload(report)
        if args.json:
            print(json.dumps(payload, indent=2, default=str))
        else:
            print(bench_module.format_report(report))
        return 0
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}))
        else:
            print(f"Benchmark error: {exc}", file=sys.stderr)
        return 1


def _field_trial_error(message: str, as_json: bool) -> int:
    if as_json:
        print(
            json.dumps(
                {"ok": False, "error": "invalid_field_trial", "message": message},
                indent=2,
            )
        )
    else:
        print(f"Field-trial error: {message}", file=sys.stderr)
    return 1


def _field_trial_write_new(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise ValueError("refusing to write output to a symlink")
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
        raise ValueError("refusing to overwrite existing output path") from None
    except FileNotFoundError:
        raise ValueError("output parent directory does not exist") from None
    except OSError:
        raise ValueError("cannot create output path") from None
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
    except OSError:
        failed = True
        raise ValueError("cannot write output path") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        if failed:
            try:
                os.unlink(str(path))
            except OSError:
                pass


def _field_trial_read_record(path: Path) -> Any:
    try:
        st = os.lstat(str(path))
    except OSError:
        raise ValueError("record path cannot be read") from None
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("record path must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("record path must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        raise ValueError("record path cannot be opened") from None
    chunks: list[bytes] = []
    total = 0
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("record path must be a regular file")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > 1048576:
                raise ValueError("record file is too large")
            chunks.append(chunk)
    except OSError:
        raise ValueError("record path cannot be read") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("record file must be UTF-8 JSON") from None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        raise ValueError("record file is not valid JSON") from None


def _run_field_trial(args: argparse.Namespace) -> int:
    from bounty_hunter.autonomy import field_trial as ft

    subcmd = getattr(args, "field_trial_command", None)
    as_json = bool(getattr(args, "json", False))
    try:
        if subcmd == "template":
            template = ft.trial_template()
            output = getattr(args, "output", None)
            if output:
                path = Path(output).expanduser()
                data = (json.dumps(template, indent=2) + "\n").encode("utf-8")
                _field_trial_write_new(path, data)
                if as_json:
                    print(
                        json.dumps(
                            {
                                "ok": True,
                                "path": str(path),
                                "schema_version": template["schema_version"],
                                "status": template["status"],
                                "live_target_validated": template[
                                    "live_target_validated"
                                ],
                            },
                            indent=2,
                        )
                    )
                else:
                    print(str(path))
                return 0
            print(json.dumps(template, indent=2))
            return 0
        if subcmd == "validate":
            path = Path(args.record).expanduser()
            data = _field_trial_read_record(path)
            summary = ft.validate_record(data)
            if as_json:
                print(json.dumps(summary, indent=2))
            else:
                print(ft.format_trial_summary(summary))
            return 0
        raise ValueError("unknown field-trial subcommand")
    except (ft.FieldTrialError, ValueError) as exc:
        return _field_trial_error(str(exc), as_json)
    except OSError:
        return _field_trial_error("field-trial operation failed", as_json)


def _run_remediation(args: argparse.Namespace) -> int:
    from bounty_hunter.security import remediation

    as_json = bool(getattr(args, "json", False))
    try:
        grant = remediation.load_grant_file(args.grant)
        workflow = remediation.RemediationWorkflow()
        outcome = workflow.run(
            args.finding,
            grant,
            apply=bool(getattr(args, "apply", False)),
            output_dir=getattr(args, "output", None),
        )
    except remediation.RemediationError as exc:
        if as_json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "stage": exc.stage,
                        "error": "remediation_denied",
                        "message": str(exc),
                    }
                )
            )
        else:
            print(f"remediation failed at {exc.stage}: {exc}", file=sys.stderr)
        return 1
    except OSError:
        if as_json:
            print(json.dumps({"ok": False, "error": "remediation_io_error"}))
        else:
            print("remediation failed: local I/O error", file=sys.stderr)
        return 1
    payload = {"ok": True, **outcome.to_dict()}
    if as_json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"finding: {outcome.finding_id}")
        print(f"commit: {outcome.commit_sha}")
        print(f"branch: {outcome.head_branch}")
        print(f"before/after: {outcome.before_exit_code}/{outcome.after_exit_code}")
        if outcome.pr_url:
            print(f"pr: {outcome.pr_url}")
        elif outcome.dry_run:
            print("mode: dry-run (no push or PR)")
    return 0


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
    p_setup.add_argument(
        "--preset",
        metavar="ID",
        help=(
            "Opt-in provider/role preset for a fresh workspace (never overwrites config/routing.yaml): "
            + ", ".join(preset_ids())
        ),
    )
    p_setup.add_argument(
        "--model",
        help="Provider model ID for --preset; omit only with --discover-local for a loopback endpoint",
    )
    p_setup.add_argument(
        "--base-url",
        help="Override preset base URL (required for --preset custom); --discover-local requires loopback",
    )
    p_setup.add_argument(
        "--discover-local",
        action="store_true",
        help=(
            "Discover a model from an explicitly requested loopback OpenAI-compatible endpoint "
            "(default http://127.0.0.1:8080/v1); writes nothing on failure"
        ),
    )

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

    p_ver = sub.add_parser("verify", help="Verify scout handoff, finding gate, fix packet, pipeline packet, or submit_gate")
    p_ver.add_argument("--kind", choices=("scout", "finding", "fix", "pipeline", "submit"), required=True)
    p_ver.add_argument("--case-dir")
    p_ver.add_argument("--case-id")
    p_ver.add_argument("--finding-dir")
    p_ver.add_argument("--finding-id")
    p_ver.add_argument("--strict", action="store_true", help="Treat finding-gate lint warnings as errors")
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

    p_inbox = sub.add_parser("inbox", help="Operator handoff queue and steering (never executes or approves submissions)")
    p_inbox_sub = p_inbox.add_subparsers(dest="inbox_command")

    p_ilist = p_inbox_sub.add_parser("list", help="List parked operator items")
    p_ilist.add_argument("--workspace", help="Workspace root override")
    p_ilist.add_argument("--status", choices=("open", "resolved"))
    p_ilist.add_argument("--json", action="store_true")

    p_ipark = p_inbox_sub.add_parser("park", help="Park an item for operator attention")
    p_ipark.add_argument("--workspace", help="Workspace root override")
    p_ipark.add_argument("--title", required=True)
    p_ipark.add_argument("--body", default="")
    p_ipark.add_argument("--kind", default="operator_action")
    p_ipark.add_argument("--action-needed", default="")
    p_ipark.add_argument("--recommendation", default="")
    p_ipark.add_argument("--case-id", default="")
    p_ipark.add_argument("--task-id", default="")
    p_ipark.add_argument("--json", action="store_true")

    p_iresolve = p_inbox_sub.add_parser("resolve", help="Record a single-use operator decision")
    p_iresolve.add_argument("--workspace", help="Workspace root override")
    p_iresolve.add_argument("item_id")
    p_iresolve.add_argument("--decision", required=True, choices=("approve", "deny", "steer", "ack"))
    p_iresolve.add_argument("--note", default="")
    p_iresolve.add_argument("--actor", default="owner")
    p_iresolve.add_argument("--json", action="store_true")

    p_isteer = p_inbox_sub.add_parser("steer", help="Queue one-time steering for a case/task")
    p_isteer.add_argument("--workspace", help="Workspace root override")
    p_isteer.add_argument("text")
    p_isteer.add_argument("--case-id", default="")
    p_isteer.add_argument("--task-id", default="")
    p_isteer.add_argument("--source", default="owner")
    p_isteer.add_argument("--json", action="store_true")

    p_idrain = p_inbox_sub.add_parser("drain", help="Claim pending steering messages once")
    p_idrain.add_argument("--workspace", help="Workspace root override")
    p_idrain.add_argument("--case-id")
    p_idrain.add_argument("--task-id")
    p_idrain.add_argument("--json", action="store_true")

    p_isummary = p_inbox_sub.add_parser("summary", help="Summarize inbox and steering counts")
    p_isummary.add_argument("--workspace", help="Workspace root override")
    p_isummary.add_argument("--json", action="store_true")

    p_channels = sub.add_parser(
        "channels",
        help="Multi-channel operator notifications and authenticated loopback webhook steering (never approvals)",
    )
    p_channels.add_argument("--workspace", help="Workspace root override")
    p_channels.add_argument("--json", action="store_true")
    p_channels_sub = p_channels.add_subparsers(dest="channels_command")

    def _channel_sub(name: str, help_text: str) -> argparse.ArgumentParser:
        subp = p_channels_sub.add_parser(name, help=help_text)
        subp.add_argument("--workspace", help="Workspace root override", default=argparse.SUPPRESS)
        subp.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        return subp

    _channel_sub("status", "Show configured channels and inbox summary")
    p_cnotify = _channel_sub("notify", "Send a redacted notification to all configured channels")
    p_cnotify.add_argument("text")
    p_cnotify.add_argument("--kind", default="info")
    p_cnotify.add_argument("--dedupe-key")
    p_cparked = _channel_sub("notify-parked", "Notify owners about new or changed parked items")
    p_cparked.add_argument("--limit", type=int, default=5)
    p_cparked.add_argument("--include-resolved", action="store_true")
    p_cserve = _channel_sub(
        "serve",
        "Run the loopback-only authenticated inbound steering webhook receiver",
    )
    p_cserve.add_argument("--host", default="127.0.0.1")
    p_cserve.add_argument("--port", type=int, default=8787)
    p_cserve.add_argument("--path", default="/steer")
    p_cserve.add_argument("--actor", default="webhook")
    p_cserve.add_argument(
        "--secret-env",
        default="CYBERSNIPE_OPERATOR_INBOUND_SECRET",
        help="Environment variable holding the inbound webhook shared secret",
    )

    p_telegram = sub.add_parser(
        "telegram",
        help="Telegram operator steering relay (strict redaction; never approvals/submission)",
    )
    p_telegram.add_argument("--workspace", help="Workspace root override")
    p_telegram.add_argument("--json", action="store_true")
    p_telegram_sub = p_telegram.add_subparsers(dest="telegram_command")

    def _telegram_sub(name: str, help_text: str) -> argparse.ArgumentParser:
        subp = p_telegram_sub.add_parser(name, help=help_text)
        subp.add_argument("--workspace", help="Workspace root override", default=argparse.SUPPRESS)
        subp.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        return subp

    _telegram_sub("status", "Show whether Telegram operator env vars are configured")
    p_tpoll = _telegram_sub("poll", "Poll Telegram once and queue owner steering")
    p_tpoll.add_argument("--timeout", type=float, default=0.0)
    p_tpoll.add_argument("--discard-backlog", action="store_true")
    p_trun = _telegram_sub("run", "Run the Telegram steering relay loop")
    p_trun.add_argument("--iterations", type=int)
    p_trun.add_argument("--once", action="store_true")
    p_trun.add_argument("--interval", type=float, default=5.0)
    p_trun.add_argument("--timeout", type=float, default=0.0)
    p_tnotify = _telegram_sub("notify", "Send a strict-redacted Telegram notification")
    p_tnotify.add_argument("text")
    p_tparked = _telegram_sub("notify-parked", "Notify owners about open parked items")
    p_tparked.add_argument("--limit", type=int, default=5)

    p_golive = sub.add_parser(
        "go-live",
        help="Explicitly enable live hunting after read-only preflight and scope acknowledgement",
    )
    p_golive.add_argument("--workspace", help="Workspace root override")
    p_golive.add_argument(
        "--acknowledge-authorized-scope",
        action="store_true",
        help="Confirm written authorization exists for every live target",
    )
    p_golive.add_argument("--active-testing", action="store_true")
    p_golive.add_argument("--unpause-cron", action="store_true")
    p_golive.add_argument(
        "--create-persistent-approval",
        action="store_true",
        help=(
            "When active testing has no grant, create the persistent, immediately "
            "revocable state/active-testing/BLANKET_APPROVAL.json as part of this "
            "explicit owner enable action"
        ),
    )
    p_golive.add_argument("--scope-path")
    p_golive.add_argument("--grant-path")
    p_golive.add_argument("--now")
    p_golive.add_argument("--json", action="store_true")

    p_livestatus = sub.add_parser(
        "live-status",
        help="Read-only live-hunting status and preflight summary",
    )
    p_livestatus.add_argument("--workspace", help="Workspace root override")
    p_livestatus.add_argument("--json", action="store_true")

    p_liveoff = sub.add_parser(
        "live-off",
        help="Revoke live hunting: restore safe defaults and remove the dispatch marker",
    )
    p_liveoff.add_argument("--workspace", help="Workspace root override")
    p_liveoff.add_argument("--now")
    p_liveoff.add_argument("--json", action="store_true")

    p_livepre = sub.add_parser(
        "live-preflight",
        help="Run the read-only, zero-network live-hunting preflight",
    )
    p_livepre.add_argument("--workspace", help="Workspace root override")
    p_livepre.add_argument("--scope-path")
    p_livepre.add_argument("--grant-path")
    p_livepre.add_argument("--now")
    p_livepre.add_argument("--json", action="store_true")

    p_liveguide = sub.add_parser(
        "live-guide",
        help="Show read-only, zero-network live-hunting readiness steps and required approval",
    )
    p_liveguide.add_argument("--workspace", help="Workspace root override")
    p_liveguide.add_argument("--scope-path")
    p_liveguide.add_argument("--grant-path")
    p_liveguide.add_argument(
        "--active-testing",
        action="store_true",
        help="Check readiness as if active testing were requested (requires owner-approved grant)",
    )
    p_liveguide.add_argument("--now")
    p_liveguide.add_argument("--json", action="store_true")

    p_skills = sub.add_parser("skills", help="List or show methodology skill runbooks (untrusted reference data)")
    p_skills_sub = p_skills.add_subparsers(dest="skills_command")
    p_slist = p_skills_sub.add_parser("list", help="List available skill runbooks")
    p_slist.add_argument("--workspace", help="Workspace root override")
    p_slist.add_argument("--json", action="store_true")
    p_sshow = p_skills_sub.add_parser("show", help="Show one skill runbook wrapped as untrusted reference data")
    p_sshow.add_argument("name")
    p_sshow.add_argument("--workspace", help="Workspace root override")
    p_sshow.add_argument("--json", action="store_true")

    p_rules = sub.add_parser(
        "rules", help="Inspect versioned markdown security-check rules (untrusted reference data)"
    )
    p_rules_sub = p_rules.add_subparsers(dest="rules_command")
    p_rlist = p_rules_sub.add_parser("list", help="List available security-check rules")
    p_rlist.add_argument("--rules-dir", help="Rules directory override")
    p_rlist.add_argument("--workspace", help="Workspace root override")
    p_rlist.add_argument("--category", help="Filter by category path prefix")
    p_rlist.add_argument("--search", help="Filter by case-insensitive keyword")
    p_rlist.add_argument("--json", action="store_true")
    p_rshow = p_rules_sub.add_parser("show", help="Show one rule wrapped as untrusted reference data")
    p_rshow.add_argument("rule_id")
    p_rshow.add_argument("--rules-dir", help="Rules directory override")
    p_rshow.add_argument("--workspace", help="Workspace root override")
    p_rshow.add_argument("--json", action="store_true")
    p_rvalidate = p_rules_sub.add_parser("validate", help="Validate the rule directory and print versions")
    p_rvalidate.add_argument("--rules-dir", help="Rules directory override")
    p_rvalidate.add_argument("--workspace", help="Workspace root override")
    p_rvalidate.add_argument("--json", action="store_true")
    p_rsnap = p_rules_sub.add_parser("snapshot", help="Print a frozen JSON-safe snapshot of selected rules")
    p_rsnap.add_argument("--rules-dir", help="Rules directory override")
    p_rsnap.add_argument("--workspace", help="Workspace root override")
    p_rsnap.add_argument("--category", help="Filter by category path prefix")
    p_rsnap.add_argument("--search", help="Filter by case-insensitive keyword")
    p_rsnap.add_argument("--json", action="store_true")

    p_memory = sub.add_parser("memory", help="Manage bounded, redacted workspace memory notes")
    p_memory_sub = p_memory.add_subparsers(dest="memory_command")
    p_mrem = p_memory_sub.add_parser("remember", help="Store a memory note")
    p_mrem.add_argument("content")
    p_mrem.add_argument("--key")
    p_mrem.add_argument("--tag", action="append", default=[])
    p_mrem.add_argument("--workspace", help="Workspace root override")
    p_mrem.add_argument("--json", action="store_true")
    p_mrec = p_memory_sub.add_parser("recall", help="Recall matching memory notes")
    p_mrec.add_argument("query")
    p_mrec.add_argument("--limit", type=int, default=5)
    p_mrec.add_argument("--workspace", help="Workspace root override")
    p_mrec.add_argument("--json", action="store_true")
    p_mlist = p_memory_sub.add_parser("list", help="List memory notes")
    p_mlist.add_argument("--workspace", help="Workspace root override")
    p_mlist.add_argument("--json", action="store_true")
    p_mforget = p_memory_sub.add_parser("forget", help="Remove a memory note by key")
    p_mforget.add_argument("key")
    p_mforget.add_argument("--workspace", help="Workspace root override")
    p_mforget.add_argument("--json", action="store_true")

    p_fp = sub.add_parser(
        "fp",
        help="Killed false-positive catalog and bounded redacted workspace ledger",
    )
    p_fp_sub = p_fp.add_subparsers(dest="fp_command")

    def _fp_sub(name: str, help_text: str) -> argparse.ArgumentParser:
        subp = p_fp_sub.add_parser(name, help=help_text)
        subp.add_argument("--workspace", help="Workspace root override")
        subp.add_argument("--json", action="store_true")
        return subp

    _fp_sub("catalog", "List the deterministic known false-positive catalog")
    p_fpscan = _fp_sub("scan", "Scan finding JSON or text for catalog and ledger matches")
    p_fpscan.add_argument("--finding", help="Finding JSON path")
    p_fpscan.add_argument("--text", help="Inline finding text to scan")
    p_fpscan.add_argument("--limit", type=int, default=5)
    p_fprecord = _fp_sub("record", "Record a killed false positive in the workspace ledger")
    p_fprecord.add_argument("--finding", required=True, help="Finding JSON path")
    p_fprecord.add_argument("--reason", default="")
    p_fprecord.add_argument("--category", default="")
    p_fplookup = _fp_sub("lookup", "Look up similar prior killed false positives")
    p_fplookup.add_argument("--query", help="Text or JSON object query")
    p_fplookup.add_argument("--finding", help="Finding JSON path")
    p_fplookup.add_argument("--limit", type=int, default=5)
    p_fplist = _fp_sub("list", "List recorded killed false positives")
    p_fplist.add_argument("--limit", type=int, default=20)

    p_eval = sub.add_parser(
        "evaluate",
        help="Bounded, redacted local evaluators (no network access)",
    )
    p_eval_sub = p_eval.add_subparsers(dest="evaluate_command")

    def _eval_sub(name: str, help_text: str) -> argparse.ArgumentParser:
        subp = p_eval_sub.add_parser(name, help=help_text)
        subp.add_argument("--workspace", help="Workspace root override")
        subp.add_argument("--json", action="store_true")
        return subp

    eval_resp = _eval_sub("response", "Classify an HTTP response semantically (JSON input)")
    eval_resp.add_argument("--input", required=True, help="JSON input file path")
    eval_oauth = _eval_sub("oauth-redirect", "Evaluate OAuth redirect_uri parser differentials (JSON input or --url)")
    eval_oauth.add_argument("--input", help="JSON input file path")
    eval_oauth.add_argument("--url", help="Redirect URI to evaluate")
    eval_risk = _eval_sub("risky-surfaces", "Detect high-risk surfaces in text or JSON specs (detection only)")
    eval_risk.add_argument("--input", help="JSON input file path")
    eval_risk.add_argument("--text", help="Text to scan for risky surfaces")
    eval_mass = _eval_sub("mass-assignment", "Evaluate one mass-assignment variant observation (JSON input)")
    eval_mass.add_argument("--input", required=True, help="JSON input file path")
    eval_tip = _eval_sub("tip-evidence", "Extract and validate tip_evidence from a finding JSON")
    eval_tip.add_argument("--input", "--finding", dest="input", required=True, help="Finding JSON path")
    eval_signals = _eval_sub(
        "signals", "Detect response signals and playbook cues in bounded untrusted text"
    )
    eval_signals.add_argument("--input", help="JSON input file path")
    eval_signals.add_argument("--text", help="Response text to scan")
    eval_signals.add_argument("--args", help="Arguments side of a tool call")
    eval_signals.add_argument("--result", help="Result side of a tool call")
    eval_cvss = _eval_sub(
        "cvss", "Compute deterministic CVSS v3.1 base score with optional clipping/caps"
    )
    eval_cvss.add_argument("--input", help="JSON input file path")
    eval_cvss.add_argument("--vector", help="CVSS 3.x base vector string")

    p_sched = sub.add_parser("schedule", help="Manage persistent hunt schedules (created disabled and paused)")
    p_sched_sub = p_sched.add_subparsers(dest="schedule_command")
    p_sadd = p_sched_sub.add_parser("add", help="Add a disabled, paused schedule")
    p_sadd.add_argument("--goal", required=True)
    p_sadd.add_argument("--interval", type=float, required=True)
    p_sadd.add_argument("--id")
    p_sadd.add_argument("--metadata")
    p_sadd.add_argument("--workspace", help="Workspace root override")
    p_sadd.add_argument("--json", action="store_true")
    p_slist2 = p_sched_sub.add_parser("list", help="List schedules")
    p_slist2.add_argument("--workspace", help="Workspace root override")
    p_slist2.add_argument("--json", action="store_true")
    p_sshow2 = p_sched_sub.add_parser("show", help="Show one schedule")
    p_sshow2.add_argument("id")
    p_sshow2.add_argument("--workspace", help="Workspace root override")
    p_sshow2.add_argument("--json", action="store_true")
    for action_name, help_text in (
        ("enable", "Enable a schedule (still paused unless resumed)"),
        ("disable", "Disable a schedule"),
        ("pause", "Pause a schedule"),
        ("resume", "Explicitly enable and unpause a schedule"),
        ("remove", "Remove a schedule"),
    ):
        p_act = p_sched_sub.add_parser(action_name, help=help_text)
        p_act.add_argument("id")
        p_act.add_argument("--workspace", help="Workspace root override")
        p_act.add_argument("--json", action="store_true")
    p_sdue = p_sched_sub.add_parser("due", help="List due enabled, unpaused schedules")
    p_sdue.add_argument("--now")
    p_sdue.add_argument("--workspace", help="Workspace root override")
    p_sdue.add_argument("--json", action="store_true")
    p_srundue = p_sched_sub.add_parser("run-due", help="Run due enabled, unpaused schedules (dispatch gate still applies)")
    p_srundue.add_argument("--now")
    p_srundue.add_argument("--max-iterations", type=int)
    p_srundue.add_argument("--fixtures-dir")
    p_srundue.add_argument("--workspace", help="Workspace root override")
    p_srundue.add_argument("--json", action="store_true")

    p_hunt = sub.add_parser("hunt", help="Run a goal-driven hunt over the fail-closed campaign loop")
    p_hunt.add_argument("--goal", required=True)
    p_hunt.add_argument("--max-iterations", type=int)
    p_hunt.add_argument("--once", action="store_true", help="Run at most one goal iteration")
    p_hunt.add_argument("--fixtures-dir")
    p_hunt.add_argument("--workspace", help="Workspace root override")
    p_hunt.add_argument("--tui", action="store_true", help="Attach the live operator TUI while the hunt runs")
    p_hunt.add_argument("--livestream", action="store_true", help="Enable sticky fail-closed livestream redaction")
    p_hunt.add_argument("--json", action="store_true")

    p_live = sub.add_parser(
        "live",
        help="Live operator TUI console for goal hunts (events, history, steering, pause)",
    )
    p_live.add_argument("--workspace", help="Workspace root override")
    p_live.add_argument("--livestream", action="store_true", help="Enable sticky fail-closed livestream redaction")
    p_live.add_argument("--max-frames", type=int, default=None, help="Stop after N TUI frames")
    p_live.add_argument("--once", action="store_true", help="Render one frame and exit")
    p_live.add_argument("--poll-interval", type=float, default=0.05)
    p_live.add_argument("--width", type=int, default=100)
    p_live.add_argument("--json", action="store_true")

    p_redact = sub.add_parser("redact", help="Redact secrets, hosts, paths, and custom terms from text")
    p_redact.add_argument("--text")
    p_redact.add_argument("--file")
    p_redact.add_argument("--strict", action="store_true", help="Livestream fail-closed redaction mode")
    p_redact.add_argument("--present", action="store_true", help="Sticky livestream presentation mode")
    p_redact.add_argument("--width", type=int, default=None)
    p_redact.add_argument("--height", type=int, default=None)
    p_redact.add_argument("--extra-term", action="append", default=[])
    p_redact.add_argument("--json", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Offline workspace metrics and loopback benchmark")
    p_bench.add_argument("--workspace", help="Workspace root override")
    p_bench.add_argument("--fixture-port", type=int, default=0)
    p_bench.add_argument(
        "--scenarios",
        action="store_true",
        help="Run the offline multi-scenario efficacy suite (loopback only; never live-target validated)",
    )
    p_bench.add_argument(
        "--methodology",
        action="store_true",
        help="Run the offline methodology tip-class benchmark suite (loopback/in-process only; never live-target validated)",
    )
    p_bench.add_argument(
        "--policy",
        choices=("reference", "greedy"),
        default="reference",
        help="Scenario policy to evaluate (greedy demonstrates weaker classification metrics)",
    )
    p_bench.add_argument("--json", action="store_true")

    p_field_trial = sub.add_parser(
        "field-trial",
        help="Offline field-trial record template and validator (never contacts a target)",
    )
    p_ft_sub = p_field_trial.add_subparsers(dest="field_trial_command")
    p_ft_template = p_ft_sub.add_parser(
        "template",
        help="Print or safely write an UNPROVEN field-trial record template",
    )
    p_ft_template.add_argument(
        "--output",
        help="Write a new 0600 JSON file at this path (refuses overwrite/symlink)",
    )
    p_ft_template.add_argument("--json", action="store_true")
    p_ft_validate = p_ft_sub.add_parser(
        "validate",
        help="Validate a local field-trial JSON record offline",
    )
    p_ft_validate.add_argument("--record", required=True, help="Local record JSON path")
    p_ft_validate.add_argument("--json", action="store_true")

    p_remediate = sub.add_parser(
        "remediate",
        help="Clone an authorized repo, verify a fix packet offline, commit, and optionally push/PR",
    )
    p_remediate.add_argument("--finding", required=True, help="Finding directory containing fix.json/fix.patch/fix-test")
    p_remediate.add_argument("--grant", required=True, help="Owner-approved remediation grant JSON")
    p_remediate.add_argument("--apply", action="store_true", help="Push/open a PR when the grant explicitly permits it")
    p_remediate.add_argument("--output", help="Write remediation-report.json into this directory")
    p_remediate.add_argument("--json", action="store_true")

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
    if cmd == "field-trial":
        if getattr(args, "field_trial_command", None) is None:
            parser.parse_args(["field-trial", "--help"])
        return _run_field_trial(args)
    if cmd == "remediate":
        return _run_remediation(args)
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
    if cmd == "inbox":
        if getattr(args, "inbox_command", None) is None:
            parser.parse_args(["inbox", "--help"])
        return _run_inbox(args)
    if cmd == "channels":
        if getattr(args, "channels_command", None) is None:
            parser.parse_args(["channels", "--help"])
        return _run_channels(args)
    if cmd == "telegram":
        if getattr(args, "telegram_command", None) is None:
            parser.parse_args(["telegram", "--help"])
        return _run_telegram(args)
    if cmd == "skills":
        if getattr(args, "skills_command", None) is None:
            parser.parse_args(["skills", "--help"])
        return _run_skills(args)
    if cmd == "rules":
        if getattr(args, "rules_command", None) is None:
            parser.parse_args(["rules", "--help"])
        return _run_rules(args)
    if cmd == "memory":
        if getattr(args, "memory_command", None) is None:
            parser.parse_args(["memory", "--help"])
        return _run_memory(args)
    if cmd == "fp":
        if getattr(args, "fp_command", None) is None:
            parser.parse_args(["fp", "--help"])
        return _run_fp(args)
    if cmd == "evaluate":
        if getattr(args, "evaluate_command", None) is None:
            parser.parse_args(["evaluate", "--help"])
        return _run_evaluate(args)
    if cmd == "schedule":
        if getattr(args, "schedule_command", None) is None:
            parser.parse_args(["schedule", "--help"])
        return _run_schedule(args)
    if cmd in ("go-live", "live-status", "live-off", "live-preflight", "live-guide"):
        return _run_live(args)
    if cmd == "live":
        return _run_live_console(args)
    if cmd == "hunt":
        return _run_hunt(args)
    if cmd == "redact":
        return _run_redact(args)
    if cmd == "benchmark":
        return _run_benchmark(args)
    parser.error(f"unknown command: {cmd}")


if __name__ == "__main__":
    raise SystemExit(main())
