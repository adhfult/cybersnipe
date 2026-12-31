"""Workspace preference, configuration, and secret-store helpers for the desktop UI.

This module is intentionally free of Tk imports so it can be tested and reused
without a display. Secrets are written only to the private workspace ``.env``
file (mode 0600); YAML configuration never receives secret values.
"""

from copy import deepcopy
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import contextlib

_LEGACY_SAMPLE_ROUTING_SHA256 = frozenset({
    "56d50da01414403a102dc39cfc3ae969cd06223ffa17447cdade70922388703a",
    "b857c86d9ff83303c0f35ef4a23c480abcdb9a51a17ab291acfc26bf74bb3c8c",
})


KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PROVIDER_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
ROLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")

KNOWN_LANES = ("day0_scope_diff", "scope_recon", "ast_sweep", "fix_bypass", "js_mining")
KNOWN_PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack", "huntr",
                   "immunefi", "hackenproof", "direct_vendor")
STANDARD_ROLES = ("scout", "lead_analyst", "planner", "researcher", "researcher_escalate",
                  "fixer", "report_writer", "reviewer", "second_opinion")

FORBIDDEN_SECRET_KEYS = {
    "api_key", "apikey", "api_key_value", "token", "secret", "password", "pat",
    "credentials", "access_token", "refresh_token", "private_key", "client_secret",
}
PROVIDER_FIELDS = {"type", "base_url", "health_url", "api_key_env", "family", "local",
                   "model", "timeout_seconds"}

PROVIDER_PRESETS = (
    {
        "id": "openai",
        "label": "OpenAI",
        "name": "openai",
        "type": "openai_compat",
        "base_url": "https://api.openai.com/v1",
        "family": "openai",
        "api_key_env": "OPENAI_API_KEY",
        "local": False,
        "description": "OpenAI API at api.openai.com.",
    },
    {
        "id": "opencode",
        "label": "OpenCode",
        "name": "opencode",
        "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/v1",
        "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY",
        "local": False,
        "description": "OpenCode Zen API; use OpenCode Go for the /zen/go/v1 endpoint.",
    },
    {
        "id": "opencode_go",
        "label": "OpenCode Go",
        "name": "opencode_go",
        "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/go/v1",
        "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY",
        "local": False,
        "description": "OpenCode Go API; the x-opencode-session header is added automatically.",
    },
    {
        "id": "routerplus",
        "label": "RouterPlus",
        "name": "routerplus",
        "type": "openai_compat",
        "base_url": "https://api.routerplus.com/v1",
        "family": "routerplus",
        "api_key_env": "ROUTERPLUS_API_KEY",
        "local": False,
        "description": "Personal RouterPlus OpenAI-compatible gateway.",
    },
    {
        "id": "openai_compat",
        "label": "OpenAI-compatible (custom endpoint)",
        "name": "custom_openai",
        "type": "openai_compat",
        "base_url": "",
        "family": "custom",
        "api_key_env": "OPENAI_COMPAT_API_KEY",
        "local": False,
        "description": "Any OpenAI-compatible /v1 endpoint; set Base URL and name. API key and env var are optional.",
    },
)

_EXTRA_API_KEY_ENVS = (
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
)


def provider_presets() -> list[dict]:
    """Return deep-copied provider presets safe for UI use."""
    return [deepcopy(dict(preset)) for preset in PROVIDER_PRESETS]


def known_api_key_envs() -> list[str]:
    """Return ordered unique API-key env names known to the desktop UI."""
    envs: list[str] = []
    for preset in PROVIDER_PRESETS:
        env = preset["api_key_env"]
        if env and env not in envs:
            envs.append(env)
    for env in _EXTRA_API_KEY_ENVS:
        if env not in envs:
            envs.append(env)
    return envs


def default_api_key_env(provider_name) -> str:
    """Derive a valid env var name when a provider API key is given without one."""
    name = str(provider_name or "").strip()
    base = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_").upper()
    if not base or not base[0].isalpha():
        base = "PROVIDER_" + base
    suffix = "_API_KEY"
    if base.endswith(suffix):
        candidate = base
    else:
        candidate = base[: 64 - len(suffix)].rstrip("_") + suffix
    if not KEY_RE.fullmatch(candidate):
        candidate = "PROVIDER_API_KEY"
    return candidate


# ---------------------------------------------------------------------------
# Workspace preference (~/.cybersnipe/workspace.json)
# ---------------------------------------------------------------------------

def default_workspace() -> Path:
    """Return the default workspace path, honoring BOUNTY_WORKSPACE."""
    raw = os.environ.get("BOUNTY_WORKSPACE", "").strip()
    path = Path(raw or "~/bounty-workspace")
    return path.expanduser().resolve()


def _pref_dir() -> Path:
    return Path.home() / ".cybersnipe"


def _pref_file() -> Path:
    return _pref_dir() / "workspace.json"


def _ensure_private_dir(path: Path, mode: int = 0o700) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, mode)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("unable to create private directory") from exc
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise ValueError("unable to inspect private directory") from exc
    except OSError as exc:
        raise ValueError("unable to inspect private directory") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("private directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("private path must be a directory")
    try:
        os.chmod(path, mode)
    except OSError as exc:
        # Windows only maps a read-only bit, not POSIX mode bits; POSIX stays strict.
        if os.name == "posix":
            raise ValueError("unable to secure private directory permissions") from exc


def _same_open_file(info, opened) -> bool:
    """Confirm an opened descriptor still matches the inspected path."""
    if not stat.S_ISREG(opened.st_mode):
        return False
    if os.name == "posix":
        try:
            return bool(os.path.samestat(info, opened))
        except (AttributeError, NotImplementedError, OSError, ValueError):
            return False
    # Windows-like filesystems can report st_nlink 0 or synthetic/zero
    # st_dev/st_ino values and unreliable samestat results. Compare whatever
    # stable identity fields are available, falling back to the file size.
    dev_left = getattr(info, "st_dev", None)
    dev_right = getattr(opened, "st_dev", None)
    if dev_left not in (None, 0) and dev_right not in (None, 0) and dev_left != dev_right:
        return False
    ino_left = getattr(info, "st_ino", None)
    ino_right = getattr(opened, "st_ino", None)
    if ino_left not in (None, 0) and ino_right not in (None, 0):
        return ino_left == ino_right
    size_left = getattr(info, "st_size", None)
    size_right = getattr(opened, "st_size", None)
    if size_left is not None and size_right is not None:
        return size_left == size_right
    return True


def _read_regular_bytes(path: Path, limit: int = 1024 * 1024) -> bytes:
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("refusing symlink file")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing non-regular file")
    if info.st_size > limit:
        raise ValueError("file is too large")
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    try:
        opened = os.fstat(fd)
        if not _same_open_file(info, opened):
            raise ValueError("file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > limit:
        raise ValueError("file is too large")
    return data


def _atomic_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write a private regular file atomically, refusing symlink destinations."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        raise ValueError("unable to inspect destination") from exc
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("refusing symlink destination")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing non-regular destination")
    token = os.urandom(8).hex()
    temp = path.with_name(f".{path.name}.tmp-{token}")
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    fd = None
    try:
        fd = os.open(temp, flags, mode)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, mode)
            except OSError:
                if os.name == "posix":
                    raise
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        # Re-check the destination immediately before replacing it.
        try:
            latest = os.lstat(path)
        except FileNotFoundError:
            latest = None
        if latest is not None:
            if stat.S_ISLNK(latest.st_mode):
                raise ValueError("refusing symlink destination")
            if not stat.S_ISREG(latest.st_mode):
                raise ValueError("refusing non-regular destination")
        os.replace(temp, path)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def load_workspace_preference():
    """Load the saved workspace preference, ignoring absent or malformed files."""
    try:
        directory = _pref_dir()
        try:
            dir_info = os.lstat(directory)
        except OSError:
            return None
        if stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode):
            return None
        if os.name == "posix" and stat.S_IMODE(dir_info.st_mode) & 0o077:
            return None
        target = directory / "workspace.json"
        try:
            info = os.lstat(target)
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > 64 * 1024:
            return None
        if os.name == "posix":
            if info.st_nlink != 1:
                return None
            if stat.S_IMODE(info.st_mode) & 0o077:
                return None
        raw = _read_regular_bytes(target, 64 * 1024)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    workspace = data.get("workspace")
    if not isinstance(workspace, str) or not workspace.strip():
        return None
    try:
        return Path(workspace).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def save_workspace_preference(path) -> Path:
    """Atomically store the workspace preference with private permissions."""
    if path is None or not str(path).strip():
        raise ValueError("workspace path is required")
    workspace = Path(path).expanduser().resolve()
    directory = _pref_dir()
    _ensure_private_dir(directory, 0o700)
    target = directory / "workspace.json"
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        raise ValueError("unable to inspect workspace preference") from exc
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("workspace preference must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("workspace preference must be a regular file")
    payload = json.dumps({"workspace": str(workspace)}, indent=2) + "\n"
    _atomic_write_private(target, payload.encode("utf-8"), 0o600)
    return workspace


# ---------------------------------------------------------------------------
# Workspace initialization
# ---------------------------------------------------------------------------

_SETUP_EXAMPLE_SECTIONS = ("pipeline", "routing", "platforms", "harnesses", "sandboxes")
_SETUP_ENV_FIELDS = ("api_key_env", "api_token_env", "pat_env",
                     "webhook_url_env", "webhook_token_env")


class _WorkspaceSetupError(Exception):
    """Expected, user-facing workspace setup failure."""


def _setup_workspace_path(ws) -> Path:
    raw = str(ws).strip() if ws is not None else ""
    if not raw:
        raw = os.environ.get("BOUNTY_WORKSPACE", "").strip() or "~/bounty-workspace"
    return Path(os.path.abspath(str(Path(raw).expanduser())))


def _setup_app_roots() -> list[Path]:
    """Return trusted roots that may contain config/*.example.yaml."""
    module = Path(__file__).resolve()
    roots = [module.parent]
    # Source checkout layout: standalone/native/workspace_ui.py.
    if module.parent.name == "native" and module.parent.parent.name == "standalone":
        roots.append(module.parent.parent.parent)
    result = []
    for root in roots:
        if root not in result:
            result.append(root)
    return result


def _setup_example_dir() -> Path:
    for root in _setup_app_roots():
        config = root / "config"
        try:
            info = os.lstat(config)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise _WorkspaceSetupError("cannot inspect example configs") from exc
        if stat.S_ISLNK(info.st_mode):
            raise _WorkspaceSetupError("example config directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            continue
        return config
    raise _WorkspaceSetupError("missing example configs")


def _setup_read_examples() -> dict[str, tuple[Path, bytes]]:
    config_dir = _setup_example_dir()
    examples: dict[str, tuple[Path, bytes]] = {}
    for name in _SETUP_EXAMPLE_SECTIONS:
        src = config_dir / f"{name}.example.yaml"
        try:
            info = os.lstat(src)
        except OSError as exc:
            raise _WorkspaceSetupError(f"missing example config: {name}.example.yaml") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise _WorkspaceSetupError(f"example config is not a regular file: {name}.example.yaml")
        try:
            data = _read_regular_bytes(src, 2 * 1024 * 1024)
        except (OSError, ValueError) as exc:
            raise _WorkspaceSetupError(f"unreadable example config: {name}.example.yaml") from exc
        examples[name] = (src, data)
    return examples


def _setup_read_prompts() -> list[tuple[str, bytes]]:
    """Read packaged config/prompts/** files as (relative path, bytes).

    A packaged layout without a prompts directory simply yields no prompt files.
    Symlinks and non-regular entries are refused before any workspace writes.
    """
    config_dir = _setup_example_dir()
    source = config_dir / "prompts"
    try:
        info = os.lstat(source)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise _WorkspaceSetupError("cannot inspect example prompts") from exc
    if stat.S_ISLNK(info.st_mode):
        raise _WorkspaceSetupError("example prompts directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise _WorkspaceSetupError("example prompts path must be a directory")

    found: list[tuple[str, bytes]] = []

    def walk(directory: Path, prefix: str) -> None:
        try:
            entries = sorted(os.listdir(directory))
        except OSError as exc:
            raise _WorkspaceSetupError("cannot read example prompts") from exc
        for name in entries:
            child = directory / name
            rel = f"{prefix}/{name}" if prefix else name
            try:
                child_info = os.lstat(child)
            except OSError as exc:
                raise _WorkspaceSetupError(f"cannot inspect example prompt: {rel}") from exc
            if stat.S_ISLNK(child_info.st_mode):
                raise _WorkspaceSetupError(f"example prompt must not be a symlink: {rel}")
            if stat.S_ISDIR(child_info.st_mode):
                walk(child, rel)
            elif stat.S_ISREG(child_info.st_mode):
                try:
                    data = _read_regular_bytes(child, 2 * 1024 * 1024)
                except (OSError, ValueError) as exc:
                    raise _WorkspaceSetupError(f"unreadable example prompt: {rel}") from exc
                found.append((rel, data))
            else:
                raise _WorkspaceSetupError(f"example prompt is not a regular file: {rel}")

    walk(source, "")
    found.sort(key=lambda item: item[0])
    return found


def _setup_env_names_from_text(text: str) -> set[str]:
    names: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep or key.strip() not in _SETUP_ENV_FIELDS:
            continue
        value = value.strip()
        if value.startswith(("'", '"')):
            quote = value[0]
            end = value.find(quote, 1)
            value = (value[1:end] if end != -1 else value[1:]).strip()
        elif value:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        if value:
            names.add(value)
    return names


def _setup_env_names(examples: dict[str, tuple[Path, bytes]], *, include_presets=False) -> list[str]:
    try:
        yaml_module = _yaml()
    except Exception:
        yaml_module = None
    if yaml_module is None:
        names: set[str] = set()
        for name in ("pipeline", "routing", "platforms"):
            try:
                text = examples[name][1].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _WorkspaceSetupError(f"invalid example config: {name}.example.yaml") from exc
            names.update(_setup_env_names_from_text(text))
        if include_presets:
            names.update(known_api_key_envs())
        return sorted(names)
    parsed: dict[str, dict] = {}
    for name in ("pipeline", "routing", "platforms"):
        try:
            data = yaml_module.safe_load(examples[name][1].decode("utf-8"))
        except Exception:
            raise _WorkspaceSetupError(f"invalid example config: {name}.example.yaml") from None
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise _WorkspaceSetupError(f"invalid example config: {name}.example.yaml")
        parsed[name] = data

    names = set(known_api_key_envs()) if include_presets else set()

    def add(value) -> None:
        if isinstance(value, str) and value.strip():
            names.add(value.strip())

    providers = parsed["routing"].get("providers") or {}
    if isinstance(providers, dict):
        for pcfg in providers.values():
            if isinstance(pcfg, dict):
                add(pcfg.get("api_key_env"))

    platforms = parsed["platforms"].get("platforms") or {}
    if isinstance(platforms, dict):
        for pcfg in platforms.values():
            if isinstance(pcfg, dict):
                add(pcfg.get("api_token_env"))
                add(pcfg.get("pat_env"))

    notifications = parsed["pipeline"].get("notifications") or {}
    if isinstance(notifications, dict):
        add(notifications.get("webhook_url_env"))
        add(notifications.get("webhook_token_env"))
    return sorted(names)


def _setup_env_template(names) -> bytes:
    lines = [
        "# CyberSnipe environment variables (template).",
        "# Copy to .env (on POSIX: cp .env.example .env && chmod 600 .env) for the",
        "# systemd units, or export these variables in your shell for direct CLI use.",
        "# Keep real values local only; never commit real credentials or put secrets in YAML.",
        "# Each line below is intentionally empty.",
        "",
    ]
    lines.extend(f"{name}=" for name in names)
    return ("\n".join(lines) + "\n").encode("utf-8")


def _setup_dir_state(path: Path, label: str) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _WorkspaceSetupError(f"cannot inspect {label}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise _WorkspaceSetupError(f"{label} must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise _WorkspaceSetupError(f"{label} must be a directory")
    return True


def _setup_destination_present(path: Path, rel: str) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _WorkspaceSetupError(f"cannot inspect destination: {rel}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _WorkspaceSetupError(f"refusing non-regular destination: {rel}")
    return True


def _setup_create_dir(path: Path, label: str, *, parents: bool = False) -> None:
    try:
        if parents:
            os.makedirs(str(path), mode=0o700, exist_ok=True)
        else:
            os.mkdir(str(path), 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise _WorkspaceSetupError(f"cannot create {label}") from exc
    if not _setup_dir_state(path, label):
        raise _WorkspaceSetupError(f"cannot create {label}")
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        if os.name == "posix":
            raise _WorkspaceSetupError(f"cannot secure {label} permissions") from exc


def _setup_write_new(path: Path, rel: str, data: bytes) -> bool:
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        if _setup_destination_present(path, rel):
            return False
        raise _WorkspaceSetupError(f"cannot create destination: {rel}") from None
    except OSError as exc:
        raise _WorkspaceSetupError(f"cannot create destination: {rel}") from exc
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
        raise _WorkspaceSetupError(f"cannot write destination: {rel}") from exc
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
        "Optional: add model providers and assign role models in the desktop Setup page or config/routing.yaml. Offline cases need no provider or key.",
        "Copy .env.example to .env only for integrations or provider keys you use; keep it private (on POSIX: chmod 600 .env; the systemd units load it) or export variables in your shell.",
        "Edit config/harnesses.yaml for external CLI harnesses.",
        "Edit config/sandboxes.yaml for sandboxes and the browser_lp profile.",
        f"Run: ./CyberSnipe doctor --workspace {ws} (or bounty-hunter doctor if installed on PATH).",
        f"Preview commands: ./CyberSnipe sync, status, board, prompt show (use --workspace {ws}).",
        "Autonomy stays off until explicitly enabled: dispatch_enabled=false, cron_paused=true, allow_active_testing_default=false.",
        "Public report submission is never autonomous; independent review and explicit owner approval are required.",
        "Browser automation is separate from the GUI Maintenance page; desktop builds bundle Lightpanda on Linux and macOS and Chromium Headless Shell on Windows, while full Chromium is external.",
    ]


def _unassigned_routing(template: bytes) -> bytes:
    """Preserve budgets and role constraints, without selecting any provider."""
    try:
        yaml = _yaml()
        routing = yaml.safe_load(template.decode("utf-8"))
        routing["providers"] = {}
        for role in routing["roles"].values():
            for field in ("provider", "model", "family", "candidates", "fallbacks"):
                role.pop(field, None)
        return yaml.safe_dump(routing, sort_keys=False, allow_unicode=True).encode("utf-8")
    except Exception:
        raise _WorkspaceSetupError("unable to prepare empty desktop provider settings") from None


def initialize_desktop_workspace(ws) -> dict:
    return _initialize_workspace_builtin(_setup_workspace_path(ws), unassigned=True)


def _initialize_workspace_builtin(ws: Path, *, unassigned=False) -> dict:
    """Create only missing workspace files. CLI example setup remains independent."""
    try:
        examples = _setup_read_examples()
        prompt_files = _setup_read_prompts()
        if unassigned:
            source, routing = examples["routing"]
            examples["routing"] = source, _unassigned_routing(routing)
        env_names = _setup_env_names(examples)
        env_template = _setup_env_template(env_names)
        ws_exists = _setup_dir_state(ws, "workspace")
        config_dir = ws / "config"
        prompts_dir = ws / "prompts"
        config_exists = _setup_dir_state(config_dir, "workspace/config")
        prompts_exists = _setup_dir_state(prompts_dir, "workspace/prompts")

        planned_files: list[tuple[str, Path, bytes]] = []
        for name in _SETUP_EXAMPLE_SECTIONS:
            rel = f"config/{name}.yaml"
            planned_files.append((rel, ws / rel, examples[name][1]))
        planned_files.append((".env.example", ws / ".env.example", env_template))
        prompt_dirs: list[str] = []
        for prompt_rel, data in prompt_files:
            rel = f"config/prompts/{prompt_rel}"
            planned_files.append((rel, ws / rel, data))
            parent = str(Path(prompt_rel).parent)
            if parent and parent != ".":
                parts = parent.split("/")
                for index in range(1, len(parts) + 1):
                    dir_rel = "config/prompts/" + "/".join(parts[:index])
                    if dir_rel not in prompt_dirs:
                        prompt_dirs.append(dir_rel)
        if prompt_files:
            prompt_dirs.insert(0, "config/prompts")
        # Validate existing destination directories before creating anything.
        for dir_rel in prompt_dirs:
            _setup_dir_state(ws / dir_rel, f"workspace/{dir_rel}")

        skipped: list[str] = []
        to_create: list[tuple[str, Path, bytes]] = []
        for rel, dest, data in planned_files:
            if _setup_destination_present(dest, rel):
                skipped.append(rel)
            else:
                to_create.append((rel, dest, data))
        planned = [rel for rel, _dest, _data in to_create]
        created: list[str] = []
        if not ws_exists:
            _setup_create_dir(ws, "workspace", parents=True)
        if not config_exists:
            _setup_create_dir(config_dir, "workspace/config")
        if not prompts_exists:
            _setup_create_dir(prompts_dir, "workspace/prompts")
        for dir_rel in sorted(prompt_dirs, key=lambda item: (item.count("/"), item)):
            dir_path = ws / dir_rel
            if not _setup_dir_state(dir_path, f"workspace/{dir_rel}"):
                _setup_create_dir(dir_path, f"workspace/{dir_rel}")
        for rel, dest, data in to_create:
            if _setup_write_new(dest, rel, data):
                created.append(rel)
            else:
                skipped.append(rel)
    except _WorkspaceSetupError as exc:
        return {"ok": False, "workspace": str(ws), "error": str(exc)}
    except (OSError, ValueError):
        return {
            "ok": False,
            "workspace": str(ws),
            "error": "setup failed: workspace or config files could not be read or written",
        }
    return {
        "ok": True,
        "workspace": str(ws),
        "dry_run": False,
        "created": created,
        "skipped": skipped,
        "planned": planned,
        "env_example": ".env.example",
        "safe_defaults": {
            "dispatch_enabled": False,
            "cron_paused": True,
            "allow_active_testing_default": False,
        },
        "next_steps": _setup_next_steps(ws),
    }


def initialize_workspace(ws) -> dict:
    """Create a safe workspace through the CLI when available, else a built-in fallback."""
    path = _setup_workspace_path(ws)
    try:
        from bounty_hunter.cli import main as cli_main
    except Exception:
        return _initialize_workspace_builtin(path)
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = cli_main(["setup", "--workspace", str(path), "--json"])
        code = int(result) if isinstance(result, int) else (0 if result is None else 1)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    except Exception:
        return _initialize_workspace_builtin(path)
    payload = None
    try:
        payload = json.loads(stdout.getvalue())
    except Exception:
        payload = None
    if not isinstance(payload, dict):
        return _initialize_workspace_builtin(path)
    payload.setdefault("workspace", str(path))
    if code != 0 or payload.get("ok") is not True:
        payload["ok"] = False
        payload.setdefault("error", "workspace setup failed")
    return payload


# ---------------------------------------------------------------------------
# Safe configuration file access
# ---------------------------------------------------------------------------

def _workspace_path(ws):
    path = Path(os.path.abspath(str(Path(ws).expanduser())))
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return path, False
    except OSError as exc:
        raise ValueError("unable to inspect workspace") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("workspace must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("workspace must be a directory")
    return path, True


def _config_dir(ws, *, create=False):
    root, exists = _workspace_path(ws)
    if not exists:
        if create:
            raise ValueError("workspace does not exist")
        return None
    directory = root / "config"
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        if not create:
            return None
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("unable to create config directory") from exc
        try:
            info = os.lstat(directory)
        except OSError as exc:
            raise ValueError("unable to inspect config directory") from exc
    except OSError as exc:
        raise ValueError("unable to inspect config directory") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("config directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("config path must be a directory")
    if create:
        try:
            os.chmod(directory, 0o700)
        except OSError as exc:
            if os.name == "posix":
                raise ValueError("unable to secure config directory") from exc
    return directory


def _yaml():
    import yaml
    return yaml


def _read_yaml_file(path: Path, label: str) -> dict:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"unable to inspect {label}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"{label} must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{label} must be a regular file")
    if info.st_size > 2 * 1024 * 1024:
        raise ValueError(f"{label} is too large")
    raw = _read_regular_bytes(path, 2 * 1024 * 1024)
    try:
        text = raw.decode("utf-8")
        data = _yaml().safe_load(text)
    except Exception:
        raise ValueError(f"invalid {label} YAML") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a mapping")
    return data


def _write_yaml_file(path: Path, data: dict, label: str) -> None:
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a mapping")
    try:
        text = _yaml().safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True)
    except Exception:
        raise ValueError(f"unable to encode {label}") from None
    if not isinstance(text, str):
        raise ValueError(f"unable to encode {label}")
    _atomic_write_private(path, text.encode("utf-8"), 0o600)


def _check_no_secrets(value, depth=0) -> None:
    if depth > 32:
        raise ValueError("configuration is nested too deeply")
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().casefold() in FORBIDDEN_SECRET_KEYS:
                raise ValueError("never store secrets in YAML; use api_key_env and private .env")
            _check_no_secrets(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_no_secrets(item, depth + 1)


def _strip_secret_keys(value, depth=0):
    if depth > 32:
        return None
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if str(key).strip().casefold() in FORBIDDEN_SECRET_KEYS:
                continue
            result[key] = _strip_secret_keys(item, depth + 1)
        return result
    if isinstance(value, list):
        return [_strip_secret_keys(item, depth + 1) for item in value]
    return deepcopy(value)


def _deep_merge(base: dict, update: dict) -> dict:
    merged = deepcopy(base) if isinstance(base, dict) else {}
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = deepcopy(value)
    return merged


def _require_mapping_section(data: dict, section: str, *, entries_are_mappings: bool = False) -> None:
    if section in data and not isinstance(data[section], dict):
        raise ValueError(f"{section} must be a mapping")
    if entries_are_mappings and isinstance(data.get(section), dict):
        for name, entry in data[section].items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"{section} names must be non-empty text")
            if not isinstance(entry, dict):
                raise ValueError(f"{section} entry {name!r} must be a mapping")


# --- routing.yaml ----------------------------------------------------------

def _routing_example():
    return _read_regular_bytes(_setup_example_dir() / "routing.example.yaml", 2 * 1024 * 1024)


def _is_sample_routing_bytes(data: bytes, example: bytes | None = None) -> bool:
    if example is not None and data == example:
        return True
    return hashlib.sha256(data).hexdigest() in _LEGACY_SAMPLE_ROUTING_SHA256


def uses_example_routing(ws) -> bool:
    try:
        directory = _config_dir(ws, create=False)
        if directory is None:
            return False
        return _is_sample_routing_bytes(
            _read_regular_bytes(directory / "routing.yaml"), _routing_example()
        )
    except (OSError, ValueError, _WorkspaceSetupError):
        return False


def clear_example_routing(ws):
    """Only opt in to removing an exact, unedited copy of the shipped example."""
    directory = _config_dir(ws, create=False)
    try:
        example = _routing_example()
    except _WorkspaceSetupError as exc:
        raise ValueError("Cannot verify the original sample.") from exc
    if directory is None:
        raise ValueError("These settings have changed. Your configuration was kept.")
    current = _read_regular_bytes(directory / "routing.yaml")
    if not _is_sample_routing_bytes(current, example):
        raise ValueError("These settings have changed. Your configuration was kept.")
    blank = _unassigned_routing(current)
    _atomic_write_private(directory / "routing.yaml", blank, 0o600)


def read_routing(ws) -> dict:
    directory = _config_dir(ws, create=False)
    if directory is None:
        return {}
    return _read_yaml_file(directory / "routing.yaml", "routing configuration")


def _write_routing_document(ws, data: dict) -> dict:
    _require_mapping_section(data, "providers", entries_are_mappings=True)
    _require_mapping_section(data, "roles", entries_are_mappings=True)
    _check_no_secrets(data)
    directory = _config_dir(ws, create=True)
    _write_yaml_file(directory / "routing.yaml", data, "routing configuration")
    return data


def write_routing(ws, data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("routing configuration must be a mapping")
    existing = read_routing(ws)
    merged = _deep_merge(existing, data)
    return _write_routing_document(ws, merged)


# --- platforms.yaml --------------------------------------------------------

def read_platforms(ws) -> dict:
    directory = _config_dir(ws, create=False)
    if directory is None:
        return {}
    return _read_yaml_file(directory / "platforms.yaml", "platforms configuration")


def write_platforms(ws, data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("platforms configuration must be a mapping")
    existing = read_platforms(ws)
    merged = _deep_merge(existing, data)
    _require_mapping_section(merged, "payability")
    _require_mapping_section(merged, "mirrors", entries_are_mappings=True)
    _require_mapping_section(merged, "platforms", entries_are_mappings=True)
    _check_no_secrets(merged)
    directory = _config_dir(ws, create=True)
    _write_yaml_file(directory / "platforms.yaml", merged, "platforms configuration")
    return merged


# --- pipeline.yaml ---------------------------------------------------------

def read_pipeline(ws) -> dict:
    directory = _config_dir(ws, create=False)
    if directory is None:
        return {}
    return _read_yaml_file(directory / "pipeline.yaml", "pipeline configuration")


def write_pipeline(ws, data, *, explicit_dispatch: bool = False) -> dict:
    if not isinstance(data, dict):
        raise ValueError("pipeline configuration must be a mapping")
    existing = read_pipeline(ws)
    merged = _deep_merge(existing, data)
    _require_mapping_section(merged, "pipeline")
    _require_mapping_section(merged, "discovery")
    _require_mapping_section(merged, "concurrency")
    _check_no_secrets(merged)
    old_pipe = existing.get("pipeline") if isinstance(existing.get("pipeline"), dict) else {}
    new_pipe = merged.get("pipeline") if isinstance(merged.get("pipeline"), dict) else {}
    if new_pipe.get("dispatch_enabled") is True and old_pipe.get("dispatch_enabled") is not True:
        if not explicit_dispatch:
            raise ValueError("dispatch_enabled can only be enabled explicitly")
    directory = _config_dir(ws, create=True)
    _write_yaml_file(directory / "pipeline.yaml", merged, "pipeline configuration")
    return merged


# ---------------------------------------------------------------------------
# .env helpers
# ---------------------------------------------------------------------------

def _env_file(ws, *, create=False):
    root, exists = _workspace_path(ws)
    if not exists:
        if create:
            raise ValueError("workspace does not exist")
        return None
    return root / ".env"


def _parse_env_text(text: str) -> dict:
    result = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not KEY_RE.fullmatch(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            quote = value[0]
            inner = value[1:-1]
            if quote == '"':
                inner = inner.replace('\\"', '"').replace("\\\\", "\\")
            else:
                inner = inner.replace("\\'", "'")
            value = inner
        result[key] = value
    return result


def read_env_keys(ws) -> dict:
    path = _env_file(ws)
    if path is None:
        return {}
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError("unable to inspect .env") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(".env must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(".env must be a regular file")
    raw = _read_regular_bytes(path, 1024 * 1024)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("invalid .env encoding") from None
    return _parse_env_text(text)


def _format_env_value(value: str) -> str:
    if value == "":
        return ""
    if re.fullmatch(r"[A-Za-z0-9_./+=:@,-]+", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def set_env_value(ws, key: str, value: str) -> None:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise ValueError("invalid environment variable name")
    if not isinstance(value, str):
        raise ValueError("environment value must be text")
    if any(char in value for char in ("\n", "\r", "\x00")):
        raise ValueError("environment value must be one line without NUL")
    path = _env_file(ws, create=True)
    lines = []
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        raise ValueError("unable to inspect .env") from exc
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(".env must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(".env must be a regular file")
        raw = _read_regular_bytes(path, 1024 * 1024)
        try:
            lines = raw.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            raise ValueError("invalid .env encoding") from None
    pattern = re.compile(r"^\s*(?:export\s+)?" + re.escape(key) + r"\s*=")
    replacement = f"{key}={_format_env_value(value)}"
    updated = []
    found = False
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and pattern.match(line):
            if not found:
                updated.append(replacement)
                found = True
            continue
        updated.append(line)
    if not found:
        updated.append(replacement)
    text = "\n".join(updated) + ("\n" if updated else "")
    _atomic_write_private(path, text.encode("utf-8"), 0o600)


def mask_secret(value) -> str:
    return "********" if value else ""


# ---------------------------------------------------------------------------
# Provider / role editor state
# ---------------------------------------------------------------------------

def _safe_env_combined(ws) -> tuple[dict, str | None]:
    try:
        combined = dict(read_env_keys(ws))
    except ValueError:
        return dict(os.environ), "Unable to read workspace .env"
    # Existing environment variables take precedence over the workspace .env.
    combined.update(os.environ)
    return combined, None


def _diagnostics_for(ws, env) -> tuple[list[dict], int, int]:
    try:
        from bounty_hunter.core.config import validate_configs
        diagnostics = validate_configs(Path(ws).expanduser(), env=env)
        rows = [{"level": d.level, "file": d.file, "message": d.message} for d in diagnostics]
    except Exception:
        rows = [{"level": "fail", "file": "config",
                 "message": "configuration diagnostics unavailable"}]
    failures = sum(1 for row in rows if row.get("level") == "fail")
    warnings = sum(1 for row in rows if row.get("level") == "warn")
    return rows, failures, warnings


def build_provider_editor_state(ws, *, for_form=False) -> dict:
    """Return editable provider/role state with key status only, never secrets."""
    root = Path(ws).expanduser()
    state = {
        "ok": True,
        "workspace": str(root),
        "providers": [],
        "roles": {},
        "diagnostics": [],
        "failures": 0,
        "warnings": 0,
        "missing_env": [],
        "sample_routing": False,
        "error": None,
    }
    sample_routing = uses_example_routing(root)
    state["sample_routing"] = sample_routing
    combined, env_error = _safe_env_combined(root)
    if env_error:
        state["ok"] = False
        state["error"] = env_error
    routing = {}
    try:
        routing = read_routing(root)
    except ValueError:
        state["ok"] = False
        state["error"] = state["error"] or "Unable to read routing configuration"
    providers_cfg = routing.get("providers") if isinstance(routing.get("providers"), dict) else {}
    roles_cfg = routing.get("roles") if isinstance(routing.get("roles"), dict) else {}
    referenced_providers = set()

    def add_referenced(value) -> None:
        text = str(value or "").strip()
        if text:
            referenced_providers.add(text)

    for role in roles_cfg.values():
        if not isinstance(role, dict):
            continue
        add_referenced(role.get("provider"))
        for key in ("candidates", "fallbacks"):
            entries = role.get(key)
            if isinstance(entries, dict):
                entries = entries.values()
            if not isinstance(entries, (list, tuple)):
                continue
            for entry in entries:
                if isinstance(entry, dict):
                    add_referenced(entry.get("provider"))

    missing = set()
    for name, cfg in providers_cfg.items():
        if not isinstance(cfg, dict):
            continue
        env_name = str(cfg.get("api_key_env") or "").strip()
        local = bool(cfg.get("local", False))
        configured = bool(local) or not env_name or bool(str(combined.get(env_name, "")).strip())
        referenced = str(name) in referenced_providers
        if referenced and not local and env_name and not configured and not sample_routing:
            missing.add(env_name)
        state["providers"].append({
            "name": str(name),
            "type": str(cfg.get("type") or ""),
            "base_url": str(cfg.get("base_url") or ""),
            "api_key_env": env_name,
            "family": str(cfg.get("family") or ""),
            "local": local,
            "configured": configured,
            "referenced": referenced,
        })
    for name, role in roles_cfg.items():
        if isinstance(role, dict):
            state["roles"][str(name)] = _strip_secret_keys(role)
    if for_form:
        # Only Health needs full diagnostics. The form reads platforms separately.
        return state
    try:
        platforms_cfg = read_platforms(root)
    except ValueError:
        platforms_cfg = {}
    platform_entries = platforms_cfg.get("platforms") if isinstance(platforms_cfg.get("platforms"), dict) else {}
    for cfg in platform_entries.values():
        if not isinstance(cfg, dict):
            continue
        if not cfg.get("enabled", True):
            continue
        free_sources = cfg.get("free_sources")
        if isinstance(free_sources, str):
            has_free_sources = bool(free_sources.strip())
        else:
            has_free_sources = bool(free_sources)
        if has_free_sources:
            continue
        for key in ("api_token_env", "pat_env"):
            env_name = str(cfg.get(key) or "").strip()
            if env_name and not str(combined.get(env_name, "")).strip():
                missing.add(env_name)
    state["missing_env"] = sorted(missing)
    diagnostics, failures, warnings = _diagnostics_for(root, combined)
    state["diagnostics"] = diagnostics
    state["failures"] = failures
    state["warnings"] = warnings
    if state["error"]:
        state["diagnostics"].insert(0, {"level": "fail", "file": "workspace",
                                        "message": state["error"]})
        state["failures"] = max(1, state["failures"])
    return state


def save_provider_settings(ws, providers_patch, roles_patch, secrets_patch) -> dict:
    """Update providers/roles in routing.yaml and secrets in private .env."""
    root = Path(ws).expanduser()
    providers_patch = {} if providers_patch is None else providers_patch
    roles_patch = {} if roles_patch is None else roles_patch
    secrets_patch = {} if secrets_patch is None else secrets_patch
    if not isinstance(providers_patch, dict) or not isinstance(roles_patch, dict):
        raise ValueError("provider and role updates must be mappings")
    if not isinstance(secrets_patch, dict):
        raise ValueError("secret updates must be a mapping")
    has_secrets = False
    for key, value in secrets_patch.items():
        if value is None or value == "":
            continue
        has_secrets = True
        if not isinstance(key, str) or not KEY_RE.fullmatch(key):
            raise ValueError("invalid environment variable name")
        if not isinstance(value, str):
            raise ValueError("secret values must be text")
        if any(char in value for char in ("\n", "\r", "\x00")):
            raise ValueError("environment value must be one line without NUL")
    if has_secrets:
        _root, exists = _workspace_path(root)
        if not exists:
            raise ValueError("workspace does not exist")
        env_path = root / ".env"
        try:
            env_info = os.lstat(env_path)
        except FileNotFoundError:
            env_info = None
        except OSError as exc:
            raise ValueError("unable to inspect .env") from exc
        if env_info is not None:
            if stat.S_ISLNK(env_info.st_mode):
                raise ValueError(".env must not be a symlink")
            if not stat.S_ISREG(env_info.st_mode):
                raise ValueError(".env must be a regular file")
    routing = read_routing(root)
    providers = dict(routing.get("providers") or {}) if isinstance(routing.get("providers"), dict) else {}
    roles = dict(routing.get("roles") or {}) if isinstance(routing.get("roles"), dict) else {}
    for name, patch in providers_patch.items():
        if not isinstance(name, str) or not PROVIDER_NAME_RE.fullmatch(name):
            raise ValueError("provider names must start with a letter and use letters, digits, _ . -")
        if not isinstance(patch, dict):
            raise ValueError(f"provider {name!r} settings must be a mapping")
        for key in patch:
            if str(key).strip().casefold() in FORBIDDEN_SECRET_KEYS:
                raise ValueError("never store API keys or secrets in YAML; keys go to private .env")
        existing = providers.get(name)
        entry = dict(existing) if isinstance(existing, dict) else {}
        for key, value in patch.items():
            if key not in PROVIDER_FIELDS:
                continue
            if key == "local":
                entry[key] = bool(value)
            elif key == "api_key_env":
                text = str(value or "").strip()
                if text and not KEY_RE.fullmatch(text):
                    raise ValueError("api_key_env must be an environment variable name")
                entry[key] = text
            elif key == "timeout_seconds":
                if isinstance(value, bool):
                    raise ValueError("timeout_seconds must be numeric")
                try:
                    number = int(value)
                except (TypeError, ValueError):
                    raise ValueError("timeout_seconds must be numeric") from None
                entry[key] = number
            else:
                text = str(value or "").strip()
                if any(char in text for char in ("\n", "\r", "\x00")):
                    raise ValueError(f"provider {key} must be one line")
                entry[key] = text
        providers[name] = entry
    for name, patch in roles_patch.items():
        if not isinstance(name, str) or not ROLE_NAME_RE.fullmatch(name):
            raise ValueError("invalid role name")
        if not isinstance(patch, dict):
            raise ValueError(f"role {name!r} settings must be a mapping")
        for key in patch:
            if str(key).strip().casefold() in FORBIDDEN_SECRET_KEYS:
                raise ValueError("never store secrets in YAML")
        existing = roles.get(name)
        entry = dict(existing) if isinstance(existing, dict) else {}
        direct_updated = False
        for key in ("provider", "model"):
            if key not in patch:
                continue
            value = patch[key]
            if value is None:
                entry.pop(key, None)
                if key == "provider":
                    entry.pop("family", None)
                continue
            text = str(value).strip()
            if any(char in text for char in ("\n", "\r", "\x00")):
                raise ValueError("role settings must be one line")
            if not text:
                entry.pop(key, None)
                if key == "provider":
                    entry.pop("family", None)
                continue
            entry[key] = text
            direct_updated = True
        candidates_cleared = False
        if "candidates" in patch:
            raw_candidates = patch["candidates"]
            if raw_candidates is None or (isinstance(raw_candidates, str) and not raw_candidates.strip()):
                entry.pop("candidates", None)
                candidates_cleared = True
            else:
                if not isinstance(raw_candidates, (list, tuple)):
                    raise ValueError("role candidates must be a list")
                candidates_patch = []
                for item in raw_candidates:
                    if not isinstance(item, dict):
                        raise ValueError("role candidates must be mappings")
                    for key in item:
                        if str(key).strip().casefold() in FORBIDDEN_SECRET_KEYS:
                            raise ValueError("never store secrets in YAML")
                    provider = str(item.get("provider") or "").strip()
                    model = str(item.get("model") or "").strip()
                    family = str(item.get("family") or "").strip()
                    for text in (provider, model, family):
                        if any(char in text for char in ("\n", "\r", "\x00")):
                            raise ValueError("role settings must be one line")
                    if not provider:
                        raise ValueError("role candidate provider is required")
                    candidate = {"provider": provider}
                    if model:
                        candidate["model"] = model
                    if family:
                        candidate["family"] = family
                    candidates_patch.append(candidate)
                if candidates_patch:
                    entry["candidates"] = candidates_patch
                else:
                    entry.pop("candidates", None)
                    candidates_cleared = True
        if name == "second_opinion":
            direct_provider = str(entry.get("provider") or "").strip()
            if direct_provider and not candidates_cleared and (direct_updated or "candidates" in patch):
                direct_candidate = {"provider": direct_provider}
                direct_model = str(entry.get("model") or "").strip()
                if direct_model:
                    direct_candidate["model"] = direct_model
                existing_candidates = entry.get("candidates")
                merged_candidates = [direct_candidate]
                if isinstance(existing_candidates, (list, tuple)):
                    for candidate in existing_candidates:
                        if not isinstance(candidate, dict):
                            continue
                        if (str(candidate.get("provider") or "").strip() == direct_provider
                                and str(candidate.get("model") or "").strip() == direct_model):
                            continue
                        merged_candidates.append(deepcopy(candidate))
                entry["candidates"] = merged_candidates
        if not entry:
            roles.pop(name, None)
            continue
        roles[name] = entry
    merged = dict(routing)
    merged["providers"] = providers
    merged["roles"] = roles
    _write_routing_document(root, merged)
    for key, value in secrets_patch.items():
        if value is None or value == "":
            continue
        if not isinstance(key, str) or not KEY_RE.fullmatch(key):
            raise ValueError("invalid environment variable name")
        if not isinstance(value, str):
            raise ValueError("secret values must be text")
        set_env_value(root, key, value)
    return build_provider_editor_state(root)


# ---------------------------------------------------------------------------
# Dispatch markers and rule updates
# ---------------------------------------------------------------------------

def _state_dir(ws, *, create=False):
    root, exists = _workspace_path(ws)
    if not exists:
        if create:
            raise ValueError("workspace does not exist")
        return None
    directory = root / "state"
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        if not create:
            return None
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("unable to create state directory") from exc
        try:
            info = os.lstat(directory)
        except OSError as exc:
            raise ValueError("unable to inspect state directory") from exc
    except OSError as exc:
        raise ValueError("unable to inspect state directory") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("state directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("state path must be a directory")
    return directory


def _remove_regular_marker(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError("unable to inspect marker") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing non-regular marker")
    try:
        os.unlink(path)
    except OSError as exc:
        raise ValueError("unable to remove marker") from exc


def _write_dispatch_marker(ws, enabled: bool) -> None:
    directory = _state_dir(ws, create=True)
    marker = directory / "scout_dispatch.enabled"
    if enabled:
        _atomic_write_private(marker, b"enabled\n", 0o600)
    else:
        _remove_regular_marker(marker)


def sanitize_error_text(value, fallback: str = "dispatch update failed", limit: int = 300) -> str:
    """Return one-line user-facing error text with common credential shapes removed."""
    if isinstance(value, BaseException):
        name = type(value).__name__
        message = str(value).strip()
        value = f"{name}: {message}" if message else name
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(
        r"(?i)(?<![A-Za-z0-9])(api[ _-]?key|access[ _-]?token|refresh[ _-]?token|auth[ _-]?token|"
        r"private[ _-]?key|token|secret|password|passwd|authorization)(\s*[:=]\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1\2<redacted>",
        text,
    )
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted>", text)
    text = re.sub(
        r"\b(?:[a-z0-9]+[-_]){2,}(?:key|token|secret|password)\b",
        "<redacted>",
        text,
    )
    text = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b", "<redacted>", text)
    text = re.sub(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "<redacted>", text)
    text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<redacted>", text)
    text = re.sub(r"\bAIza[0-9A-Za-z_-]{20,}\b", "<redacted>", text)
    text = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
        "<redacted>",
        text,
    )
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    if not text:
        text = str(fallback or "")
    try:
        limit = max(1, int(limit))
    except (TypeError, ValueError):
        limit = 300
    return text if len(text) <= limit else text[: limit - 1] + "…"


_safe_error_text = sanitize_error_text


def _snapshot_optional_file(path: Path, label: str, limit: int = 2 * 1024 * 1024):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"unable to inspect {label}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"{label} must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{label} must be a regular file")
    if info.st_size > limit:
        raise ValueError(f"{label} is too large")
    return _read_regular_bytes(path, limit)


def _restore_optional_file(path: Path, original, label: str) -> None:
    if original is None:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError(f"unable to inspect {label}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{label} changed during rollback")
        os.unlink(path)
        return
    _atomic_write_private(path, original, 0o600)


def request_campaign_stop(ws) -> None:
    directory = _state_dir(ws, create=True)
    _atomic_write_private(directory / "campaign.stop", b"stop\n", 0o600)


def clear_campaign_stop(ws) -> None:
    directory = _state_dir(ws, create=False)
    if directory is None:
        return
    _remove_regular_marker(directory / "campaign.stop")


# Common aliases for callers that prefer marker wording.
write_stop_marker = request_campaign_stop
clear_stop_marker = clear_campaign_stop


def save_rules(ws, *, dispatch_enabled=None, allow_active_testing_default=None, cron_paused=None,
               max_scope_age_hours=None, max_concurrent_workers=None, discovery_lanes=None,
               max_leads_per_cycle=None, enabled_platforms=None) -> dict:
    """Update pipeline rules/platform toggles while preserving unrelated sections."""
    root = Path(ws).expanduser()
    for label, value in (("dispatch_enabled", dispatch_enabled),
                         ("allow_active_testing_default", allow_active_testing_default),
                         ("cron_paused", cron_paused)):
        if value is not None and type(value) is not bool:
            raise ValueError(f"{label} must be boolean")
    root, exists = _workspace_path(root)
    if not exists:
        raise ValueError("workspace does not exist")
    pipeline_doc = read_pipeline(root)
    pipe = dict(pipeline_doc.get("pipeline") or {}) if isinstance(pipeline_doc.get("pipeline"), dict) else {}
    discovery = dict(pipeline_doc.get("discovery") or {}) if isinstance(pipeline_doc.get("discovery"), dict) else {}
    concurrency = dict(pipeline_doc.get("concurrency") or {}) if isinstance(pipeline_doc.get("concurrency"), dict) else {}
    if allow_active_testing_default is not None:
        pipe["allow_active_testing_default"] = allow_active_testing_default
    if cron_paused is not None:
        pipe["cron_paused"] = cron_paused
    if max_scope_age_hours is not None:
        if isinstance(max_scope_age_hours, bool):
            raise ValueError("max_scope_age_hours must be numeric")
        try:
            hours = float(max_scope_age_hours)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("max_scope_age_hours must be numeric") from None
        if not math.isfinite(hours) or not 0 < hours <= 24:
            raise ValueError("max_scope_age_hours must be greater than 0 and at most 24")
        pipe["max_scope_age_hours"] = int(hours) if hours.is_integer() else hours
    if max_concurrent_workers is not None:
        if isinstance(max_concurrent_workers, bool):
            raise ValueError("max_concurrent_workers must be an integer")
        try:
            workers = int(max_concurrent_workers)
        except (TypeError, ValueError):
            raise ValueError("max_concurrent_workers must be an integer") from None
        if workers < 1:
            raise ValueError("max_concurrent_workers must be at least 1")
        concurrency["max_concurrent_workers"] = workers
    if max_leads_per_cycle is not None:
        if isinstance(max_leads_per_cycle, bool):
            raise ValueError("max_leads_per_cycle must be an integer")
        try:
            leads = int(max_leads_per_cycle)
        except (TypeError, ValueError):
            raise ValueError("max_leads_per_cycle must be an integer") from None
        if leads < 0:
            raise ValueError("max_leads_per_cycle must be zero or more")
        discovery["max_leads_per_cycle"] = leads
    if discovery_lanes is not None:
        if not isinstance(discovery_lanes, dict):
            raise ValueError("discovery_lanes must be a mapping")
        lanes = dict(discovery.get("lanes") or {}) if isinstance(discovery.get("lanes"), dict) else {}
        for lane, value in discovery_lanes.items():
            if not isinstance(lane, str) or not re.fullmatch(r"[A-Za-z0-9_]+", lane):
                raise ValueError("invalid discovery lane name")
            if type(value) is not bool:
                raise ValueError("discovery lane values must be boolean")
            lanes[lane] = value
        discovery["lanes"] = lanes
    platforms_update = None
    if enabled_platforms is not None:
        platforms_doc = read_platforms(root)
        platforms = dict(platforms_doc.get("platforms") or {}) if isinstance(platforms_doc.get("platforms"), dict) else {}
        if isinstance(enabled_platforms, dict):
            for name, value in enabled_platforms.items():
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("invalid platform name")
                if type(value) is not bool:
                    raise ValueError("platform enabled values must be boolean")
                entry = dict(platforms.get(name)) if isinstance(platforms.get(name), dict) else {}
                entry["enabled"] = value
                platforms[name] = entry
        elif isinstance(enabled_platforms, (list, tuple, set, frozenset)):
            wanted = set()
            for name in enabled_platforms:
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("invalid platform name")
                wanted.add(name)
            for name, entry in list(platforms.items()):
                if isinstance(entry, dict):
                    updated = dict(entry)
                    updated["enabled"] = name in wanted
                    platforms[name] = updated
            for name in wanted:
                if name not in platforms:
                    platforms[name] = {"enabled": True}
        else:
            raise ValueError("enabled_platforms must be a list or mapping")
        platforms_update = platforms

    pipeline_path = root / "config" / "pipeline.yaml"
    platforms_path = root / "config" / "platforms.yaml"
    original_pipeline = _snapshot_optional_file(pipeline_path, "pipeline configuration")
    original_platforms = None
    if platforms_update is not None:
        original_platforms = _snapshot_optional_file(platforms_path, "platforms configuration")
    marker_path = root / "state" / "scout_dispatch.enabled"
    original_marker = None
    if dispatch_enabled is not None:
        state_dir = _state_dir(root, create=False)
        if state_dir is not None:
            marker_path = state_dir / "scout_dispatch.enabled"
            original_marker = _snapshot_optional_file(marker_path, "dispatch marker", 64)
    try:
        write_pipeline(root, {"pipeline": pipe, "discovery": discovery, "concurrency": concurrency},
                       explicit_dispatch=True)
        if platforms_update is not None:
            write_platforms(root, {"platforms": platforms_update})
        if dispatch_enabled is not None:
            requested = bool(dispatch_enabled)
            try:
                from bounty_hunter import campaign
            except Exception as exc:
                raise ValueError(
                    "dispatch update unavailable: " + _safe_error_text(exc, "campaign helper unavailable")
                ) from exc
            setter = getattr(campaign, "set_dispatch", None)
            if not callable(setter):
                raise ValueError("dispatch update unavailable: campaign set_dispatch helper is missing")
            try:
                result = setter(root, requested)
            except Exception as exc:
                raise ValueError(
                    "dispatch update failed: " + _safe_error_text(exc, "campaign helper error")
                ) from exc
            if not isinstance(result, dict) or result.get("ok") is not True:
                detail = result.get("error") if isinstance(result, dict) else None
                raise ValueError(
                    "dispatch update failed: " + _safe_error_text(detail, "dispatch verification failed")
                )
            if "dispatch_enabled" in result and bool(result.get("dispatch_enabled")) != requested:
                raise ValueError("dispatch update failed: verification mismatch")
    except Exception as exc:
        rollback_errors = []
        for path, original, label, touched in (
            (pipeline_path, original_pipeline, "pipeline configuration", True),
            (platforms_path, original_platforms, "platforms configuration", platforms_update is not None),
            (marker_path, original_marker, "dispatch marker", dispatch_enabled is not None),
        ):
            if not touched:
                continue
            try:
                _restore_optional_file(path, original, label)
            except Exception as rollback_exc:
                rollback_errors.append(f"{label}: " + _safe_error_text(rollback_exc, "rollback failed"))
        if rollback_errors:
            detail = _safe_error_text(exc, "rules update failed")
            raise ValueError("rules update failed: " + detail +
                             "; rollback failed: " + "; ".join(rollback_errors)) from exc
        raise
    final_dispatch = (
        bool(dispatch_enabled) if dispatch_enabled is not None
        else bool(pipe.get("dispatch_enabled", False))
    )
    return {
        "ok": True,
        "dispatch_enabled": final_dispatch,
        "allow_active_testing_default": bool(pipe.get("allow_active_testing_default", False)),
        "cron_paused": bool(pipe.get("cron_paused", True)),
        "discovery_lanes": dict(discovery.get("lanes") or {}),
        "platforms_enabled": sorted(
            name for name, entry in (platforms_update or {}).items()
            if isinstance(entry, dict) and entry.get("enabled", True)
        ) if platforms_update is not None else [],
    }


# ---------------------------------------------------------------------------
# Initialization and status
# ---------------------------------------------------------------------------

def workspace_initialized(ws) -> bool:
    try:
        root, exists = _workspace_path(ws)
    except ValueError:
        return False
    if not exists:
        return False
    directory = root / "config"
    try:
        info = os.lstat(directory)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return False
    for name in ("routing.yaml", "pipeline.yaml", "platforms.yaml"):
        try:
            file_info = os.lstat(directory / name)
        except OSError:
            return False
        if stat.S_ISLNK(file_info.st_mode) or not stat.S_ISREG(file_info.st_mode):
            return False
    return True


def _fallback_status(ws, error: str | None = None) -> dict:
    root = Path(ws).expanduser()
    result = {
        "workspace": str(root),
        "fallback": True,
        "status_unavailable": True,
        "initialized": workspace_initialized(root),
        "ready": False,
        "config": {"failures": 0, "warnings": 0},
        "providers": [],
        "roles": {},
        "missing_env": [],
        "controls": {"dispatch": "Unknown", "scheduled": "Unknown", "testing": "Unknown"},
        "dispatch_gate": "Blocked",
        "dispatch_marker": "Unknown",
        "tasks_by_status": {},
        "tasks_total": 0,
        "cases_total": 0,
        "programs_total": 0,
        "programs_cash_paying": 0,
        "daily_spend_usd": 0.0,
        "recent_tasks": [],
        "findings": [],
        "campaign": {"running": False, "cycle": 0, "started_at": None, "updated_at": None,
                     "heartbeat_age_seconds": None, "stop_requested": False},
        "log_tail": [],
    }
    if error:
        result["error"] = error
    try:
        from bounty_hunter.core import diagnostics
        report = diagnostics.status(root, include_controls=True)
        config = report.get("configuration") if isinstance(report.get("configuration"), dict) else {}
        controls = config.get("controls") if isinstance(config.get("controls"), dict) else {}
        dispatch = config.get("dispatch") if isinstance(config.get("dispatch"), dict) else {}
        failures = int(config.get("failures", 0) or 0)
        warnings = int(config.get("warnings", 0) or 0)
        editor = build_provider_editor_state(root)
        providers = editor.get("providers") if isinstance(editor.get("providers"), list) else []
        roles = editor.get("roles") if isinstance(editor.get("roles"), dict) else {}
        missing_env = editor.get("missing_env") if isinstance(editor.get("missing_env"), list) else []
        referenced = [
            item for item in providers
            if isinstance(item, dict) and item.get("referenced", True)
        ]
        providers_ready = bool(referenced) and all(
            item.get("local") or item.get("configured")
            for item in referenced
        )
        ready = bool(result["initialized"] and report.get("healthy") and failures == 0
                     and editor.get("failures", 1) == 0 and providers_ready and roles)
        result.update({
            "healthy": bool(report.get("healthy")),
            "config": {"failures": failures, "warnings": warnings,
                       "diagnostics": editor.get("diagnostics", [])},
            "providers": providers,
            "roles": roles,
            "missing_env": missing_env,
            "sample_routing": bool(editor.get("sample_routing")),
            "config_diagnostics": editor.get("diagnostics")
            if isinstance(editor.get("diagnostics"), list) else [],
            "controls": controls,
            "dispatch_gate": dispatch.get("effective", "Unknown"),
            "dispatch_marker": dispatch.get("marker", "Unknown"),
            "diagnostics": report,
            "ready": ready,
            "status_unavailable": bool(error),
        })
    except Exception:
        result["status_unavailable"] = True
        result["error"] = error or "workspace status unavailable"
    return result


def workspace_status(ws) -> dict:
    """Read-only status used by the GUI; never raises."""
    try:
        root = Path(ws).expanduser()
    except Exception:
        return {"workspace": "", "ready": False, "error": "workspace status unavailable"}
    try:
        import importlib
        campaign = importlib.import_module("bounty_hunter.campaign")
    except ImportError:
        return _fallback_status(root)
    except Exception:
        return _fallback_status(root, "campaign status unavailable")
    for name in ("campaign_status", "status", "get_status"):
        status_fn = getattr(campaign, name, None)
        if not callable(status_fn):
            continue
        try:
            status = status_fn(root)
        except Exception:
            continue
        if isinstance(status, dict):
            return status
    return _fallback_status(root, "campaign status unavailable")
