"""Validation and the public configuration API."""

import hashlib
import importlib
import os
import stat
from pathlib import Path
from typing import Mapping, Optional

from .capabilities import capability_counts
from .policy import limits
from .config_io import _stdlib_yaml_load, load_yaml_file
from .settings import ConfigDiagnostic, LoadedConfig, default_repo_root, load_workspace_config

# Exact byte hashes of sample routing files shipped in earlier releases. Those
# workspaces keep their sample assignments but do not warn about sample keys.
_LEGACY_SAMPLE_ROUTING_SHA256 = frozenset({
    "56d50da01414403a102dc39cfc3ae969cd06223ffa17447cdade70922388703a",
    "b857c86d9ff83303c0f35ef4a23c480abcdb9a51a17ab291acfc26bf74bb3c8c",
})


def is_legacy_sample_routing(workspace: Path) -> bool:
    """Return True only for an untouched sample routing file from an older release."""
    config_dir = Path(workspace) / "config"
    for name in ("routing.yaml", "routing.json"):
        path = config_dir / name
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            continue
        if digest in _LEGACY_SAMPLE_ROUTING_SHA256:
            return True
    return False


def _validation_environ(workspace: Path, env: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    """Combine workspace .env with os.environ unless an explicit env was supplied."""
    if env is not None:
        return env
    try:
        # Imported lazily so maintenance dependency inventories stay explicit.
        env_module = importlib.import_module(".env", __package__)
        workspace_env = env_module.read_workspace_env(workspace)
    except (OSError, ValueError, ImportError):
        workspace_env = {}
    if not workspace_env:
        return os.environ
    combined = dict(workspace_env)
    combined.update(os.environ)
    return combined


def _check_safe_prompt_relpath(raw: str, *, config_dir: Path, workspace: Path) -> Optional[str]:
    text = str(raw or "").strip()
    if not text:
        return "empty prompt file path"
    p = Path(text)
    if p.is_absolute() or ".." in p.parts:
        return f"prompt path must be relative without '..': {raw!r}"
    roots = (
        workspace / "prompts",
        workspace / "config" / "prompts",
        config_dir / "prompts",
        config_dir,
        default_repo_root() / "config" / "prompts",
    )
    for root in roots:
        cand = (root / p)
        if cand.is_symlink():
            return f"prompt path refuses symlink: {cand}"
        if cand.is_file():
            try:
                cand.resolve(strict=True).relative_to(root.resolve(strict=True))
                return None
            except (OSError, ValueError):
                return f"prompt path escapes allowed root: {raw!r}"
    return f"prompt file not found: {raw!r}"


def validate_configs(
    workspace: Path | str,
    *,
    repo_root: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
    allow_example_fallback: bool | None = None,
) -> list[ConfigDiagnostic]:
    """Validate workspace/repo YAML configs without ever exposing secret values."""
    ws = Path(workspace).expanduser().resolve()
    root = (repo_root or default_repo_root()).resolve()
    try:
        cfg = load_workspace_config(ws, repo_root=root, allow_example_fallback=allow_example_fallback)
    except Exception:
        # A YAML exception may include entire lines of private configuration.
        return [ConfigDiagnostic("fail", "config", "failed to parse configuration")]
    return validate_loaded(cfg, env=env)


def validate_loaded(cfg: LoadedConfig, *, env: Optional[Mapping[str, str]] = None) -> list[ConfigDiagnostic]:
    """Validate a single consistent configuration snapshot."""
    diagnostics, _ = inspect_loaded(cfg, env=env)
    return diagnostics


def inspect_loaded(
    cfg: LoadedConfig, *, env: Optional[Mapping[str, str]] = None
) -> tuple[list[ConfigDiagnostic], dict[str, int] | None]:
    """Collect diagnostics and aggregate provider counts in one validation pass."""
    try:
        counts = capability_counts(cfg.routing)
    except ValueError as exc:
        return [ConfigDiagnostic("fail", "routing", str(exc))], None
    error = _shape_error(cfg)
    if error:
        return [error], counts

    diagnostics = _validate_pipeline(cfg)
    diagnostics.extend(_validate_routing(cfg, _validation_environ(cfg.workspace, env)))
    platform_checks, enabled = _validate_platforms(cfg.platforms)
    diagnostics.extend(platform_checks)
    if not diagnostics:
        roles = len(cfg.routing.get("roles", {}))
        summary = f"all configs valid ({counts['declared']} providers, {roles} roles, {enabled} enabled platforms)"
        diagnostics.append(ConfigDiagnostic("ok", "config", summary))
    return diagnostics, counts


def _shape_error(cfg: LoadedConfig) -> ConfigDiagnostic | None:
    for section, key in (("pipeline", "pipeline"), ("pipeline", "jobs"), ("routing", "roles"),
                         ("platforms", "payability"), ("platforms", "platforms")):
        if not isinstance(getattr(cfg, section).get(key, {}), Mapping):
            return ConfigDiagnostic("fail", section, f"{key} must be a mapping")
    for role in cfg.routing.get("roles", {}).values():
        if not isinstance(role, Mapping):
            continue  # Report individual malformed roles together in _validate_routing.
        for key in ("candidates", "fallbacks", "prompt_files"):
            if key in role and not isinstance(role[key], (list, tuple)):
                return ConfigDiagnostic("fail", "routing", f"{key} must be a list")
    return None


def _prompt_warnings(cfg: LoadedConfig, paths, section: str, owner: str) -> list[ConfigDiagnostic]:
    warnings = []
    for path in paths:
        error = _check_safe_prompt_relpath(str(path), config_dir=cfg.config_dir, workspace=cfg.workspace)
        if error:
            warnings.append(ConfigDiagnostic("warn", section, f"{owner}: {error}"))
    return warnings


def _validate_pipeline(cfg: LoadedConfig) -> list[ConfigDiagnostic]:
    diagnostics = []
    try:
        limits(cfg)
    except ValueError as exc:
        diagnostics.append(ConfigDiagnostic("fail", "pipeline", str(exc)))

    for name, job in cfg.pipeline.get("jobs", {}).items():
        if not isinstance(job, Mapping):
            diagnostics.append(ConfigDiagnostic("fail", "pipeline", "job must be a mapping"))
            continue
        paths = job.get("prompt_files", [])
        if not isinstance(paths, (list, tuple)):
            diagnostics.append(ConfigDiagnostic("fail", "pipeline", "prompt_files must be a list"))
            continue
        diagnostics.extend(_prompt_warnings(cfg, paths, "pipeline", f"job {name!r}"))
    return diagnostics


def _provider_references(role: Mapping):
    if role.get("provider"):
        yield "", role["provider"]
    for key, label in (("candidates", " candidate"), ("fallbacks", " fallback")):
        for entry in role.get(key, ()):
            if isinstance(entry, Mapping) and entry.get("provider"):
                yield label, str(entry["provider"])


def role_has_assignments(role: object) -> bool:
    """Return True only when *role* actually assigns a provider/model/family/candidate/fallback."""
    if not isinstance(role, Mapping):
        return False
    if role.get("provider") or role.get("model") or role.get("family"):
        return True
    for key in ("candidates", "fallbacks"):
        entries = role.get(key)
        if isinstance(entries, Mapping):
            if entries:
                return True
        elif isinstance(entries, (list, tuple)) and entries:
            return True
    return False


# Backwards-compatible private alias used by validation internals.
_role_has_assignments = role_has_assignments


def routing_roles(routing: object) -> Mapping:
    """Extract the role mapping from a routing mapping or ``LoadedConfig``."""
    if not isinstance(routing, Mapping):
        routing = getattr(routing, "routing", None)
    if not isinstance(routing, Mapping):
        return {}
    roles = routing.get("roles")
    return roles if isinstance(roles, Mapping) else {}


def role_is_assigned(routing: object, role_name: str) -> bool:
    """Return True iff *role_name* has real assignments in *routing* config."""
    return role_has_assignments(routing_roles(routing).get(role_name))


def second_opinion_is_assigned(routing: object) -> bool:
    """Return True iff ``second_opinion`` is explicitly assigned in routing config."""
    return role_is_assigned(routing, "second_opinion")


def _routing_has_assignments(roles: Mapping) -> bool:
    return any(
        _role_has_assignments(role)
        for role in roles.values()
        if isinstance(role, Mapping)
    )


def _validate_routing(cfg: LoadedConfig, environ: Mapping[str, str]) -> list[ConfigDiagnostic]:
    providers = cfg.routing.get("providers", {})
    roles = cfg.routing.get("roles", {})
    diagnostics = []
    has_assignments = _routing_has_assignments(roles)
    unassigned = not providers and not has_assignments
    legacy_sample = is_legacy_sample_routing(cfg.workspace)
    if not providers and not unassigned:
        diagnostics.append(ConfigDiagnostic("warn", "routing", "no providers configured"))
    if not roles and not unassigned:
        diagnostics.append(ConfigDiagnostic("warn", "routing", "no roles configured"))

    referenced = set()
    for name, role in roles.items():
        if not isinstance(role, Mapping):
            diagnostics.append(ConfigDiagnostic("fail", "routing", f"role {name!r} must be a mapping"))
            continue
        for label, provider in _provider_references(role):
            referenced.add(str(provider))
            if str(provider) not in providers:
                msg = f"role {name!r}{label} references unknown provider {provider!r}"
                diagnostics.append(ConfigDiagnostic("fail", "routing", msg))
        for key in ("escalate_to", "exclude_family_of_role"):
            target = role.get(key)
            if target and str(target) not in roles:
                msg = f"role {name!r} {key}={target!r} is not a defined role"
                diagnostics.append(ConfigDiagnostic("fail", "routing", msg))
        paths = role.get("prompt_files", ())
        diagnostics.extend(_prompt_warnings(cfg, paths, "routing", f"role {name!r}"))

    for name in sorted(referenced):
        provider = providers.get(name)
        if not provider or provider.get("local"):
            continue
        key = str(provider.get("api_key_env") or "").strip()
        if legacy_sample:
            continue
        if key and not str(environ.get(key, "")).strip():
            msg = f"provider {name!r} expects env var {key} (currently unset)"
            diagnostics.append(ConfigDiagnostic("warn", "routing", msg))
    opinion = roles.get("second_opinion")
    if isinstance(opinion, Mapping) and _role_has_assignments(opinion):
        diagnostics.extend(_validate_families(opinion, providers))
    return diagnostics


def _validate_families(role: Mapping, providers: Mapping) -> list[ConfigDiagnostic]:
    families = set()

    def add_family(entry: Mapping) -> None:
        provider = providers.get(str(entry.get("provider")), {})
        if not isinstance(provider, Mapping):
            provider = {}
        family = str(entry.get("family") or provider.get("family") or "").strip().lower()
        if family:
            families.add(family)

    if role.get("provider") or role.get("family"):
        add_family(role)
    for candidate in role.get("candidates", ()):
        if isinstance(candidate, Mapping):
            add_family(candidate)
    diagnostics = []
    minimum = role.get("min_distinct_families", 2)
    if type(minimum) is not int or minimum < 2:
        diagnostics.append(ConfigDiagnostic("fail", "routing", "min_distinct_families must be an integer >= 2"))
        minimum = 2
    if len(families) < minimum:
        msg = f"second_opinion has {len(families)} distinct model families ({sorted(families)}), needs >= {minimum}"
        diagnostics.append(ConfigDiagnostic("fail", "routing", msg))
    return diagnostics


def _validate_platforms(config: Mapping) -> tuple[list[ConfigDiagnostic], int]:
    diagnostics = []
    pay = config.get("payability", {})
    if pay and not pay.get("accepted_payout_currencies"):
        msg = "payability.accepted_payout_currencies must be non-empty"
        diagnostics.append(ConfigDiagnostic("fail", "platforms", msg))
    platforms = config.get("platforms", {})
    enabled = sum(1 for p in platforms.values() if isinstance(p, Mapping) and p.get("enabled", True))
    if platforms and not enabled:
        diagnostics.append(ConfigDiagnostic("warn", "platforms", "no bug-bounty platforms are enabled"))
    return diagnostics, enabled
