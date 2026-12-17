"""Portable YAML/JSON configuration loader and fail-closed validator."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional


@dataclass(frozen=True)
class ConfigDiagnostic:
    """Single validation diagnostic surfaced by ``bounty-hunter doctor``."""

    level: str  # "ok" | "warn" | "fail"
    file: str
    message: str


@dataclass
class LoadedConfig:
    """Resolved workspace configuration across pipeline, routing, platforms, harnesses, sandboxes."""

    workspace: Path
    config_dir: Path
    pipeline: dict[str, Any] = field(default_factory=dict)
    routing: dict[str, Any] = field(default_factory=dict)
    platforms: dict[str, Any] = field(default_factory=dict)
    harnesses: dict[str, Any] = field(default_factory=dict)
    sandboxes: dict[str, Any] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)

    @property
    def max_concurrent_workers(self) -> int:
        conc = self.pipeline.get("concurrency") or {}
        try:
            return max(1, int(conc.get("max_concurrent_workers", 4)))
        except (TypeError, ValueError):
            return 4

    @property
    def min_free_ram_mb_per_worker(self) -> int:
        conc = self.pipeline.get("concurrency") or {}
        try:
            return max(128, int(conc.get("min_free_ram_mb_per_worker", 768)))
        except (TypeError, ValueError):
            return 768

    @property
    def poll_interval_seconds(self) -> float:
        pipe = self.pipeline.get("pipeline") or {}
        try:
            return max(0.5, float(pipe.get("poll_interval_seconds", 5.0)))
        except (TypeError, ValueError):
            return 5.0

    def budget_scaler_kwargs(self) -> dict[str, int]:
        bt = self.pipeline.get("budget_tiers") or {}
        t0 = bt.get("tier_0_quick_screen") or {}
        t1 = bt.get("tier_1_deep_exploration") or {}
        t2 = bt.get("tier_2_poc_confirmation") or {}
        t3 = bt.get("tier_3_fix_and_report") or {}
        t0_turns = int(t0.get("max_turns", 12))
        t1_turns = int(t1.get("max_turns", 30))
        t2_turns = int(t2.get("max_turns", 50))
        t3_turns = int(t3.get("max_turns", 40))
        return {
            "tier0_seconds": int(t0.get("duration_seconds", 420)),
            "tier0_turns": t0_turns,
            "tier1_extension_seconds": int(t1.get("extension_seconds", 900)),
            "tier1_extra_turns": max(1, t1_turns - t0_turns) if t1_turns > t0_turns else t1_turns,
            "tier2_extension_seconds": int(t2.get("extension_seconds", 2100)),
            "tier2_extra_turns": max(1, t2_turns - t1_turns) if t2_turns > t1_turns else t2_turns,
            "tier3_extension_seconds": int(t3.get("extension_seconds", 1800)),
            "tier3_extra_turns": max(1, t3_turns),
        }


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "~", "None"):
        return None
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if val.startswith("{") and val.endswith("}"):
        try:
            return json.loads(val)
        except ValueError:
            return {}
    try:
        if val.startswith("0") and len(val) > 1 and val[1].isdigit():
            return val
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _stdlib_yaml_load(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML subset parser used only when PyYAML is not installed."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {}

    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        indent, content = lines[idx]
        if content.startswith("- "):
            items: list[Any] = []
            while idx < len(lines) and lines[idx][0] == indent and lines[idx][1].startswith("- "):
                item_text = lines[idx][1][2:].strip()
                idx += 1
                if ":" in item_text and not item_text.startswith(("'", '"', "http://", "https://")):
                    k, _, v = item_text.partition(":")
                    obj: dict[str, Any] = {}
                    v = v.strip()
                    if v:
                        obj[k.strip()] = _parse_scalar(v)
                    else:
                        sub, idx = parse_block(idx, indent + 2)
                        obj[k.strip()] = sub
                    while idx < len(lines) and lines[idx][0] > indent:
                        sub_ind, sub_line = lines[idx]
                        if sub_line.startswith("- "):
                            break
                        sk, _, sv = sub_line.partition(":")
                        idx += 1
                        sv = sv.strip()
                        if sv:
                            obj[sk.strip()] = _parse_scalar(sv)
                        else:
                            nested, idx = parse_block(idx, sub_ind + 1)
                            obj[sk.strip()] = nested
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            cur_ind, cur_line = lines[idx]
            if cur_ind < min_indent or cur_ind != indent:
                break
            if cur_line.startswith("- "):
                break
            key, sep, val = cur_line.partition(":")
            if not sep:
                idx += 1
                continue
            key = key.strip()
            val = val.strip()
            idx += 1
            if val:
                mapping[key] = _parse_scalar(val)
            else:
                if idx < len(lines) and lines[idx][0] > cur_ind:
                    nested, idx = parse_block(idx, lines[idx][0])
                    mapping[key] = nested
                else:
                    mapping[key] = {}
        return mapping, idx

    result, _ = parse_block(0, 0)
    return result if isinstance(result, dict) else {}


def load_yaml_file(path: Path | str) -> dict[str, Any]:
    """Load a YAML or JSON mapping file, falling back to stdlib if PyYAML is absent."""
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"refusing symlink config file: {p}")
    text = p.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]

        data = yaml.safe_load(text) or {}
    except ImportError:
        data = _stdlib_yaml_load(text)
    if not isinstance(data, Mapping):
        raise ValueError(f"config file {p} must decode to a mapping")
    return dict(data)


def default_repo_root() -> Path:
    """Locate the repository root containing ``config/``."""
    return Path(__file__).resolve().parents[3]


def _resolve_config_file(
    name: str,
    *,
    workspace: Path,
    repo_root: Path,
    allow_example_fallback: bool,
) -> tuple[Optional[Path], str]:
    candidates = [
        (workspace / "config" / f"{name}.yaml", "workspace"),
        (workspace / "config" / f"{name}.json", "workspace"),
        (repo_root / "config" / f"{name}.yaml", "repo"),
    ]
    if allow_example_fallback:
        candidates.append((workspace / "config" / f"{name}.example.yaml", "workspace-example"))
        candidates.append((repo_root / "config" / f"{name}.example.yaml", "repo-example"))
    for path, label in candidates:
        if path.is_file() and not path.is_symlink():
            return path, f"{label}:{path}"
    return None, "default"


def load_workspace_config(
    workspace: Path | str,
    *,
    repo_root: Optional[Path] = None,
    allow_example_fallback: bool = True,
) -> LoadedConfig:
    """Load all v3 config files for *workspace* with deterministic precedence."""
    ws = Path(workspace).expanduser().resolve()
    root = (repo_root or default_repo_root()).resolve()
    cfg_dir = ws / "config" if (ws / "config").is_dir() else root / "config"
    loaded = LoadedConfig(workspace=ws, config_dir=cfg_dir)

    for section in ("pipeline", "routing", "platforms", "harnesses", "sandboxes"):
        path, source = _resolve_config_file(
            section,
            workspace=ws,
            repo_root=root,
            allow_example_fallback=allow_example_fallback,
        )
        loaded.sources[section] = source
        if path is not None:
            setattr(loaded, section, load_yaml_file(path))
    return loaded


def _check_safe_prompt_relpath(raw: str, *, config_dir: Path, workspace: Path) -> Optional[str]:
    text = str(raw or "").strip()
    if not text:
        return "empty prompt file path"
    p = Path(text)
    if p.is_absolute() or ".." in p.parts:
        return f"prompt path must be relative without '..': {raw!r}"
    for root in (workspace / "prompts", workspace / "config" / "prompts", config_dir / "prompts", config_dir):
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
) -> list[ConfigDiagnostic]:
    """Validate workspace/repo YAML configs without ever exposing secret values."""
    ws = Path(workspace).expanduser().resolve()
    root = (repo_root or default_repo_root()).resolve()
    environ = env if env is not None else os.environ
    diags: list[ConfigDiagnostic] = []

    try:
        cfg = load_workspace_config(ws, repo_root=root, allow_example_fallback=True)
    except Exception as exc:  # noqa: BLE001
        return [ConfigDiagnostic("fail", "config", f"failed to parse configuration: {exc}")]

    # 1. Pipeline safety ceilings (never allow loosening > 24h freshness)
    pipe = cfg.pipeline.get("pipeline") or {}
    for key in ("max_scope_age_hours", "max_review_age_hours", "max_approval_age_hours"):
        if key in pipe:
            try:
                val = float(pipe[key])
            except (TypeError, ValueError):
                diags.append(ConfigDiagnostic("fail", "pipeline", f"{key} must be numeric, got {pipe[key]!r}"))
                continue
            if val <= 0 or val > 24:
                diags.append(ConfigDiagnostic("fail", "pipeline", f"{key}={val} violates 24h fail-closed ceiling"))

    # Validate job prompt_files if declared
    jobs = cfg.pipeline.get("jobs") or {}
    if isinstance(jobs, Mapping):
        for job_name, jcfg in jobs.items():
            if not isinstance(jcfg, Mapping):
                continue
            for pf in jcfg.get("prompt_files") or ():
                err = _check_safe_prompt_relpath(str(pf), config_dir=cfg.config_dir, workspace=ws)
                if err:
                    diags.append(ConfigDiagnostic("warn", "pipeline", f"job {job_name!r}: {err}"))

    # 2. Routing integrity: providers, roles, escalate_to, exclude_family_of_role, env keys
    providers = cfg.routing.get("providers") or {}
    roles = cfg.routing.get("roles") or {}
    if not providers:
        diags.append(ConfigDiagnostic("warn", "routing", "no providers configured"))
    if not roles:
        diags.append(ConfigDiagnostic("warn", "routing", "no roles configured"))

    referenced_providers: set[str] = set()
    for role_name, rcfg in roles.items():
        if not isinstance(rcfg, Mapping):
            diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} must be a mapping"))
            continue
        prov = rcfg.get("provider")
        if prov:
            referenced_providers.add(str(prov))
            if str(prov) not in providers:
                diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} references unknown provider {prov!r}"))
        for cand in (rcfg.get("candidates") or ()):
            if isinstance(cand, Mapping) and cand.get("provider"):
                cp = str(cand["provider"])
                referenced_providers.add(cp)
                if cp not in providers:
                    diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} candidate references unknown provider {cp!r}"))
        for fb in (rcfg.get("fallbacks") or ()):
            if isinstance(fb, Mapping) and fb.get("provider"):
                fp = str(fb["provider"])
                referenced_providers.add(fp)
                if fp not in providers:
                    diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} fallback references unknown provider {fp!r}"))
        esc = rcfg.get("escalate_to")
        if esc and str(esc) not in roles:
            diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} escalate_to={esc!r} is not a defined role"))
        excl = rcfg.get("exclude_family_of_role")
        if excl and str(excl) not in roles:
            diags.append(ConfigDiagnostic("fail", "routing", f"role {role_name!r} exclude_family_of_role={excl!r} is not a defined role"))
        for pf in rcfg.get("prompt_files") or ():
            err = _check_safe_prompt_relpath(str(pf), config_dir=cfg.config_dir, workspace=ws)
            if err:
                diags.append(ConfigDiagnostic("warn", "routing", f"role {role_name!r}: {err}"))

    # Check API key env presence for referenced non-local providers (never print values!)
    for pname in sorted(referenced_providers):
        pcfg = providers.get(pname)
        if not isinstance(pcfg, Mapping):
            continue
        if pcfg.get("local"):
            continue
        env_name = str(pcfg.get("api_key_env") or "").strip()
        if env_name and not str(environ.get(env_name, "")).strip():
            diags.append(
                ConfigDiagnostic(
                    "warn",
                    "routing",
                    f"provider {pname!r} expects env var {env_name} (currently unset)",
                )
            )

    # Second opinion distinct family check
    so_cfg = roles.get("second_opinion")
    if isinstance(so_cfg, Mapping):
        cands = so_cfg.get("candidates") or []
        fams = set()
        for c in cands:
            if isinstance(c, Mapping):
                fam = str(c.get("family") or (providers.get(str(c.get("provider")), {}) or {}).get("family") or "").strip().lower()
                if fam:
                    fams.add(fam)
        min_fams = int(so_cfg.get("min_distinct_families", 2))
        if len(fams) < min_fams:
            diags.append(
                ConfigDiagnostic(
                    "fail",
                    "routing",
                    f"second_opinion has {len(fams)} distinct candidate families ({sorted(fams)}), needs >= {min_fams}",
                )
            )

    # 3. Platforms check
    pay = cfg.platforms.get("payability") or {}
    currencies = pay.get("accepted_payout_currencies") or []
    if pay and not currencies:
        diags.append(ConfigDiagnostic("fail", "platforms", "payability.accepted_payout_currencies must be non-empty"))
    plats = cfg.platforms.get("platforms") or {}
    enabled_plats = [k for k, v in plats.items() if isinstance(v, Mapping) and v.get("enabled", True)]
    if plats and not enabled_plats:
        diags.append(ConfigDiagnostic("warn", "platforms", "no bug-bounty platforms are enabled"))

    if not diags:
        diags.append(
            ConfigDiagnostic(
                "ok",
                "config",
                f"all configs valid ({len(providers)} providers, {len(roles)} roles, {len(enabled_plats)} enabled platforms)",
            )
        )
    return diags
