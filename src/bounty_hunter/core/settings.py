"""Configuration data and resolution. Keep maintenance independent of integrations."""

from dataclasses import dataclass, field
from pathlib import Path
import stat
from typing import Any, Optional

from .config_io import load_yaml_file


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


def default_repo_root() -> Path:
    """Locate the repository root containing ``config/``."""
    package = Path(__file__).resolve().parents[1]
    root = package.parent.parent
    if package.parent.name == "src" and (root / "pyproject.toml").is_file():
        return root
    # An installed wheel must never discover configuration from the venv parent.
    return package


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
    ]
    if repo_root != workspace:
        candidates.append((repo_root / "config" / f"{name}.yaml", "repo"))
    if allow_example_fallback:
        candidates.append((workspace / "config" / f"{name}.example.yaml", "workspace-example"))
        if repo_root != workspace:
            candidates.append((repo_root / "config" / f"{name}.example.yaml", "repo-example"))
    for path, label in candidates:
        if path.is_file() and not path.is_symlink():
            return path, f"{label}:{path}"
    return None, "default"


def load_workspace_config(
    workspace: Path | str,
    *,
    repo_root: Optional[Path] = None,
    allow_example_fallback: bool | None = None,
) -> LoadedConfig:
    """Use packaged safety defaults. True opts into examples, False disables all fallbacks."""
    ws = Path(workspace).expanduser().resolve()
    root = ws if allow_example_fallback is False else (repo_root or default_repo_root()).resolve()
    return _load(ws, root, allow_example_fallback, ("pipeline", "routing", "platforms", "harnesses", "sandboxes"))


def load_maintenance_config(workspace: Path) -> LoadedConfig:
    """Restrict local diagnostics to the operator-selected workspace."""
    ws = workspace.resolve()
    sections = ("pipeline", "routing", "platforms")
    directory = ws / "config"
    try:
        mode = directory.lstat().st_mode
    except FileNotFoundError:
        # Maintenance never searches outside the workspace for overrides.
        loaded = LoadedConfig(workspace=ws, config_dir=directory, sources=dict.fromkeys(sections, "default"))
        _load_packaged_pipeline(loaded)
        return loaded
    if not stat.S_ISDIR(mode):
        raise ValueError("invalid config directory")
    for section in ("routing", "platforms"):  # _load checks both pipeline files.
        for suffix in (".yaml", ".json"):
            path = directory / (section + suffix)
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError("invalid config file")
    return _load(ws, ws, None, sections)


def _load_packaged_pipeline(loaded: LoadedConfig) -> None:
    # Both distributions install the defaults alongside the core package.
    path = Path(__file__).parent.parent / "defaults" / "pipeline.example.json"
    if not path.is_file():
        raise FileNotFoundError("Missing packaged pipeline safety defaults")
    loaded.pipeline = load_yaml_file(path)
    loaded.sources["pipeline"] = "package:pipeline.example.json"


def _load(ws: Path, root: Path, allow_example_fallback: bool | None, sections: tuple[str, ...]) -> LoadedConfig:
    cfg_dir = ws / "config" if (ws / "config").is_dir() else root / "config"
    loaded = LoadedConfig(workspace=ws, config_dir=cfg_dir)

    for section in sections:
        if section == "pipeline":
            candidates = [ws / "config" / ("pipeline." + ext) for ext in ("json", "yaml")]
            if (ws / "config").is_symlink() or any(p.is_symlink() or (p.exists() and not p.is_file()) for p in candidates):
                raise ValueError("invalid pipeline configuration path")
            if all(p.exists() for p in candidates):
                raise ValueError("ambiguous pipeline settings")
        path, source = _resolve_config_file(
            section,
            workspace=ws,
            repo_root=ws if section == "pipeline" and allow_example_fallback is not True else root,
            allow_example_fallback=allow_example_fallback is True,
        )
        if section == "pipeline" and path is None and allow_example_fallback is not False:
            _load_packaged_pipeline(loaded)
            continue
        loaded.sources[section] = source
        if path is not None:
            setattr(loaded, section, load_yaml_file(path))
    return loaded
