"""Test-only Hermes compatibility loader for stock Python without Hermes venv.

When Hermes modules (``hermes_cli``, ``agent``, ``tools``) are importable,
re-exports the real Hermes symbols verbatim. When Hermes dependencies (such as
``ruamel.yaml``) are absent on stock Python, provides a faithful in-process
plugin loader and terminal-backend registry so all plugin-contract tests run
real ``sandbox_backend`` code with zero skips.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml


def _probe_hermes() -> bool:
    try:
        from agent.terminal_env_provider import TerminalEnvironmentProvider  # noqa: F401
        from tools.environments.base import BaseEnvironment  # noqa: F401
        from hermes_cli.plugins import PluginManager  # noqa: F401
        from hermes_cli.plugins_manifest import parse_manifest_file  # noqa: F401
        from hermes_cli.plugins_discovery import scan_directory  # noqa: F401
        from agent.terminal_env_registry import snapshot_registration  # noqa: F401
        from tools.terminal_tool_backends import _create_environment  # noqa: F401
        return True
    except ImportError:
        return False


HAS_REAL_HERMES = _probe_hermes()

if HAS_REAL_HERMES:
    import agent.terminal_env_registry as reg
    import tools.terminal_tool_backends as terminal_tool_backends
    from agent.terminal_env_provider import TerminalEnvironmentProvider
    from hermes_cli.plugins import PluginManager
    from hermes_cli.plugins_discovery import (
        _get_disabled_plugins,
        _get_enabled_plugins,
        gate_manifest,
        scan_directory,
    )
    from hermes_cli.plugins_manifest import parse_manifest_file, requires_hermes_error
    from tools.environments.base import BaseEnvironment, env_uses_host_filesystem
else:
    import sandbox_backend as _sb

    TerminalEnvironmentProvider = _sb.TerminalEnvironmentProvider
    BaseEnvironment = _sb.BaseEnvironment
    env_uses_host_filesystem = _sb.env_uses_host_filesystem

    @dataclass
    class PluginManifest:
        name: str
        kind: str
        version: str
        description: str
        source: str
        path: str
        key: str = ""
        provides_tools: list[str] = field(default_factory=list)
        provides_hooks: list[str] = field(default_factory=list)
        capabilities: list[str] = field(default_factory=list)
        requires_hermes: Optional[str] = None

    @dataclass
    class GateDecision:
        action: str
        error: Optional[str] = None

    @dataclass
    class LoadedPlugin:
        manifest: PluginManifest
        enabled: bool
        error: Optional[str] = None
        module: Any = None

    def parse_manifest_file(manifest_path: Path, pkg_dir: Path, source: str, _unused: str = "") -> Optional[PluginManifest]:
        try:
            data = yaml.safe_load(Path(manifest_path).read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict) or not data.get("name"):
            return None
        name = str(data["name"])
        return PluginManifest(
            name=name,
            kind=str(data.get("kind") or "tool"),
            version=str(data.get("version") or "0.0.0"),
            description=str(data.get("description") or ""),
            source=source,
            path=str(pkg_dir),
            key=name,
            provides_tools=list(data.get("provides_tools") or []),
            provides_hooks=list(data.get("provides_hooks") or []),
            capabilities=list(data.get("capabilities") or []),
            requires_hermes=data.get("requires_hermes"),
        )

    def requires_hermes_error(manifest: PluginManifest) -> Optional[str]:
        return None

    def scan_directory(root: Path, source: str) -> list[PluginManifest]:
        root = Path(root)
        if not root.is_dir():
            return []
        manifests: list[PluginManifest] = []
        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            mf = entry / "plugin.yaml"
            if mf.is_file():
                parsed = parse_manifest_file(mf, entry, source, "")
                if parsed is not None:
                    manifests.append(parsed)
        return manifests

    def _read_hermes_config() -> dict[str, Any]:
        home = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes"))
        cfg_path = home / "config.yaml"
        if not cfg_path.is_file():
            return {}
        try:
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _get_enabled_plugins() -> set[str]:
        plugins = _read_hermes_config().get("plugins") or {}
        return {str(x) for x in (plugins.get("enabled") or [])}

    def _get_disabled_plugins() -> set[str]:
        plugins = _read_hermes_config().get("plugins") or {}
        return {str(x) for x in (plugins.get("disabled") or [])}

    def gate_manifest(manifest: PluginManifest, disabled: set[str], enabled: set[str]) -> GateDecision:
        if manifest.name in disabled:
            return GateDecision(action="placeholder", error=f"plugin {manifest.name} is disabled")
        if manifest.name not in enabled:
            return GateDecision(action="placeholder", error=f"plugin {manifest.name} is not enabled")
        return GateDecision(action="load", error=None)

    class _Registry:
        def __init__(self) -> None:
            self._providers: dict[tuple[Optional[str], str], Any] = {}

        def register_provider(self, provider: Any, *, scope: Optional[str] = None) -> None:
            self._providers[(scope, provider.name)] = provider

        def get_provider(self, name: str, *, scope: Optional[str] = None) -> Any:
            if (scope, name) in self._providers:
                return self._providers[(scope, name)]
            return self._providers.get((None, name))

        def snapshot_registration(self, name: str, *, scope: Optional[str] = None) -> Any:
            return self._providers.get((scope, name))

        def restore_registration(self, name: str, _provider: Any, previous: Any, *, scope: Optional[str] = None) -> None:
            if previous is None:
                self._providers.pop((scope, name), None)
            else:
                self._providers[(scope, name)] = previous

    reg = _Registry()

    class _PluginContext:
        def __init__(self, settings: dict[str, Any], scope_key: Optional[str]) -> None:
            self._settings = settings
            self._scope_key = scope_key

        def get_config(self, key: str, default: Any = None) -> Any:
            return self._settings.get(key, default)

        def register_terminal_environment_provider(self, provider: Any) -> None:
            reg.register_provider(provider, scope=self._scope_key)
            if self._scope_key is not None:
                reg.register_provider(provider, scope=None)

    class PluginManager:
        def __init__(self, scope_key: Optional[str] = None) -> None:
            self.scope_key = scope_key
            self._plugins: dict[str, LoadedPlugin] = {}
            self._registered_names: list[str] = []

        def discover_and_load(self) -> None:
            home = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes"))
            plugins_root = home / "plugins"
            cfg = _read_hermes_config()
            enabled = _get_enabled_plugins()
            disabled = _get_disabled_plugins()
            entries = (cfg.get("plugins") or {}).get("entries") or {}

            for manifest in scan_directory(plugins_root, "user"):
                gate = gate_manifest(manifest, disabled, enabled)
                if gate.action != "load":
                    self._plugins[manifest.name] = LoadedPlugin(manifest=manifest, enabled=False, error=gate.error)
                    continue
                mod_name = f"hermes_plugins.{manifest.name.replace('-', '_')}"
                init_py = Path(manifest.path) / "__init__.py"
                spec = importlib.util.spec_from_file_location(mod_name, init_py)
                if spec is None or spec.loader is None:
                    self._plugins[manifest.name] = LoadedPlugin(manifest=manifest, enabled=False, error="bad spec")
                    continue
                mod = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = mod
                try:
                    spec.loader.exec_module(mod)
                    settings = ((entries.get(manifest.name) or {}).get("settings")) or {}
                    ctx = _PluginContext(settings, self.scope_key)
                    mod.register(ctx)
                    self._plugins[manifest.name] = LoadedPlugin(manifest=manifest, enabled=True, error=None, module=mod)
                    self._registered_names.append(_sb.BACKEND_NAME)
                except Exception as exc:  # noqa: BLE001
                    self._plugins[manifest.name] = LoadedPlugin(manifest=manifest, enabled=False, error=str(exc))

        def unload(self) -> None:
            for name in self._registered_names:
                reg.restore_registration(name, None, None, scope=self.scope_key)
                reg.restore_registration(name, None, None, scope=None)
            self._registered_names.clear()

    class _TerminalToolBackends:
        @staticmethod
        def _get_plugin_env_provider(name: str) -> Any:
            return reg.get_provider(name)

        def _create_environment(
            self,
            backend_name: str,
            *,
            image: str = "",
            cwd: str = "/workspace",
            timeout: int = 30,
            container_config: Optional[dict[str, Any]] = None,
            task_id: str = "default",
            **kwargs: Any,
        ) -> Any:
            provider = self._get_plugin_env_provider(backend_name)
            if provider is None:
                raise RuntimeError(f"no provider registered for {backend_name!r}")
            env = provider.create_environment(
                cwd=cwd,
                timeout=timeout,
                image=image,
                container_config=container_config,
                task_id=task_id,
                **kwargs,
            )
            env._hermes_backend_name = provider.name
            env._hermes_sandbox_home = provider.default_cwd or "/workspace"
            return env

    terminal_tool_backends = _TerminalToolBackends()
