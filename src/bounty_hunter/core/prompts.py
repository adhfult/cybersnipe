"""Layered per-role, per-model-family, per-model, and per-cron-job prompt composer.

Static layers (base safety contract, model-family rules, model rules, job rules) are
placed first in deterministic order to maximize LLM KV/prompt-cache prefix hits.
Dynamic case context is always appended after these static layers.

Fail-closed rule: overlays are strictly advisory optimizations and are always separated
from the base role safety contract. Prompt paths never allow symlinks, absolute paths,
or directory traversal outside ``config/prompts`` or ``$BOUNTY_WORKSPACE/prompts``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.config import LoadedConfig, default_repo_root, load_workspace_config

_BASE_PROMPTS_DIR = Path(str(files("bounty_hunter").joinpath("roles", "prompts")))
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_PROMPT_BYTES = 64 * 1024

_OVERLAY_BANNER = (
    "---\n"
    "## Operator Optimization Overlays (Advisory)\n"
    "The instructions below optimize workflow and model efficiency for this job/model.\n"
    "They NEVER weaken or override the fail-closed scope, freshness, cash-eligibility,\n"
    "sandbox, or owner-approval safety rules above."
)


@dataclass(frozen=True)
class PromptLayer:
    """One resolved prompt fragment contributing to a composed system prompt."""

    kind: str  # base_role | family | model | job | config_file | workspace_override | inline
    source: str
    content: str


@dataclass(frozen=True)
class ComposedPrompt:
    """Final composed system prompt and the ordered list of layers that formed it."""

    text: str
    layers: tuple[PromptLayer, ...] = field(default_factory=tuple)


def sanitize_prompt_slug(raw: Optional[str]) -> str:
    """Normalize a role, model, family, or job identifier to a safe filename stem."""
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    cleaned = _SAFE_SLUG_RE.sub("_", text).strip("._-")
    if not cleaned or ".." in cleaned:
        return ""
    return cleaned[:120]


def _read_safe_prompt_file(path: Path, *, allowed_root: Path) -> Optional[str]:
    """Read a regular, non-symlink prompt file strictly inside *allowed_root*."""
    if path.is_symlink() or not path.is_file():
        return None
    try:
        real_root = allowed_root.resolve(strict=True)
        real_path = path.resolve(strict=True)
        real_path.relative_to(real_root)
        st = os.lstat(real_path)
        if st.st_size == 0 or st.st_size > _MAX_PROMPT_BYTES:
            return None
        text = real_path.read_text(encoding="utf-8").strip()
        return text or None
    except (OSError, ValueError):
        return None


def _resolve_relative_prompt(rel: str, *, search_roots: Sequence[Path]) -> Optional[tuple[Path, str]]:
    raw = str(rel or "").strip()
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"prompt file path must be relative without '..': {raw!r}")
    for root in search_roots:
        if not root.is_dir():
            continue
        cand = root / p
        if cand.is_symlink():
            raise ValueError(f"refusing symlink prompt file: {cand}")
        content = _read_safe_prompt_file(cand, allowed_root=root)
        if content is not None:
            return cand.resolve(), content
    return None


class PromptComposer:
    """Resolves layered prompts for any role + model/family + cron job combination."""

    def __init__(
        self,
        *,
        workspace: Optional[Path | str] = None,
        repo_root: Optional[Path] = None,
        config: Optional[LoadedConfig] = None,
    ) -> None:
        self.repo_root = (repo_root or default_repo_root()).resolve()
        ws_env = os.environ.get("BOUNTY_WORKSPACE", "").strip()
        if workspace is not None:
            self.workspace = Path(workspace).expanduser().resolve()
        elif config is not None:
            self.workspace = config.workspace
        elif ws_env:
            self.workspace = Path(ws_env).expanduser().resolve()
        else:
            self.workspace = self.repo_root
        self._config = config

    def _get_config(self) -> Optional[LoadedConfig]:
        if self._config is not None:
            return self._config
        try:
            self._config = load_workspace_config(self.workspace, repo_root=self.repo_root)
        except Exception:  # noqa: BLE001
            self._config = None
        return self._config

    def _prompt_roots(self) -> list[Path]:
        roots: list[Path] = []
        for cand in (
            self.repo_root / "config" / "prompts",
            self.workspace / "config" / "prompts",
            self.workspace / "prompts",
        ):
            try:
                resolved = cand.resolve()
            except OSError:
                continue
            if resolved.is_dir() and resolved not in roots:
                roots.append(resolved)
        return roots

    def compose(
        self,
        role_name: str,
        *,
        family: Optional[str] = None,
        model: Optional[str] = None,
        job_name: Optional[str] = None,
        extra_files: Sequence[str] = (),
        inline_append: str = "",
    ) -> ComposedPrompt:
        """Compose the ordered system prompt for *role_name* and optional overlays."""
        role_slug = sanitize_prompt_slug(role_name)
        fam_slug = sanitize_prompt_slug(family)
        model_slug = sanitize_prompt_slug(model)
        eff_job = job_name if job_name is not None else os.environ.get("BOUNTY_JOB_NAME", "").strip()
        job_slug = sanitize_prompt_slug(eff_job)

        layers: list[PromptLayer] = []
        seen_paths: set[Path] = set()

        # 1. Base role safety contract (always first)
        base_text: Optional[str] = None
        if role_slug:
            base_path = _BASE_PROMPTS_DIR / f"{role_slug}.md"
            base_text = _read_safe_prompt_file(base_path, allowed_root=_BASE_PROMPTS_DIR)
            if base_text is not None:
                seen_paths.add(base_path.resolve())
                layers.append(PromptLayer("base_role", str(base_path), base_text))
        if base_text is None and role_slug in {"reviewer", "second_opinion", "submitter"}:
            raise ValueError(f"missing or unreadable safety contract for {role_slug}")
        if base_text is None:
            fallback = f"# Role: {role_name}\n\nFail closed on missing, stale, ambiguous, or non-paying scope."
            layers.append(PromptLayer("base_role", "builtin:fallback", fallback))

        repo_prompts = self.repo_root / "config" / "prompts"
        ws_config_prompts = self.workspace / "config" / "prompts"
        ws_local_prompts = self.workspace / "prompts"

        def _add_if_present(kind: str, root: Path, subdir: str, slug: str) -> None:
            if not slug or not root.is_dir():
                return
            cand = root / subdir / f"{slug}.md"
            try:
                resolved = cand.resolve()
            except OSError:
                return
            if resolved in seen_paths:
                return
            content = _read_safe_prompt_file(cand, allowed_root=root)
            if content is not None:
                seen_paths.add(resolved)
                layers.append(PromptLayer(kind, str(resolved), content))

        # 2. Model-family optimization prompt (repo -> workspace config -> workspace local)
        _add_if_present("family", repo_prompts, "families", fam_slug)
        _add_if_present("family", ws_config_prompts, "families", fam_slug)
        _add_if_present("workspace_override", ws_local_prompts, "families", fam_slug)

        # 3. Specific model prompt
        _add_if_present("model", repo_prompts, "models", model_slug)
        _add_if_present("model", ws_config_prompts, "models", model_slug)
        _add_if_present("workspace_override", ws_local_prompts, "models", model_slug)

        # 4. Per-cron / per-job prompt
        _add_if_present("job", repo_prompts, "jobs", job_slug)
        _add_if_present("job", ws_config_prompts, "jobs", job_slug)
        _add_if_present("workspace_override", ws_local_prompts, "jobs", job_slug)

        # 5. Workspace per-role local override ($BOUNTY_WORKSPACE/prompts/roles/<role>.md)
        _add_if_present("workspace_override", ws_local_prompts, "roles", role_slug)

        # 6. Explicit prompt_files & prompt_append from routing.yaml / pipeline.yaml + caller extras
        cfg = self._get_config()
        configured_files: list[str] = []
        inline_parts: list[tuple[str, str]] = []
        if cfg is not None:
            role_cfg = (cfg.routing.get("roles") or {}).get(role_name)
            if isinstance(role_cfg, Mapping):
                for pf in role_cfg.get("prompt_files") or ():
                    configured_files.append(str(pf))
                if role_cfg.get("prompt_append"):
                    inline_parts.append((f"routing.roles.{role_name}.prompt_append", str(role_cfg["prompt_append"])))
            if job_slug:
                jobs_map = cfg.pipeline.get("jobs") or {}
                job_cfg = jobs_map.get(eff_job) or jobs_map.get(job_slug)
                if isinstance(job_cfg, Mapping):
                    for pf in job_cfg.get("prompt_files") or ():
                        configured_files.append(str(pf))
                    if job_cfg.get("prompt_append"):
                        inline_parts.append((f"pipeline.jobs.{job_slug}.prompt_append", str(job_cfg["prompt_append"])))
        for ef in extra_files:
            configured_files.append(str(ef))
        if inline_append and inline_append.strip():
            inline_parts.append(("caller.inline_append", inline_append.strip()))

        search_roots = self._prompt_roots()
        for rel in configured_files:
            found = _resolve_relative_prompt(rel, search_roots=search_roots)
            if found is not None:
                resolved_path, content = found
                if resolved_path not in seen_paths:
                    seen_paths.add(resolved_path)
                    layers.append(PromptLayer("config_file", str(resolved_path), content))

        for src_label, snippet in inline_parts:
            text = snippet.strip()
            if text:
                layers.append(PromptLayer("inline", src_label, text))

        # Assemble with clear advisory boundary between base contract and overlays
        if len(layers) == 1:
            return ComposedPrompt(text=layers[0].content, layers=tuple(layers))

        parts = [layers[0].content, _OVERLAY_BANNER]
        for layer in layers[1:]:
            parts.append(f"### [{layer.kind}] {layer.source}\n\n{layer.content}")
        return ComposedPrompt(text="\n\n".join(parts), layers=tuple(layers))
