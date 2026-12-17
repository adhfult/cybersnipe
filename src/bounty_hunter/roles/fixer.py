"""FixerRole (Tier 3): fixability screening, minimal patch + regression test, and fix_guard verification."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage
from bounty_hunter.roles._common import parse_json_object, resolve_role_prompt
from bounty_hunter.sandboxes import create_sandbox
from bounty_hunter.sandboxes.base import ExecutionSandbox, ResourceLimits, SandboxSpec
from bounty_hunter.security import fix_guard

_MOVING_REFS = frozenset({"master", "main", "head", "latest"})
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules"})


@dataclass
class FixerResult:
    """Outcome of ``FixerRole`` execution."""

    finding_id: str
    applied: bool
    pinned_ref: str
    fixability: dict[str, Any]
    fix_record: dict[str, Any] = field(default_factory=dict)
    skipped_reason: str = ""


def _collect_repo_paths(repo_dir: Path) -> list[str]:
    paths: list[str] = []
    for base, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(files):
            paths.append(str((Path(base) / fname).relative_to(repo_dir)))
    return paths


def _apply_unified_diff_pure(root: Path, diff_text: str) -> None:
    """Apply a standard unified diff cleanly inside *root*, rejecting path escapes."""
    lines = diff_text.splitlines(keepends=True)
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.startswith("--- "):
            idx += 1
            continue
        if idx + 1 >= len(lines) or not lines[idx + 1].startswith("+++ "):
            raise fix_guard.FixError("malformed unified diff header")
        raw_target = lines[idx + 1][4:].strip().split("\t", 1)[0]
        rel = raw_target[2:] if raw_target.startswith("b/") else raw_target
        if not rel or rel.startswith("/") or ".." in Path(rel).parts:
            raise fix_guard.FixError(f"unsafe patch target path: {rel!r}")
        target_file = (root / rel).resolve()
        target_file.relative_to(root.resolve())
        if not target_file.is_file():
            raise fix_guard.FixError(f"patch target file missing: {rel}")

        orig_lines = target_file.read_text(encoding="utf-8").splitlines(keepends=True)
        idx += 2
        new_lines: list[str] = []
        cursor = 0

        while idx < len(lines) and not lines[idx].startswith("--- ") and not lines[idx].startswith("diff "):
            m = _HUNK_RE.match(lines[idx])
            if not m:
                idx += 1
                continue
            old_start = max(1, int(m.group(1))) - 1
            if old_start < cursor:
                raise fix_guard.FixError(f"overlapping diff hunk in {rel}")
            new_lines.extend(orig_lines[cursor:old_start])
            cursor = old_start
            idx += 1

            while idx < len(lines):
                hline = lines[idx]
                if hline.startswith(("@@", "--- ", "diff ")):
                    break
                if hline.startswith("\\ No newline"):
                    idx += 1
                    continue
                tag = hline[:1]
                payload = hline[1:]
                if tag == " ":
                    if cursor >= len(orig_lines) or orig_lines[cursor].rstrip("\r\n") != payload.rstrip("\r\n"):
                        raise fix_guard.FixError(f"context mismatch in {rel} at line {cursor + 1}")
                    new_lines.append(orig_lines[cursor])
                    cursor += 1
                elif tag == "-":
                    if cursor >= len(orig_lines) or orig_lines[cursor].rstrip("\r\n") != payload.rstrip("\r\n"):
                        raise fix_guard.FixError(f"removal mismatch in {rel} at line {cursor + 1}")
                    cursor += 1
                elif tag == "+":
                    new_lines.append(payload)
                else:
                    raise fix_guard.FixError(f"unexpected diff line in {rel}: {hline!r}")
                idx += 1

        new_lines.extend(orig_lines[cursor:])
        target_file.write_text("".join(new_lines), encoding="utf-8")


def _default_sandbox_factory(spec: SandboxSpec) -> ExecutionSandbox:
    return create_sandbox(spec, backend="bwrap")


class FixerRole:
    """Tier-3 Fixer verifying fixability, generating minimal patch + regression test, and proving before/after."""

    def __init__(
        self,
        router: Optional[LLMRouter] = None,
        *,
        role_name: str = "fixer",
        sandbox_factory: Optional[Callable[[SandboxSpec], ExecutionSandbox]] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.router = router
        self.role_name = role_name
        self.sandbox_factory = sandbox_factory or _default_sandbox_factory
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            role_name,
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    async def run(
        self,
        finding_dir: Path,
        *,
        repo_dir: Path,
        finding_id: str,
        pinned_ref: str,
        vulnerability_summary: str,
        available_toolchains: Optional[Iterable[str]] = None,
        min_fixability: float = 0.5,
        case_id: str = "",
        task_id: str = "",
    ) -> FixerResult:
        """Author and mechanically verify ``fix.patch``, ``fix-test/``, and ``fix.json``."""
        ref = str(pinned_ref or "").strip()
        if not ref or ref.lower() in _MOVING_REFS:
            raise ValueError(f"pinned_ref must be an exact pinned tag/commit, not {pinned_ref!r}")

        rdir = Path(repo_dir).resolve()
        if not rdir.is_dir():
            raise ValueError(f"repo_dir does not exist: {rdir}")

        toolchains = (
            set(available_toolchains)
            if available_toolchains is not None
            else fix_guard.detect_available_toolchains()
        )
        assessment = fix_guard.assess_fixability(_collect_repo_paths(rdir), available_toolchains=toolchains)
        if assessment["score"] < min_fixability or assessment["fixable_files"] == 0:
            return FixerResult(
                finding_id=finding_id,
                applied=False,
                pinned_ref=ref,
                fixability=assessment,
                skipped_reason=fix_guard.fixability_note(assessment),
            )

        if self.router is None:
            raise ValueError("FixerRole requires an LLMRouter to author patches")

        fdir = Path(finding_dir).resolve()
        fdir.mkdir(parents=True, exist_ok=True)

        messages = [
            ChatMessage(
                role="system",
                content=(
                    f"{self.system_prompt}\n\n"
                    "Return ONLY a JSON object with keys: files_changed (list of relative paths), "
                    "rationale (string >= 40 chars), fix_patch (unified diff string), "
                    "test_command (string), and test_files (object mapping relative path inside fix-test/ to code)."
                ),
            ),
            ChatMessage(
                role="user",
                content=json.dumps(
                    {
                        "finding_id": finding_id,
                        "pinned_ref": ref,
                        "vulnerability_summary": vulnerability_summary,
                        "fixability": assessment,
                        "repo_files": _collect_repo_paths(rdir)[:100],
                    },
                    indent=2,
                ),
            ),
        ]
        completion = await self.router.complete(
            self.role_name,
            messages,
            case_id=case_id,
            task_id=task_id,
            response_format={"type": "json_object"},
        )
        payload = parse_json_object(completion.content)

        patch_text = str(payload.get("fix_patch") or "")
        files_changed = [str(x) for x in (payload.get("files_changed") or ()) if str(x).strip()]
        rationale = str(payload.get("rationale") or "").strip()
        test_command = str(payload.get("test_command") or "").strip()
        test_files = payload.get("test_files") or {}
        if not isinstance(test_files, Mapping) or not test_files:
            raise fix_guard.FixError("Fixer output missing test_files for fix-test/")

        (fdir / fix_guard.PATCH_NAME).write_text(patch_text, encoding="utf-8")
        test_dir = fdir / fix_guard.TEST_DIR
        if test_dir.exists():
            shutil.rmtree(test_dir)
        test_dir.mkdir(parents=True, exist_ok=True)
        for rel_name, code in test_files.items():
            rel_p = Path(str(rel_name))
            if rel_p.is_absolute() or ".." in rel_p.parts:
                raise fix_guard.FixError(f"invalid fix-test path: {rel_name!r}")
            dst = test_dir / rel_p
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(str(code), encoding="utf-8")

        # Prove unfixed fails (before.exit_code != 0) and patched passes (after.exit_code == 0)
        # strictly inside an offline (allow_proxy=False, --unshare-net) ExecutionSandbox.
        with tempfile.TemporaryDirectory(prefix="bh-fix-verify-") as tmp:
            work_repo = Path(tmp) / "repo"
            shutil.copytree(rdir, work_repo, symlinks=False)
            shutil.copytree(test_dir, work_repo / fix_guard.TEST_DIR, symlinks=False)

            spec = SandboxSpec(
                task_id=task_id or f"fixer-{finding_id}",
                profile_name="source_python",
                workspace=work_repo,
                workspace_mode="rw",
                allow_proxy=False,
                resource_limits=ResourceLimits(timeout_seconds=60),
            )
            sandbox = self.sandbox_factory(spec)
            try:
                pf = sandbox.preflight()
                if not pf.ok:
                    raise fix_guard.FixError(f"Fixer offline sandbox preflight failed: {pf.details}")
                before_res = await sandbox.aexecute(test_command, timeout=60)
                before_rc, before_out = before_res.returncode, before_res.output.strip()

                _apply_unified_diff_pure(work_repo, patch_text)

                after_res = await sandbox.aexecute(test_command, timeout=60)
                after_rc, after_out = after_res.returncode, after_res.output.strip()
            finally:
                sandbox.cleanup()

        fix_record = {
            "finding_id": finding_id,
            "pinned_ref": ref,
            "files_changed": files_changed,
            "rationale": rationale,
            "before": {"exit_code": int(before_rc), "output": before_out[:4000]},
            "after": {"exit_code": int(after_rc), "output": after_out[:4000]},
            "test_command": test_command,
        }
        (fdir / fix_guard.FIX_NAME).write_text(json.dumps(fix_record, indent=2) + "\n", encoding="utf-8")
        verified = fix_guard.verify_fix(fdir)

        return FixerResult(
            finding_id=finding_id,
            applied=True,
            pinned_ref=ref,
            fixability=assessment,
            fix_record=verified,
        )
