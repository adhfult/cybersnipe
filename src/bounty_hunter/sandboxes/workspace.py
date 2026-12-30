"""Atomic per-case workspace management, symlink containment, RO helper staging, and artifact hashing."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence

from bounty_hunter.sandboxes.bwrap import SandboxPolicyError, check_bind_source, default_protected_paths
from bounty_hunter.security import scope_client

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _chmod_private(path: Path, mode: int) -> None:
    """Apply POSIX mode bits strictly; mode bits are not enforced on Windows."""
    if os.name != "posix":
        return
    os.chmod(path, mode)


@dataclass(frozen=True)
class CaseWorkspace:
    """Validated per-case directory layout under ``<workspace_root>/cases/<case_id>``."""

    case_id: str
    case_dir: Path
    findings_dir: Path
    review_dir: Path
    evidence_dir: Path


def validate_case_id(case_id: str) -> str:
    """Ensure ``case_id`` cannot traverse directories or inject special characters."""
    if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id) or case_id in (".", ".."):
        raise SandboxPolicyError(f"invalid case_id: {case_id!r}")
    return case_id


def sha256_file(path: Path | str) -> str:
    """Compute SHA-256 hex digest of a regular, non-symlink file."""
    target = Path(path)
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SandboxPolicyError(f"artifact must be a regular non-symlink file: {target}")
    digest = hashlib.sha256()
    with target.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class WorkspaceManager:
    """Manages atomic per-case directories, RO helpers staging, and containment checks."""

    def __init__(
        self,
        workspace_root: Path | str | None = None,
        *,
        protected_paths: Optional[Sequence[Path | str]] = None,
    ) -> None:
        raw_root = (
            Path(workspace_root)
            if workspace_root is not None
            else Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))
        )
        self.protected_paths = tuple(
            Path(p) for p in (protected_paths if protected_paths is not None else default_protected_paths())
        )
        self.workspace_root = check_bind_source(raw_root, self.protected_paths, must_exist=False)
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        check_bind_source(self.workspace_root, self.protected_paths)
        self.cases_root = self.workspace_root / "cases"
        self.cases_root.mkdir(mode=0o700, exist_ok=True)
        check_bind_source(self.cases_root, self.protected_paths)

    def create_case(self, case_id: str) -> CaseWorkspace:
        """Atomically create ``cases/<case_id>`` with private permissions and standard subdirs."""
        cid = validate_case_id(case_id)
        target = self.cases_root / cid

        if not os.path.lexists(target):
            tmp_dir = Path(tempfile.mkdtemp(prefix=f".tmp-{cid}-", dir=self.cases_root))
            try:
                _chmod_private(tmp_dir, 0o700)
                for sub in ("findings", "review", "evidence"):
                    sub_path = tmp_dir / sub
                    os.mkdir(sub_path, 0o700)
                try:
                    os.rename(tmp_dir, target)
                except OSError:
                    if not target.is_dir():
                        raise
            finally:
                if tmp_dir.exists():
                    shutil.rmtree(tmp_dir, ignore_errors=True)

        validated = check_bind_source(target, self.protected_paths)
        st = os.lstat(validated)
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise SandboxPolicyError(f"case directory not owned by current user: {validated}")
            if stat.S_IMODE(st.st_mode) != 0o700:
                _chmod_private(validated, 0o700)

        for sub in ("findings", "review", "evidence"):
            sub_path = validated / sub
            if os.path.lexists(sub_path):
                if os.path.islink(sub_path) or not sub_path.is_dir():
                    raise SandboxPolicyError(f"case subdir is not a real directory: {sub_path}")
            else:
                os.mkdir(sub_path, 0o700)

        return CaseWorkspace(
            case_id=cid,
            case_dir=validated,
            findings_dir=validated / "findings",
            review_dir=validated / "review",
            evidence_dir=validated / "evidence",
        )

    def resolve_contained(self, root: Path | str, rel_path: Path | str) -> Path:
        """Resolve ``rel_path`` inside ``root``, rejecting ``..``, absolute paths, and symlinks."""
        root_path = check_bind_source(root, self.protected_paths)
        rel_str = str(rel_path)
        if not rel_str or "\x00" in rel_str:
            raise SandboxPolicyError(f"invalid relative path: {rel_path!r}")
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            raise SandboxPolicyError(f"path escapes root {root_path}: {rel_path!r}")

        cursor = root_path
        for part in rel.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if os.path.lexists(cursor) and os.path.islink(cursor):
                raise SandboxPolicyError(f"symlink rejected inside workspace: {cursor}")

        resolved_root = root_path.resolve(strict=True)
        resolved = (root_path / rel).resolve(strict=False)
        try:
            resolved.relative_to(resolved_root)
        except ValueError as exc:
            raise SandboxPolicyError(f"resolved path escapes {resolved_root}: {rel_path!r}") from exc
        return resolved

    def stage_helpers(
        self,
        helpers_dir: Path | str | None = None,
        *,
        extra_files: Optional[Mapping[str, str]] = None,
    ) -> Path:
        """Stage read-only helper scripts (including ``scope_client.py``) for ``/sandbox/helpers:ro``."""
        target = Path(helpers_dir) if helpers_dir is not None else (self.workspace_root / "helpers")
        target = check_bind_source(target, self.protected_paths, must_exist=False)
        target.mkdir(parents=True, exist_ok=True)
        _chmod_private(target, 0o755)
        check_bind_source(target, self.protected_paths)

        src_scope_client = Path(scope_client.__file__).resolve(strict=True)
        files_to_stage: dict[str, bytes] = {
            "scope_client.py": src_scope_client.read_bytes(),
        }
        for name, content in (extra_files or {}).items():
            if "/" in name or "\\" in name or name in ("", ".", ".."):
                raise SandboxPolicyError(f"invalid helper filename: {name!r}")
            files_to_stage[name] = content.encode("utf-8")

        for name, data in files_to_stage.items():
            dst = target / name
            if os.path.lexists(dst):
                if os.path.islink(dst):
                    raise SandboxPolicyError(f"refusing symlink in helpers dir: {dst}")
                _chmod_private(dst, 0o644)
            tmp_dst = target / f".{name}.tmp.{os.getpid()}"
            tmp_dst.write_bytes(data)
            _chmod_private(tmp_dst, 0o444)
            os.replace(tmp_dst, dst)

        return target

    def hash_artifacts(
        self,
        directory: Path | str,
        *,
        relative_to: Path | str | None = None,
    ) -> dict[str, str]:
        """Return deterministic ``{rel_path: sha256}`` map for regular files; refuses symlinks."""
        root = check_bind_source(directory, self.protected_paths)
        base = Path(relative_to).resolve(strict=True) if relative_to is not None else root.resolve(strict=True)
        hashes: dict[str, str] = {}
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = Path(dirpath)
            for dname in dirnames:
                cand_d = dp / dname
                if os.path.islink(cand_d):
                    raise SandboxPolicyError(f"symlink directory refused during hashing: {cand_d}")
            for fname in sorted(filenames):
                fpath = dp / fname
                if os.path.islink(fpath):
                    raise SandboxPolicyError(f"symlink file refused during hashing: {fpath}")
                rel = fpath.resolve(strict=True).relative_to(base).as_posix()
                hashes[rel] = sha256_file(fpath)
        return dict(sorted(hashes.items()))
