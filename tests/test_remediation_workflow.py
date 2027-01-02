"""Tests for authorization-gated source remediation workflow."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.security import remediation  # noqa: E402
from bounty_hunter.security.remediation import (  # noqa: E402
    RemediationError,
    RemediationGrant,
    RemediationWorkflow,
    load_grant_file,
)
from bounty_hunter.sandboxes.base import (  # noqa: E402
    CommandResult,
    ExecutionSandbox,
    PreflightResult,
    SandboxSpec,
)

TEST_COMMAND = "python3 -m unittest discover -s fix-test -p 'test_*.py'"
PATCH = """--- a/src/auth.py
+++ b/src/auth.py
@@ -1,2 +1,2 @@
 def allow(user):
-    return True
+    return user == "admin"
"""


class _LocalSandbox(ExecutionSandbox):
    """Test-only sandbox that runs one command in the workspace directory."""

    def __init__(self, spec: SandboxSpec) -> None:
        self._spec = spec
        self.seen: list[SandboxSpec] = []

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        return PreflightResult(ok=True, netns="mock-netns", details="ok")

    def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
        target = Path(self._spec.workspace or ".")
        proc = subprocess.run(
            ["/bin/sh", "-lc", command],
            cwd=str(target),
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or 30,
        )
        return CommandResult(returncode=proc.returncode, output=proc.stdout + proc.stderr)

    def cleanup(self) -> None:
        return None


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_source(root: Path) -> tuple[Path, Path, str]:
    work = root / "source"
    work.mkdir()
    _run_git(work, "init", "-q")
    _run_git(work, "config", "user.name", "Test")
    _run_git(work, "config", "user.email", "test@example.invalid")
    (work / "src").mkdir()
    (work / "src" / "__init__.py").write_text("", encoding="utf-8")
    (work / "src" / "auth.py").write_text(
        "def allow(user):\n    return True\n", encoding="utf-8"
    )
    (work / "README.md").write_text("demo\n", encoding="utf-8")
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-q", "-m", "initial vulnerable code")
    _run_git(work, "tag", "v1.0")
    sha = _run_git(work, "rev-parse", "HEAD")
    origin = root / "origin.git"
    _run_git(root, "clone", "--bare", "-q", str(work), str(origin))
    return origin, work, sha


def _make_finding(
    finding_dir: Path,
    sha: str,
    *,
    finding_id: str = "F-001",
    patch: str = PATCH,
    test_code: str | None = None,
    files_changed: list[str] | None = None,
    test_command: str = TEST_COMMAND,
) -> None:
    finding_dir.mkdir(parents=True)
    test_code = test_code or (
        "import unittest\n"
        "from src.auth import allow\n\n"
        "class AuthTest(unittest.TestCase):\n"
        "    def test_guest_denied(self):\n"
        "        self.assertFalse(allow('guest'))\n"
    )
    (finding_dir / "fix-test").mkdir()
    (finding_dir / "fix-test" / "test_auth.py").write_text(test_code, encoding="utf-8")
    (finding_dir / "fix.patch").write_text(patch, encoding="utf-8")
    (finding_dir / "fix.json").write_text(
        json.dumps(
            {
                "finding_id": finding_id,
                "pinned_ref": "v1.0",
                "files_changed": files_changed if files_changed is not None else ["src/auth.py"],
                "rationale": "Authorization returned true for every user; require the admin role instead.",
                "before": {"exit_code": 1, "output": "FAIL"},
                "after": {"exit_code": 0, "output": "PASS"},
                "test_command": test_command,
            }
        ),
        encoding="utf-8",
    )


def _grant(origin: Path, sha: str, **overrides):
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    data = {
        "schema": 1,
        "finding_id": "F-001",
        "owner_approved": True,
        "repo_url": origin.resolve().as_uri(),
        "pinned_commit": sha,
        "base_branch": "main",
        "head_branch": "cybersnipe/fix/F-001",
        "allowed_paths": ["src", "fix-test"],
        "allowed_test_commands": [TEST_COMMAND],
        "test_target_dir": "fix-test",
        "sandbox_profile": "source_python",
        "expires_at": expires,
        "allow_push": False,
        "allow_open_pr": False,
    }
    data.update(overrides)
    return data


class RemediationWorkflowTests(unittest.TestCase):
    def test_clone_patch_test_commit_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            output = root / "report-out"
            outcome = RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                fdir,
                _grant(origin, sha),
                apply=False,
                output_dir=output,
            )
            self.assertTrue(outcome.dry_run)
            self.assertFalse(outcome.pushed)
            self.assertEqual(outcome.before_exit_code != 0, True)
            self.assertEqual(outcome.after_exit_code, 0)
            self.assertEqual(outcome.patch_paths, ["src/auth.py"])
            self.assertEqual(outcome.test_paths, ["fix-test/test_auth.py"])
            self.assertNotEqual(outcome.commit_sha, sha)
            self.assertTrue((output / "remediation-report.json").is_file())
            report = json.loads((output / "remediation-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["finding_id"], "F-001")
            self.assertIn("+    return user == \"admin\"", report["diff"])
            # The remote repository must remain untouched on dry-run.
            refs = _run_git(origin, "branch", "--all")
            self.assertNotIn("cybersnipe/fix/F-001", refs)

    def test_push_creates_branch_and_refuses_existing_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            grant = _grant(origin, sha, allow_push=True)
            outcome = RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                fdir, grant, apply=True
            )
            self.assertTrue(outcome.pushed)
            self.assertTrue(outcome.applied)
            self.assertFalse(outcome.dry_run)
            remote_sha = _run_git(origin, "rev-parse", "refs/heads/cybersnipe/fix/F-001")
            self.assertEqual(remote_sha, outcome.commit_sha)

            # A second run must not overwrite the existing remote branch.
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    fdir, grant, apply=True
                )
            self.assertEqual(ctx.exception.stage, "push")
            self.assertIn("already exists", str(ctx.exception))

    def test_grant_validation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            base = _grant(origin, sha)
            expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            cases = [
                {**base, "schema": True},
                {**base, "owner_approved": False},
                {**base, "owner_approved": 1},
                {**base, "expires_at": expired},
                {**base, "repo_url": "http://example.invalid/org/repo"},
                {**base, "repo_url": "https://" "user" ":" "pass" "@example.invalid/org/repo"},
                {**base, "repo_url": "https://example.invalid:8443/org/repo"},
                {**base, "repo_url": "https://example.invalid/org/repo?x=1"},
                {**base, "repo_url": "file://evil.invalid/tmp/repo.git"},
                {**base, "pinned_commit": "main"},
                {**base, "head_branch": "main"},
                {**base, "head_branch": "feature/not-prefixed"},
                {**base, "head_branch": "cybersnipe/../evil"},
                {**base, "head_branch": "cybersnipe/.hidden"},
                {**base, "base_branch": "cybersnipe/fix/F-001"},
                {**base, "allowed_paths": []},
                {**base, "allowed_paths": ["../escape"]},
                {**base, "allowed_paths": ["src/.git"]},
                {**base, "test_target_dir": "not-allowed"},
                {**base, "allowed_test_commands": []},
                {**base, "sandbox_profile": "unknown"},
                {**base, "timeout_seconds": True},
                {**base, "allow_open_pr": True},
                {**base, "pr_title": "two\nlines"},
                {**base, "unknown_field": 1},
            ]
            for case in cases:
                with self.subTest(case=case):
                    with self.assertRaises(RemediationError):
                        RemediationGrant.from_mapping(case)

    def test_patch_paths_and_test_command_are_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            grant = _grant(origin, sha, allowed_paths=["README.md", "fix-test"])
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(fdir, grant)
            self.assertIn("outside allowed_paths", str(ctx.exception))

            grant2 = _grant(origin, sha, allowed_test_commands=["echo ok"])
            with self.assertRaises(RemediationError) as ctx2:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(fdir, grant2)
            self.assertIn("not in grant allowed_test_commands", str(ctx2.exception))

    def test_fix_json_files_changed_must_match_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            multi_patch = PATCH + (
                "--- a/README.md\n"
                "+++ b/README.md\n"
                "@@ -1 +1 @@\n"
                "-demo\n"
                "+demo2\n"
            )
            _make_finding(
                fdir,
                sha,
                patch=multi_patch,
                files_changed=["src/auth.py"],
            )
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    fdir, _grant(origin, sha)
                )
            self.assertIn("exactly match", str(ctx.exception))

    def test_patch_parser_rejects_escape_symlink_mode_and_ignores_hunk_body(self) -> None:
        escaping = (
            "--- a/../evil.py\n"
            "+++ b/../evil.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        symlink_mode = (
            "diff --git a/src/link b/src/link\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/src/link\n"
            "@@ -0,0 +1 @@\n"
            "+target\n"
        )
        header_in_hunk = (
            "--- a/src/auth.py\n"
            "+++ b/src/auth.py\n"
            "@@ -1,2 +1,2 @@\n"
            "--- a/evil.py\n"
            "+++ b/evil.py\n"
            " keep\n"
        )
        for patch in (escaping, symlink_mode):
            with self.subTest(patch=patch):
                with self.assertRaises(RemediationError):
                    remediation._patch_paths(patch)
        self.assertEqual(remediation._patch_paths(header_in_hunk), ["src/auth.py"])

    def test_symlink_test_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            target = root / "outside.py"
            target.write_text("print('outside')\n", encoding="utf-8")
            test_file = fdir / "fix-test" / "test_auth.py"
            test_file.unlink()
            os.symlink(target, test_file)
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    fdir, _grant(origin, sha)
                )
            self.assertIn("symlink", str(ctx.exception).lower())

    def test_refuses_to_overwrite_existing_test_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, work, _sha = _make_source(root)
            (work / "fix-test").mkdir()
            (work / "fix-test" / "test_auth.py").write_text(
                "# pre-existing repository file\n", encoding="utf-8"
            )
            _run_git(work, "add", "fix-test/test_auth.py")
            _run_git(work, "commit", "-q", "-m", "add existing test path")
            _run_git(work, "push", "-q", str(origin), "HEAD:refs/heads/main")
            sha = _run_git(work, "rev-parse", "HEAD")
            fdir = root / "finding"
            _make_finding(fdir, sha)
            fix_path = fdir / "fix.json"
            fix = json.loads(fix_path.read_text(encoding="utf-8"))
            fix["pinned_ref"] = sha
            fix_path.write_text(json.dumps(fix), encoding="utf-8")
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    fdir, _grant(origin, sha)
                )
            self.assertIn("overwrite existing file", str(ctx.exception))

    def test_regression_test_cannot_mutate_repository(self) -> None:
        cases = [
            (
                "mutates tracked file",
                "import unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_mutate(self):\n"
                "        Path('src/auth.py').write_text('def allow(user):\\n    return False\\n')\n"
                "        self.fail('regression')\n",
                "modified unexpected files",
            ),
            (
                "stages unexpected file",
                "import subprocess\n"
                "import unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_stage(self):\n"
                "        Path('evil.py').write_text('x = 1\\n')\n"
                "        subprocess.run(['git', 'add', 'evil.py'], check=True)\n"
                "        self.fail('regression')\n",
                "unexpected files",
            ),
            (
                "modifies git config",
                "import unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_config(self):\n"
                "        cfg = Path('.git/config')\n"
                "        cfg.write_text(cfg.read_text() + '\\n[alias]\\n    x = !true\\n')\n"
                "        self.fail('regression')\n",
                "modified git repository config",
            ),
            (
                "modifies fix-test file",
                "import unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_tamper(self):\n"
                "        Path('fix-test/test_auth.py').write_text('# tampered\\n')\n"
                "        self.fail('regression')\n",
                "modified fix-test file",
            ),
        ]
        for label, code, expected in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    origin, _work, sha = _make_source(root)
                    fdir = root / "finding"
                    _make_finding(fdir, sha, test_code=code)
                    with self.assertRaises(RemediationError) as ctx:
                        RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                            fdir, _grant(origin, sha)
                        )
                    self.assertEqual(ctx.exception.stage, "test")
                    self.assertIn(expected, str(ctx.exception))

    def test_regression_must_fail_before_and_pass_after(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            bad_before = root / "bad-before"
            _make_finding(
                bad_before,
                sha,
                test_code=(
                    "import unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_always_passes(self): self.assertTrue(True)\n"
                ),
            )
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    bad_before, _grant(origin, sha)
                )
            self.assertEqual(ctx.exception.stage, "test")
            self.assertIn("passed before", str(ctx.exception))

            bad_after = root / "bad-after"
            _make_finding(
                bad_after,
                sha,
                patch="--- a/src/auth.py\n+++ b/src/auth.py\n@@ -1,2 +1,2 @@\n def allow(user):\n-    return True\n+    return user == \"admin\"\n",
            )
            # The test expects allow('guest') to be denied; patch is fine, so make a failing
            # post-patch test instead.
            (bad_after / "fix-test" / "test_auth.py").write_text(
                "import unittest\n"
                "from src.auth import allow\n"
                "class AuthTest(unittest.TestCase):\n"
                "    def test_broken(self):\n"
                "        self.assertFalse(allow('guest'))\n"
                "        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            with self.assertRaises(RemediationError) as ctx2:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    bad_after, _grant(origin, sha)
                )
            self.assertEqual(ctx2.exception.stage, "test")
            self.assertIn("failed after", str(ctx2.exception))

    def test_symlink_patch_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            # Add a symlinked file to the source repo at a new commit and update fixtures.
            source = root / "source"
            os.symlink("auth.py", source / "src" / "link.py")
            _run_git(source, "add", "src/link.py")
            _run_git(source, "commit", "-q", "-m", "add symlink")
            _run_git(origin, "fetch", "-q", str(source), "HEAD:refs/heads/main")
            symlink_sha = _run_git(source, "rev-parse", "HEAD")
            fdir = root / "finding"
            patch = (
                "--- a/src/link.py\n"
                "+++ b/src/link.py\n"
                "@@ -1 +1 @@\n"
                "-old\n"
                "+new\n"
            )
            _make_finding(fdir, symlink_sha, patch=patch, files_changed=["src/link.py"])
            (fdir / "fix.json").write_text(
                json.dumps(
                    {
                        "finding_id": "F-001",
                        "pinned_ref": symlink_sha,
                        "files_changed": ["src/link.py"],
                        "rationale": "Authorization returned true for every user; require the admin role instead.",
                        "before": {"exit_code": 1, "output": "FAIL"},
                        "after": {"exit_code": 0, "output": "PASS"},
                        "test_command": TEST_COMMAND,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(RemediationError) as ctx:
                RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                    fdir, _grant(origin, symlink_sha)
                )
            self.assertIn("symlink", str(ctx.exception))

    def test_open_pr_requires_github_and_uses_validated_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            base = _grant(origin, sha, allow_push=True, allow_open_pr=True)
            with self.assertRaises(RemediationError):
                RemediationGrant.from_mapping(base)

            pr_grant = RemediationGrant.from_mapping(
                {
                    **_grant(origin, sha),
                    "repo_url": "https://github.com/owner/repo",
                    "allow_push": True,
                    "allow_open_pr": True,
                    "pr_title": "Fix auth check",
                }
            )
            fake_bin = root / "bin"
            fake_bin.mkdir()
            gh = fake_bin / "gh"
            gh.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' 'https://github.com/owner/repo/pull/42'\n",
                encoding="utf-8",
            )
            gh.chmod(0o755)
            repo = root / "repo"
            repo.mkdir()
            with mock.patch.dict(os.environ, {"PATH": f"{fake_bin}:{os.environ['PATH']}"}):
                url = RemediationWorkflow()._open_pr(
                    pr_grant,
                    repo,
                    root,
                    {"rationale": "Require admin", "files_changed": ["src/auth.py"], "test_command": TEST_COMMAND},
                    sha,
                )
            self.assertEqual(url, "https://github.com/owner/repo/pull/42")

            bad_urls = [
                "https://gitlab.com/owner/repo/pull/42",
                "https://github.com/other/repo/pull/42",
                "http://github.com/owner/repo/pull/42",
            ]
            for bad_url in bad_urls:
                gh.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' '{bad_url}'\n",
                    encoding="utf-8",
                )
                gh.chmod(0o755)
                with self.subTest(bad_url=bad_url):
                    with mock.patch.dict(
                        os.environ, {"PATH": f"{fake_bin}:{os.environ['PATH']}"}
                    ):
                        with self.assertRaises(RemediationError) as ctx_url:
                            RemediationWorkflow()._open_pr(
                                pr_grant,
                                repo,
                                root,
                                {
                                    "rationale": "Require admin",
                                    "files_changed": ["src/auth.py"],
                                    "test_command": TEST_COMMAND,
                                },
                                sha,
                            )
                    self.assertEqual(ctx_url.exception.stage, "pr")

    def test_push_requires_apply_true_even_when_grant_allows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            outcome = RemediationWorkflow(sandbox_factory=_LocalSandbox).run(
                fdir, _grant(origin, sha, allow_push=True), apply=False
            )
            self.assertFalse(outcome.pushed)
            self.assertTrue(outcome.dry_run)
            refs = _run_git(origin, "branch", "--all")
            self.assertNotIn("cybersnipe/fix/F-001", refs)

    def test_directly_constructed_grant_is_revalidated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)
            fdir = root / "finding"
            _make_finding(fdir, sha)
            expires = datetime.now(timezone.utc) + timedelta(hours=1)
            raw = _grant(origin, sha)
            bad_grants = [
                RemediationGrant(
                    finding_id="F-001",
                    repo_url=raw["repo_url"],
                    pinned_commit=sha,
                    base_branch="main",
                    head_branch="cybersnipe/fix/F-001",
                    allowed_paths=("src", "fix-test"),
                    allowed_test_commands=(TEST_COMMAND,),
                    expires_at=expires,
                    owner_approved=False,
                ),
                RemediationGrant(
                    finding_id="F-001",
                    repo_url="https://" "user" ":" "pass" "@github.com/owner/repo",
                    pinned_commit=sha,
                    base_branch="main",
                    head_branch="cybersnipe/fix/F-001",
                    allowed_paths=("src", "fix-test"),
                    allowed_test_commands=(TEST_COMMAND,),
                    expires_at=expires,
                    owner_approved=True,
                ),
            ]
            for grant in bad_grants:
                with self.subTest(grant=grant):
                    with self.assertRaises(RemediationError):
                        RemediationWorkflow(sandbox_factory=_LocalSandbox).run(fdir, grant)

    def test_load_grant_file_rejects_symlink_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "grant.json"
            target.write_text("{}", encoding="utf-8")
            link = root / "link.json"
            os.symlink(target, link)
            with self.assertRaises(RemediationError):
                load_grant_file(link)
            bad = root / "bad.json"
            bad.write_text("not json", encoding="utf-8")
            with self.assertRaises(RemediationError):
                load_grant_file(bad)

    def test_cli_reports_missing_grant_as_json(self) -> None:
        from bounty_hunter import cli

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli.main(
                    [
                        "remediate",
                        "--finding",
                        tmp,
                        "--grant",
                        str(Path(tmp) / "missing.json"),
                        "--json",
                    ]
                )
            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"], "remediation_denied")


if __name__ == "__main__":
    unittest.main()
