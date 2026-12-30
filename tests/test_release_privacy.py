"""Release testing uses no real credentials, workspaces or network calls."""

import hashlib
import posixpath
import re
from pathlib import Path
import tarfile
import tempfile
import unittest

from tools.export_bundle import export, release_files
from bounty_hunter.core.config import load_workspace_config


class ReleasePrivacy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "dist"
        allowed = self.root / "docs/approved.md"
        allowed.parent.mkdir()
        allowed.write_bytes(b"public")
        self.digest = hashlib.sha256(allowed.read_bytes()).hexdigest()
        self.manifest = self.root / "release.sha256"
        self.manifest.write_text(f"{self.digest}  docs/approved.md\n")

    def test_privacy_review_is_bound_to_exact_bytes_path_and_category(self):
        from unittest.mock import patch
        from tools import privacy_audit

        data = b"synthetic content"
        finding = "possible personal email in release content"
        records = {"sample.md": (hashlib.sha256(data).hexdigest(), "personal email")}
        with patch.object(privacy_audit, "_REVIEWED", records):
            self.assertTrue(privacy_audit._reviewed("sample.md", data, finding))
            self.assertFalse(privacy_audit._reviewed("sample.md", data + b"!", finding))
            self.assertFalse(privacy_audit._reviewed("other.md", data, finding))
            self.assertFalse(privacy_audit._reviewed("sample.md", data, "possible token in release content"))

    def test_gallery_review_is_exact_and_does_not_authorize_export(self):
        from tools import privacy_audit
        from tools.export_bundle import check_privacy

        root = Path(__file__).resolve().parents[1]
        if not (root / ".github").is_dir():
            self.skipTest("Gallery is intentionally absent from source exports")
        self.assertTrue(privacy_audit._REVIEWED_IMAGES)
        for name, digest in privacy_audit._REVIEWED_IMAGES.items():
            data = (root / name).read_bytes()
            finding = privacy_audit._scan(name.encode() + b"\n" + data)
            self.assertEqual(finding, "non-text release file")
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
            self.assertTrue(privacy_audit._reviewed(name, data, finding))
            self.assertFalse(privacy_audit._reviewed(name, data + b"changed", finding))
            self.assertFalse(privacy_audit._reviewed("other.png", data, finding))
            self.assertFalse(privacy_audit._reviewed(name, data, "possible token in release content"))
            with self.assertRaises(ValueError):
                check_privacy(name, data)

    def test_distributions_include_both_license_texts(self):
        import tomllib

        root = Path(__file__).resolve().parents[1]
        notice = (root / "LICENSE").read_bytes()
        self.assertIn(b"Copyright (c) bounty-hunter contributors", notice)
        self.assertIn(b"END OF TERMS AND CONDITIONS", notice)
        if (root / ".github").is_dir():
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                text = (root / name).read_bytes()
                self.assertTrue(text.strip())
                self.assertIn(text, notice)
        for name in ("pyproject.toml", "standalone/pyproject.toml"):
            project = tomllib.loads((root / name).read_text(encoding="utf-8"))["project"]
            self.assertEqual(project["license"], "MIT OR Apache-2.0")
            self.assertEqual(project["license-files"], ["LICENSE"])

    def test_export_only_reviewed_files_and_reproducible(self):
        for name in ("profiles/sample/notes.md", "profiles/sample/runtime.db", "profiles/sample/cases/a.txt",
                     "config/local.yaml", "PROJECT.md", "auth.json", ".env", "docs/extra.md"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"private-canary")
        archive = export(self.root, self.out)
        with tarfile.open(archive) as bundle:
            self.assertEqual(bundle.getnames(), ["bounty-pipeline/docs/approved.md", "bounty-pipeline/release.sha256"])
            self.assertTrue(all(item.isfile() for item in bundle))
        first = archive.read_bytes()
        self.assertEqual(first, export(self.root, self.out).read_bytes())
        (self.root / "docs/approved.md").write_bytes(b"private-canary")
        with self.assertRaises(ValueError):
            export(self.root, self.out)
        self.assertEqual(first, archive.read_bytes())

    def test_reject_unsafe_paths_and_parent_links(self):
        (self.root / "linked").symlink_to(self.root / "docs", target_is_directory=True)
        for path in ("../file", "/file", "linked/approved.md", "release.sha256", "docs/../docs/approved.md"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.manifest.write_text(f"{self.digest}  {path}\n")
                export(self.root, self.out)

    def test_only_the_reviewed_font_is_allowed(self):
        from tools.export_bundle import FONT, check_privacy
        font = (Path(__file__).resolve().parents[1] / FONT).read_bytes()
        check_privacy(FONT, font)
        for name, data in ((FONT, b""), (FONT, font + b"extra"), ("docs/other.woff2", font)):
            with self.assertRaises(ValueError):
                check_privacy(name, data)

    def test_repository_manifest_is_current(self):
        files = dict(release_files(Path(__file__).resolve().parents[1]))
        paths = set(files)
        for name, data in files.items():
            if name.endswith(".md"):
                for link in re.findall(r"\]\(([^)]+)\)", data.decode()):
                    target = link.partition("#")[0]
                    if target and "://" not in target and not target.startswith("mailto:"):
                        relative = posixpath.join(posixpath.dirname(name), target)
                        self.assertIn(posixpath.normpath(relative), paths, name)
        self.assertIn("pyproject.toml", paths)
        self.assertIn("uv.lock", paths)
        for name in paths:
            self.assertFalse(set(Path(name).parts) & {"references", "state", "cases", "profiles", ".git"})
            self.assertFalse(name.endswith((".db", ".key", ".pem", ".log", "auth.json", "PROJECT.md")))

    def test_safe_package_defaults_and_local_override(self):
        def load(**options):
            return load_workspace_config(self.root, repo_root=self.root, **options)
        self.assertFalse(load(allow_example_fallback=False).pipeline)
        config = load()
        self.assertEqual(config.sources["pipeline"], "package:pipeline.example.json")
        settings = config.pipeline["pipeline"]
        self.assertIs(settings["dispatch_enabled"], False)
        self.assertIs(settings["cron_paused"], True)
        self.assertIs(settings["allow_active_testing_default"], False)
        (self.root / "config").mkdir()
        (self.root / "config/pipeline.json").write_text('{"pipeline":{"max_review_age_hours":1}}')
        self.assertEqual(load().pipeline["pipeline"]["max_review_age_hours"], 1)

    def test_private_paths_rejected_even_if_listed(self):
        for name in ("profiles/synthetic.md", "notes/.env.md", "archives/old.md",
                     "config/local.yaml", "docs/auth.json", "docs/other.db", "docs//test.md",
                     "docs/./test.md", "docs/notes.md.", "state/local.json"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "path"):
                self.manifest.write_text(f"{self.digest}  {name}\n")
                list(release_files(self.root))
        with self.manifest.open("w") as manifest:
            for name in ("docs/approved.md", "docs/Approved.md"):
                manifest.write(f"{self.digest}  {name}\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            list(release_files(self.root))

    def test_rejects_sensitive_bytes_without_repeating_them(self):
        from tools.export_bundle import check_privacy
        for value in ("ghp_" + "x" * 36, "api_key = '" + "a" * 24 + "'",
                      "-----BEGIN " + "PRIVATE KEY-----", "https://user" + ":value@host.invalid",
                      "private@" + "domain.org", "/home/" + "someone/work",
                      "+" + "1" * 12, "text\x00data"):
            with self.assertRaises(ValueError) as exc:
                check_privacy("docs/approved.md", value.encode())
            self.assertNotIn(value, str(exc.exception))
        with self.assertRaises(ValueError):
            check_privacy("file.py", b"token = '" + b"a" * 24 + b"'")
        with self.assertRaises(ValueError):
            check_privacy("file.md", b"\xff")
        check_privacy("file.py", b"token=self.webhook_token,")
        check_privacy("file.py", b"webhook_token=webhook_token,")
        check_privacy("file.md", b"synthetic@example.org")
