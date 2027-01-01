"""Write only reviewed release bytes. Never recursively copy a live workspace."""

import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "release.sha256"


# Always check the bytes as well as the allowlist. Never echo matched data.
EXCLUDED = {"profiles", "references", "state", "cases", "clones", "reviews", "archives",
            "archive", "node_modules", "__pycache__", "auth.json", "project.md", "secrets"}
TEXT_TYPES = {".py", ".sh", ".ps1", ".service", ".timer", ".toml", ".md", ".json", ".yaml", ".blood", ".rs"}
PRIVATE = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("token", re.compile(r"\b(?:gh[pousr]_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{40,}|"
                         r"sk-[\w-]{24,}|AKIA[A-Z0-9]{16}|xox[baprs]-[\w-]{20,})\b")),
    ("literal credential", re.compile(
        r"""(?im)^(?:\s*(?:export\s+)?["']?(?:[\w]+_)?(?:password|secret|api_?key|token)["']?"""
        r"""\s*[:=]\s*["']?)[a-z0-9+_./=-]{12,}["']?\s*,?\s*$""")),
    ("embedded URL credentials", re.compile(r"(?i)https?://[^\s/@:]+:[^\s/@]+@")),
    ("home directory", re.compile(r"(?i)(?:/(?:home|users)/|[a-z]:[\\/]users[\\/])[\w.-]+[\\/]")),
    ("international phone number", re.compile(r"(?<![\w.])\+[1-9][0-9]{10,14}\b")),
)
EMAIL = re.compile(r"(?i)\b[\w.+-]+@([a-z0-9.-]+\.[a-z]{2,})\b")


FONT = "src/bounty_hunter/geist.woff2"


def _check_path(name: str) -> None:
    rel = PurePosixPath(name)
    parts = [part.casefold() for part in rel.parts]
    if (not parts or rel.is_absolute() or str(rel) != name or not re.fullmatch(r"[A-Za-z0-9_./-]+", name) or any(
            part in EXCLUDED or part.startswith(".") or part.endswith(".") for part in parts)
            or (name not in {FONT, "LICENSE", "LICENSE-MIT", "LICENSE-APACHE", "uv.lock",
                              "CyberSnipe", "CyberSnipe.cmd",
                              "src/bounty_hunter/dashboard.css", "src/bounty_hunter/dashboard.svg",
                              "standalone/start.cmd", "standalone/welcome.html",
                              "tools/verify_case_backup.go", "standalone/native/main.go", "standalone/native/alert_windows.go",
                              "standalone/native/alert_linux.go", "standalone/native/alert_darwin.go",
                              "standalone/native/console_windows.go", "standalone/native/console_other.go"}
                and rel.suffix not in TEXT_TYPES)
            or (parts[0] == "config" and not (
                name.endswith(".example.yaml")
                or (name.startswith("config/prompts/") and name.endswith(".md"))
                or (name.startswith("config/direct_programs/") and name.endswith(".yaml"))))):
        raise ValueError("forbidden release path")


def check_privacy(name: str, data: bytes) -> None:
    _check_path(name)
    # The sole binary exception is the exact reviewed Fontsource Geist Latin variable font.
    if name == FONT:
        if hashlib.sha256(data).hexdigest() != "3e202996e48d06daec2a1e70414902897107df770d6330c4c599190fa3fa9831":
            raise ValueError("unrecognized font")
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("non-text release file") from None
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", text):
        raise ValueError("binary release content")
    text = name + "\n" + text
    for category, pattern in PRIVATE:
        for match in pattern.finditer(text):
            # A keyword argument can refer to a variable instead of holding a literal.
            if (category == "literal credential" and name.endswith(".py")
                    and re.search(r"=\s*[a-zA-Z_]\w*(?:\.\w+)*,?\s*$", match.group())):
                continue
            raise ValueError(f"possible {category} in release content")
    if "@" not in text:
        return
    for match in EMAIL.finditer(text):
        host = match.group(1).lower()
        if not host.endswith((".test", ".example", ".invalid")) and host not in {
            "example.org", "example.com", "example.net"
        }:
            raise ValueError("possible personal email in release content")


def release_files(root):
    manifest = root / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("release manifest must be a regular file")
    contents = manifest.read_bytes()
    seen = {MANIFEST}
    for line in contents.decode("utf-8").splitlines():
        if not re.fullmatch(r"[a-f0-9]{64}  [A-Za-z0-9_./-]+", line):
            raise ValueError("malformed release manifest")
        digest, name = line.split("  ", 1)
        rel = PurePosixPath(name)
        if (not name or rel.is_absolute() or ".." in rel.parts or str(rel) != name
                or "\\" in name or name.casefold() in seen):
            raise ValueError("invalid or duplicate release path")
        seen.add(name.casefold())
        _check_path(name)
        path = root / rel
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"missing or linked release file: {name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"review changes before exporting: {name}")
        check_privacy(name, data)
        yield name, data
    if len(seen) == 1:
        raise ValueError("empty release manifest")
    yield MANIFEST, contents


def export(root, output):
    output.mkdir(parents=True, exist_ok=True)
    dest = output / "bounty-pipeline.tar.gz"
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        archive = Path(tmp) / dest.name
        with gzip.GzipFile(str(archive), "wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as bundle:
                for name, data in release_files(root.resolve()):
                    info = tarfile.TarInfo("bounty-pipeline/" + name)
                    info.size = len(data)
                    info.mode = 0o755 if name.endswith(".sh") or name == "CyberSnipe" else 0o644
                    bundle.addfile(info, io.BytesIO(data))
        os.replace(archive, dest)
    return dest


if __name__ == "__main__":
    try:
        print(export(ROOT, Path(sys.argv[1])))
    except (ValueError, OSError) as err:
        sys.exit(str(err))
