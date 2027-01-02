"""Build self-contained CyberSnipe beta downloads from pinned CPython archives on Linux."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib
from urllib.parse import urlsplit
from zipfile import BadZipFile, LargeZipFile, ZipFile, ZipInfo, ZIP_DEFLATED

from tools.build_admin import sources
from tools.export_bundle import ROOT, release_files

NATIVE = "standalone/native/"
METADATA_NAME = "build-metadata.json"
METADATA_SCHEMA = 1
PROJECT_NAME = "cybersnipe-desktop-beta"
SOURCE_NAMES = ("release.sha256", "uv.lock", NATIVE + "runtimes.json")
TARGETS = {
    "win64": ("windows", "amd64", "Windows-x64.exe"),
    "winarm": ("windows", "arm64", "Windows-ARM64.exe"),
    "mac": ("darwin", "amd64", "Mac-Intel.zip"),
    "macarm": ("darwin", "arm64", "Mac-Apple-Silicon.zip"),
    "linux": ("linux", "amd64", "Linux-x64.tar.gz"),
}
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[0-9A-Za-z.+-]*)?")


def expected_artifact(target):
    """Return the stable output filename for a target."""
    if target not in TARGETS:
        raise ValueError("unknown build target")
    return "CyberSnipe-Beta-" + TARGETS[target][2]


def artifact_record(path):
    """Read a built artifact once and return its deterministic size/digest record."""
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def source_digests(files):
    """Hash the reviewed manifest, lock and pinned runtime descriptions."""
    digests = {}
    for name in SOURCE_NAMES:
        data = files.get(name)
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError(f"missing reviewed source bytes: {name}")
        digests[name] = hashlib.sha256(bytes(data)).hexdigest()
    return digests


def build_metadata(files, version, artifacts):
    """Create deterministic provenance without timestamps or self-references."""
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ValueError("invalid build version")
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError("no target artifacts")
    if set(artifacts) - set(TARGETS):
        raise ValueError("unknown target artifact")
    records = {}
    for target in TARGETS:
        if target not in artifacts:
            continue
        record = artifacts[target]
        if (not isinstance(record, dict) or set(record) != {"bytes", "sha256"}
                or not isinstance(record["bytes"], int) or isinstance(record["bytes"], bool)
                or record["bytes"] < 0 or not isinstance(record["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
            raise ValueError("invalid artifact record")
        records[expected_artifact(target)] = {"bytes": record["bytes"], "sha256": record["sha256"]}
    return {
        "schema": METADATA_SCHEMA,
        "project": PROJECT_NAME,
        "version": version,
        "artifacts": records,
        "sources": source_digests(files),
    }


def encode_metadata(metadata):
    """Encode metadata as stable UTF-8 JSON."""
    return (json.dumps(metadata, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_build_manifest(output, checks, files, version, artifacts):
    """Write build-metadata.json and SHA256SUMS including the metadata digest."""
    metadata = encode_metadata(build_metadata(files, version, artifacts))
    (output / METADATA_NAME).write_bytes(metadata)
    lines = list(checks)
    lines.append(f"{hashlib.sha256(metadata).hexdigest()}  {METADATA_NAME}\n")
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
    return metadata


def checked(cache, name, item, fetch):
    path = cache / name
    if fetch and not path.exists():
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--retry", "2", "-o", path, item["url"]], check=True)
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
        raise ValueError(f"Invalid archive {name}")
    return path


LIGHTPANDA_TARGETS = {"linux", "mac", "macarm"}
CHROMIUM_TARGETS = {"win64", "winarm"}
CHROMIUM_CACHE = "chromium-headless-shell-win64.zip"
CHROMIUM_TOP = "chrome-headless-shell-win64"


def chromium_member(name):
    """Return the path below the pinned Chromium archive top directory."""
    raw = name[:-1] if name.endswith("/") else name
    path = PurePosixPath(raw)
    if (not raw or raw.startswith("/") or str(path) != raw or ":" in raw or "\\" in raw
            or ".." in path.parts or "." in path.parts or not path.parts
            or path.parts[0] != CHROMIUM_TOP or len(path.parts) < 2):
        raise ValueError("unsafe Chromium member")
    return "/".join(path.parts[1:])


def chromium_extras(cache, target, entry, fetch):
    pin = entry.get("chromium_headless_shell") if isinstance(entry, dict) else None
    fields = ("version", "url", "sha256", "license_member", "license_sha256")
    if not isinstance(pin, dict) or not all(isinstance(pin.get(field), str) and pin[field] for field in fields):
        raise ValueError(f"Missing Chromium Headless Shell pin for {target}")
    archive_path = checked(cache, CHROMIUM_CACHE, pin, fetch)
    extras = {}
    try:
        with ZipFile(archive_path) as archive:
            seen = set()
            for info in sorted(archive.infolist(), key=lambda item: item.filename):
                if info.is_dir():
                    chromium_member(info.filename)
                    continue
                rel = chromium_member(info.filename)
                if rel in seen:
                    raise ValueError("duplicate Chromium member")
                seen.add(rel)
                data = archive.read(info)
                mode = 0o755 if rel.lower().endswith(".exe") else 0o600
                extras[f"browser/chrome-headless-shell/{rel}"] = (data, mode)
            try:
                license_data = archive.read(pin["license_member"])
            except KeyError:
                raise ValueError(f"Missing Chromium Headless Shell license for {target}") from None
    except (BadZipFile, LargeZipFile, OSError, RuntimeError, EOFError) as exc:
        raise ValueError(f"Invalid Chromium Headless Shell archive for {target}") from exc
    if hashlib.sha256(license_data).hexdigest() != pin["license_sha256"]:
        raise ValueError(f"Invalid Chromium Headless Shell license for {target}")
    extras["notices/ChromiumHeadlessShell.txt"] = (license_data, 0o600)
    return extras


def runtime_extras(cache, target, entry, fetch):
    """Return pinned extra payload members for a target as {name: (bytes, mode)}."""
    if target in CHROMIUM_TARGETS:
        return chromium_extras(cache, target, entry, fetch)
    if target not in LIGHTPANDA_TARGETS:
        return {}
    pin = entry.get("lightpanda") if isinstance(entry, dict) else None
    if not pin or not pin.get("license"):
        raise ValueError(f"Missing Lightpanda pin for {target}")
    binary = checked(cache, f"lightpanda-{target}", pin, fetch)
    license_file = checked(cache, "lightpanda-LICENSE", pin["license"], fetch)
    return {
        "bin/lightpanda": (binary.read_bytes(), 0o755),
        "notices/Lightpanda.txt": (license_file.read_bytes(), 0o600),
    }


def runtime_file(name):
    path = PurePosixPath(name)
    if str(path) != name or ":" in name or ".." in path.parts or "\\" in name or not name.startswith("python/"):
        raise ValueError("unsafe runtime member")
    if set(path.parts) & {"site-packages", "ensurepip", "venv", "test", "tests", "idlelib",
                          "turtledemo", "__pycache__", "include", "libs", "share", "Scripts",
                          "pkgconfig", "dbm", "demos"}:
        return False
    if path.name.startswith(("_test", "_dbm", "_ctypes_test")) or path.suffix in (".a", ".lib", ".pyc"):
        return False
    if name.startswith("python/bin/"):
        return name == "python/bin/python3.13"
    if path.suffix == ".exe":
        return name == "python/pythonw.exe"
    return True


def member(bundle, name, content, mode=0o600):
    entry = ZipInfo(name)
    entry.external_attr = (0o100000 | mode) << 16
    bundle.writestr(entry, content, compress_type=ZIP_DEFLATED)


def linux_fonts(source):
    """Tk's standalone Fontconfig may have no usable system font."""
    from fontTools.ttLib import TTFont
    from fontTools.varLib.instancer import instantiateVariableFont

    assets = {"fonts.conf": b'<fontconfig><dir prefix="relative">fonts</dir>'
              b'<cachedir prefix="relative">cache</cachedir></fontconfig>'}
    for weight in (450, 650):
        face = TTFont(io.BytesIO(source), recalcTimestamp=False)
        face.flavor = None
        instantiateVariableFont(face, {"wght": weight}, inplace=True)
        if weight == 650:
            for entry in face["name"].names:
                if entry.nameID in (2, 17):
                    entry.string = "Bold".encode(entry.getEncoding())
                if entry.nameID in (4, 6):
                    entry.string = entry.toUnicode().replace("Regular", "Bold").encode(entry.getEncoding())
            face["OS/2"].fsSelection = 32
            face["head"].macStyle = 1
        buf = io.BytesIO()
        face.save(buf)
        assets[f"fonts/Geist{weight}.ttf"] = buf.getvalue()
    return assets


def fallback_scene():
    from PIL import Image, ImageDraw

    width, height = 900, 150
    scene = Image.new("RGBA", (width, height), "#0a1630")
    draw = ImageDraw.Draw(scene)
    for y in range(height):
        t = y / (height - 1)
        color = tuple(round(a + (b - a) * t) for a, b in zip((10, 22, 48), (34, 56, 102))) + (255,)
        draw.line([(0, y), (width, y)], fill=color)
    overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    accent = ImageDraw.Draw(overlay)
    for i, color in enumerate(((57, 122, 255, 42), (141, 202, 255, 34), (86, 154, 255, 28))):
        accent.polygon([(width - 380 + i * 60, 0), (width - 60 + i * 40, 0),
                        (width - 200 + i * 50, height), (width - 520 + i * 50, height)], fill=color)
    accent.line([(0, height - 1), (width, height - 1)], fill=(141, 202, 255, 70), width=1)
    return Image.alpha_composite(scene, overlay)


def artwork(files):
    from PIL import Image, ImageDraw
    logo = Image.new("RGBA", (1024, 1024))
    draw = ImageDraw.Draw(logo)
    draw.rounded_rectangle((0, 0, 1023, 1023), 224, fill="#101a32")
    for color, points in [
        ("#397aff", [(2,33),(12,17),(4,5),(23,15),(32,12),(27,21)]),
        ("#8dcaff", [(4,5),(19,9),(26,15),(16,19)]),
        ("#569aff", [(8,26),(25,10),(30,10),(36,14),(28,14),(22,21)]),
        ("#bce8ff", [(12,2),(25,10),(22,13)]),
    ]:
        draw.polygon([(75 + x*23, 110 + y*23) for x,y in points], fill=color)
    scene = None
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        try:
            pixels = subprocess.check_output([rsvg, "-w", "900"], input=files["src/bounty_hunter/dashboard.svg"])
            with Image.open(io.BytesIO(pixels)) as rendered:
                scene = rendered.convert("RGBA").crop((0, 0, 900, 150))
        except (OSError, subprocess.SubprocessError, ValueError):
            scene = None
    if scene is None:
        scene = fallback_scene()
    shade = Image.new("RGBA", scene.size, "#101935")
    mask = Image.linear_gradient("L").rotate(90).resize(scene.size)
    shade.putalpha(mask.point(lambda x: min(255, max(0, 400 - x * 1.8))))
    result = {}
    for name, asset in [("scene.png", Image.alpha_composite(scene, shade)),
                        ("icon.png", logo.resize((64,64), Image.Resampling.LANCZOS))]:
        buf = io.BytesIO()
        asset.save(buf, format="PNG")
        result[name] = buf.getvalue()
    return logo, result


def runtime_licenses(notices):
    zstd = shutil.which("zstd")
    if not zstd:
        raise ValueError("zstd is required to read runtime licenses")
    proc = subprocess.Popen([zstd, "-dc", str(notices)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    chunks = []
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for info in archive:
                if info.isfile() and info.name.startswith("python/licenses/"):
                    stream = archive.extractfile(info)
                    if stream is not None:
                        chunks.append((info.name, stream.read()))
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        stderr = proc.stderr.read() if proc.stderr is not None else b""
        if proc.stderr is not None:
            proc.stderr.close()
        code = proc.wait()
    if code != 0:
        raise ValueError("unable to read runtime licenses: " + stderr.decode("utf-8", errors="replace")[:200])
    if not chunks:
        raise ValueError("incomplete runtime licenses")
    chunks.sort(key=lambda item: item[0])
    return b"\n".join(data.rstrip(b"\n") for _, data in chunks) + b"\n"


def _desktop_resources(resources):
    # Only the layout of the pinned, unsigned CPython GUI runtime is supported.
    if set(resources) != {"RT_GROUP_ICON", "RT_VERSION", "RT_MANIFEST"}:
        raise ValueError("unexpected Windows desktop resources")
    version = resources["RT_VERSION"]["#1"]["0409"]["info"]["0000"]
    if version["OriginalFilename"].lower() != "pythonw.exe":
        raise ValueError("unexpected Windows desktop runtime")
    version["FileDescription"] = "CyberSnipe"
    version["ProductName"] = "CyberSnipe"
    version["Comments"] = "CyberSnipe desktop hosted by CPython"
    resources["RT_GROUP_ICON"]["#1"]["0409"] = "desktop.ico"


def _windows_desktop_icon(content, winres, logo):
    """Set shell metadata on the app-private GUI copy. Keep the upstream runtime intact."""
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        gui = folder / "pythonw.exe"
        gui.write_bytes(content)
        subprocess.run([winres, "extract", "--xml-manifest", "--dir", "resources", gui.name],
                       cwd=folder, check=True)
        spec = folder / "resources" / "winres.json"
        resources = json.loads(spec.read_bytes())
        _desktop_resources(resources)
        logo.save(spec.parent / "desktop.ico", sizes=[(n, n) for n in (16, 20, 24, 32, 40, 48, 64, 256)])
        spec.write_text(json.dumps(resources), encoding="utf-8")
        # Replace the existing localized version instead of adding a second,
        # conflicting description. The XML manifest and PSF credits round-trip.
        subprocess.run([winres, "patch", "--delete", "--in", str(spec), gui.name],
                       cwd=folder, check=True)
        return gui.read_bytes()


def payload(path, runtime, notices, app, extras=None, *, winres=None, logo=None):
    with ZipFile(path, "x") as out, tarfile.open(runtime, "r:gz") as archive:
        for info in archive:
            if info.isfile() and runtime_file(info.name):
                content = archive.extractfile(info).read()
                if info.name == "python/pythonw.exe" and winres:
                    content = _windows_desktop_icon(content, winres, logo)
                member(out, info.name, content)
        for name, data in app.items():
            member(out, name, data)
        for name, (data, mode) in (extras or {}).items():
            member(out, name, data, mode)
        licenses = runtime_licenses(notices)
        member(out, "notices/Runtime.txt", licenses)
        required = ("python/pythonw.exe", "python/DLLs/_tkinter.pyd", "python/DLLs/_sqlite3.pyd") if (
            "python/pythonw.exe" in out.namelist()) else ("python/bin/python3.13", "python/lib/tk9.0/tk.tcl")
        if not licenses or not set(required) <= set(out.namelist()):
            raise ValueError("incomplete runtime")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pinned_go(compiler, folder, item):
    folder.mkdir(parents=True)
    with tarfile.open(compiler) as archive:
        archive.extractall(folder, filter="data")
    go_root = folder / "go"
    go_bin = go_root / "bin" / "go"
    version_file = go_root / "VERSION"
    if not go_bin.is_file() or not version_file.is_file():
        raise ValueError("incomplete pinned Go toolchain")
    version = version_file.read_text(encoding="utf-8").splitlines()[0].strip()
    archive_name = PurePosixPath(urlsplit(item["url"]).path).name
    match = re.match(r"^(go[0-9]+(?:\.[0-9]+)+(?:rc[0-9]+|beta[0-9]+)?)\.", archive_name)
    if not match or version != match.group(1):
        raise ValueError("unexpected pinned Go version")
    os.chmod(go_bin, 0o755)
    return go_root


def app_files(files):
    prefixes = ("src/bounty_hunter/", "config/", "vendor/", "adapters/", "sandbox_backend/",
                "scripts/", "ops/", "windows/", "docs/", "skills/")
    roots = {"pyproject.toml", "LICENSE", "README.md", "PIPELINE.md", "SECURITY.md", "CHANGELOG.md",
             "bounty_hourly_review.py", "bounty_progress_watch.py", "bounty_scout_tick.py",
             "dispatch_with_scopes.py", "install.sh", "sync_profiles.sh", "export_bundle.sh"}
    app = {name: data for name, data in files.items() if name in roots or name.startswith(prefixes)}
    for name, data in sources(files).items():
        if name.startswith("src/"):
            app[name] = data
    for name in ("desktop.py", "case_view.py", "casebook.py", "case_dialogs.py", "surface.py",
                 "desktop_controls.py", "performance.py", "workspace_ui.py", "autonomy_view.py"):
        app[name] = files[NATIVE + name]
    app["notices/CyberSnipe.txt"] = files["LICENSE"]
    app["notices/Geist.txt"] = files["src/bounty_hunter/Geist-OFL.md"]
    app["notices/PyYAML.txt"] = files["vendor/yaml/LICENSE.md"]
    return app


def build_target(folder, target, files, runtime, notices, app, logo, version, output, go_root, extras=None):
    system, arch, suffix = TARGETS[target]
    winres = None
    if system == "windows":
        winres = shutil.which("go-winres")
        if not winres:
            raise RuntimeError("Windows builds require go-winres for the CyberSnipe icon and product metadata.")
    folder.mkdir()
    if system == "linux":
        app = {**app, **linux_fonts(files["src/bounty_hunter/geist.woff2"])}
    digest = payload(folder / "payload.zip", runtime, notices, app, extras, winres=winres, logo=logo)
    for name in ("main.go", f"alert_{system}.go", "console_windows.go", "console_other.go"):
        (folder / name).write_bytes(files[NATIVE + name])
    # Give Go a stable module name. Without one the binary can include the build directory.
    (folder / "go.mod").write_text("module cybersnipe.local/beta\n\ngo 1.27\n")
    flags = "-X main.expectedDigest=" + digest
    go_bin = go_root / "bin" / "go"
    env = dict(os.environ, GOROOT=str(go_root), GOOS=system, GOARCH=arch, GO111MODULE="on", CGO_ENABLED="0",
               GOTOOLCHAIN="local", GOFLAGS="", GOWORK="off", GOPROXY="off",
               GOCACHE=str(folder / "gocache"), GOPATH=str(folder / "gopath"))
    env["PATH"] = str(go_root / "bin") + os.pathsep + env.get("PATH", "")
    if system == "windows":
        logo.save(folder / "app.png")
        subprocess.run([winres, "simply", "--arch", arch, "--manifest", "gui", "--icon", "app.png",
                        "--product-name", "CyberSnipe", "--file-description", "CyberSnipe beta",
                        "--product-version", version, "--file-version", version], cwd=folder, check=True)
        flags += " -H=windowsgui"
    binary = folder / "CyberSnipe"
    subprocess.run([str(go_bin), "build", "-trimpath", "-buildvcs=false", "-ldflags", flags,
                    "-o", binary, "."], cwd=folder, env=env, check=True)
    dest = output / ("CyberSnipe-Beta-" + suffix)
    if system == "darwin":
        logo.save(folder / "AppIcon.icns")
        info = dict(CFBundleName="CyberSnipe", CFBundleDisplayName="CyberSnipe", CFBundleExecutable="CyberSnipe",
                    CFBundleIdentifier="io.github.adhfult.cybersnipe.beta", CFBundlePackageType="APPL",
                    CFBundleVersion=version, CFBundleShortVersionString=version, CFBundleIconFile="AppIcon",
                    NSHighResolutionCapable=True, LSMinimumSystemVersion="13.0")
        with ZipFile(dest, "x") as bundle:
            base = "CyberSnipe.app/Contents/"
            member(bundle, base+"Info.plist", plistlib.dumps(info))
            member(bundle, base+"MacOS/CyberSnipe", binary.read_bytes(), 0o755)
            member(bundle, base+"Resources/AppIcon.icns", (folder/"AppIcon.icns").read_bytes())
    elif system == "linux":
        with tarfile.open(dest, "x:gz") as bundle:
            data = binary.read_bytes()
            entry = tarfile.TarInfo("CyberSnipe")
            entry.size, entry.mode, entry.mtime = len(data), 0o755, 1704067200
            bundle.addfile(entry, io.BytesIO(data))
    else:
        with dest.open("xb") as handle:
            handle.write(binary.read_bytes())
    return f"{hashlib.sha256(dest.read_bytes()).hexdigest()}  {dest.name}\n"


def case_sources(files):
    """Only the data layer is shared with the full application. No package initializers or adapters."""
    modules = ("models", "checklist", "store", "approvals", "policy", "schema", "recovery",
               "migrations/__init__", "migrations/v001", "migrations/v002", "migrations/v003", "migrations/v004")
    result = {"bounty_hunter/__init__.py": b"", "bounty_hunter/core/__init__.py": b""}
    for module in modules:
        path = f"bounty_hunter/core/{module}.py"
        result[path] = files["src/" + path]
    for module in ("local_cases", "case_projects", "case_cli"):
        result[f"bounty_hunter/{module}.py"] = files[f"src/bounty_hunter/{module}.py"]
    for name in ("case_view.py", "casebook.py", "case_dialogs.py", "surface.py"):
        result[name] = files[NATIVE + name]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--fetch", action="store_true", help="download missing pinned runtime archives")
    parser.add_argument("--target", choices=TARGETS, action="append")
    args = parser.parse_args()
    files = dict(release_files(ROOT))
    lock = json.loads(files[NATIVE+"runtimes.json"])
    cache = args.cache.resolve()
    cache.mkdir(exist_ok=True, parents=True)
    version = tomllib.loads(files["standalone/pyproject.toml"].decode())["project"]["version"]
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    logo, app = artwork(files)
    app.update(app_files(files))
    compiler = checked(cache, "go.tar.gz", lock["go"], args.fetch)
    with TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        go_root = pinned_go(compiler, tmp_path / "toolchain", lock["go"])
        app["notices/Go.txt"] = (go_root / "LICENSE").read_bytes()
        selected = set(args.target or TARGETS)
        checks = []
        artifacts = {}
        for target in [name for name in TARGETS if name in selected]:
            runtime = checked(cache, target+".tar.gz", lock[target], args.fetch)
            notices = checked(cache, target+".tar.zst", lock[target]["licenses"], args.fetch)
            extras = runtime_extras(cache, target, lock[target], args.fetch)
            result = build_target(tmp_path / target, target, files, runtime, notices, app, logo, version, output, go_root, extras)
            print(result.strip(), flush=True)
            checks.append(result)
            artifacts[target] = artifact_record(output / expected_artifact(target))
        write_build_manifest(output, checks, files, version, artifacts)


if __name__ == "__main__":
    main()
