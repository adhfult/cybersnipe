"""Build standalone desktop demos from pinned CPython archives on Linux."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from tools.build_admin import sources
from tools.export_bundle import ROOT, release_files

NATIVE = "standalone/native/"
TARGETS = {
    "win64": ("windows", "amd64", "Windows-x64.exe"),
    "winarm": ("windows", "arm64", "Windows-ARM64.exe"),
    "mac": ("darwin", "amd64", "Mac-Intel.zip"),
    "macarm": ("darwin", "arm64", "Mac-Apple-Silicon.zip"),
    "linux": ("linux", "amd64", "Linux-x64.tar.gz"),
}


def checked(cache, name, item, fetch):
    path = cache / name
    if fetch and not path.exists():
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--retry", "2", "-o", path, item["url"]], check=True)
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
        raise ValueError(f"Invalid archive {name}")
    return path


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
    pixels = subprocess.check_output(["rsvg-convert", "-w", "900"], input=files["src/bounty_hunter/dashboard.svg"])
    scene = Image.open(io.BytesIO(pixels)).convert("RGBA").crop((0, 0, 900, 150))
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


def payload(path, runtime, notices, app):
    with ZipFile(path, "x") as out, tarfile.open(runtime, "r:gz") as archive:
        for info in archive:
            if info.isfile() and runtime_file(info.name):
                member(out, info.name, archive.extractfile(info).read())
        for name, data in app.items():
            member(out, name, data)
        licenses = subprocess.check_output(["tar", "-xOf", notices, "--wildcards", "python/licenses/*"])
        member(out, "notices/Runtime.txt", licenses)
        required = ("python/pythonw.exe", "python/DLLs/_tkinter.pyd", "python/DLLs/_sqlite3.pyd") if (
            "python/pythonw.exe" in out.namelist()) else ("python/bin/python3.13", "python/lib/tk9.0/tk.tcl")
        if not licenses or not set(required) <= set(out.namelist()):
            raise ValueError("incomplete runtime")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_target(folder, target, files, runtime, notices, app, logo, version, output):
    system, arch, suffix = TARGETS[target]
    folder.mkdir()
    if system == "linux":
        app = {**app, **linux_fonts(files["src/bounty_hunter/geist.woff2"])}
    digest = payload(folder / "payload.zip", runtime, notices, app)
    for name in ("main.go", f"alert_{system}.go"):
        (folder / name).write_bytes(files[NATIVE + name])
    # Give Go a stable module name. Without one the binary can include the build directory.
    (folder / "go.mod").write_text("module cybersnipe.local/desktop\n\ngo 1.27\n")
    flags = "-X main.expectedDigest=" + digest
    if system == "windows":
        logo.save(folder / "app.png")
        subprocess.run(["go-winres", "simply", "--arch", arch, "--manifest", "gui", "--icon", "app.png",
                        "--product-name", "CyberSnipe", "--file-description", "CyberSnipe private beta",
                        "--product-version", version, "--file-version", version], cwd=folder, check=True)
        flags += " -H=windowsgui"
    env = dict(os.environ, GOOS=system, GOARCH=arch, GO111MODULE="on", CGO_ENABLED="0",
               GOTOOLCHAIN="local", GOFLAGS="", GOWORK="off", GOPROXY="off")
    binary = folder / "CyberSnipe"
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", flags,
                    "-o", binary, "."], cwd=folder, env=env, check=True)
    dest = output / ("CyberSnipe-Cases-" + suffix)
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
    for name in ("case_view.py", "casebook.py"):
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
    app["desktop.py"] = files[NATIVE+"desktop.py"]
    app.update(case_sources(files))
    app["notices/CyberSnipe.txt"] = files["LICENSE"]
    app["notices/Geist.txt"] = files["src/bounty_hunter/Geist-OFL.md"]
    compiler = checked(cache, "go.tar.gz", lock["go"], args.fetch)
    with tarfile.open(compiler) as archive:
        app["notices/Go.txt"] = archive.extractfile("go/LICENSE").read()
        go_version = archive.extractfile("go/VERSION").readline().strip()
        if subprocess.check_output(["go", "env", "GOVERSION"], env=dict(os.environ, GOTOOLCHAIN="local")).strip() != go_version:
            raise ValueError("Use the pinned Go toolchain")
    app.update({k[4:]: v for k,v in sources(files).items() if k.startswith("src/")})
    checks = []
    with TemporaryDirectory() as tmp:
        for target in args.target or TARGETS:
            runtime = checked(cache, target+".tar.gz", lock[target], args.fetch)
            notices = checked(cache, target+".tar.zst", lock[target]["licenses"], args.fetch)
            result = build_target(Path(tmp)/target, target, files, runtime, notices, app, logo, version, output)
            print(result.strip(), flush=True)
            checks.append(result)
    (output/"SHA256SUMS").write_text("".join(checks))


if __name__ == "__main__":
    main()
