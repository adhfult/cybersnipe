"""Offline structural verifier and Linux smoke runner for desktop beta builds.

This tool never contacts the network and never prints artifact bytes. It checks
the five desktop release archives, the checksum manifest, optional build
metadata, PE/Mach-O headers and embedded app payloads. With --execute-linux it
extracts only the verified Linux archive into a private temporary directory and
runs the packaged launcher's self-test and read-only help command with an
isolated environment.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import plistlib
import re
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from zipfile import BadZipFile, LargeZipFile, ZipFile, ZIP_DEFLATED, ZIP_STORED

CHECKSUM_FILE = "SHA256SUMS"
METADATA_FILE = "build-metadata.json"

# artifact name -> expected architecture label
ARTIFACTS = {
    "CyberSnipe-Beta-Windows-x64.exe": "x64",
    "CyberSnipe-Beta-Windows-ARM64.exe": "arm64",
    "CyberSnipe-Beta-Mac-Intel.zip": "x86_64",
    "CyberSnipe-Beta-Mac-Apple-Silicon.zip": "arm64",
    "CyberSnipe-Beta-Linux-x64.tar.gz": "x86_64",
}
ARTIFACT_NAMES = tuple(ARTIFACTS)
# Detached signature files are the only extra release-directory entries allowed.
SIGNATURE_FILES = {
    CHECKSUM_FILE + ".sig",
    METADATA_FILE + ".sig",
    *(name + ".sig" for name in ARTIFACT_NAMES),
}
ALLOWED_FILES = {*ARTIFACT_NAMES, CHECKSUM_FILE, METADATA_FILE, *SIGNATURE_FILES}

# Bounds keep malformed or hostile archives from consuming unbounded work.
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024
MIN_WINDOWS_BYTES = 1024 * 1024  # must be strictly greater
MAX_METADATA_BYTES = 1024 * 1024
MAX_LAUNCHER_BYTES = 512 * 1024 * 1024
MAX_PLIST_BYTES = 1024 * 1024
MAX_SHA256SUMS_BYTES = 1024 * 1024
MAX_ARCHIVE_MEMBERS = 50000
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024 * 1024
MAX_MEMBER_NAME = 4096
MAX_EMBEDDED_SEARCH = 16

PE_MACHINE = {"x64": 0x8664, "arm64": 0xAA64}
MACH_CPU = {"x86_64": 0x01000007, "arm64": 0x0100000C}
MACH_MAGIC_64 = {
    b"\xcf\xfa\xed\xfe": "<",
    b"\xfe\xed\xfa\xcf": ">",
}
ZIP_EOCD = b"PK\x05\x06"
ZIP_CD = b"PK\x01\x02"
ZIP_LOCAL = b"PK\x03\x04"

# Markers verified inside the launcher payload for Linux and macOS builds.
PAYLOAD_MARKERS = (
    "desktop.py",
    "src/bounty_hunter/__init__.py",
    "python/bin/python3.13",
    "python/lib/tk9.0/tk.tcl",
    "bin/lightpanda",
    "notices/CyberSnipe.txt",
    "notices/Lightpanda.txt",
    "notices/Runtime.txt",
)
MACOS_REQUIRED = (
    "CyberSnipe.app/Contents/Info.plist",
    "CyberSnipe.app/Contents/MacOS/CyberSnipe",
    "CyberSnipe.app/Contents/Resources/AppIcon.icns",
)
MACOS_EXECUTABLE = "CyberSnipe.app/Contents/MacOS/CyberSnipe"
MACOS_PLIST = "CyberSnipe.app/Contents/Info.plist"
MACOS_ICON = "CyberSnipe.app/Contents/Resources/AppIcon.icns"
SHA256_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)$")


class CheckError(ValueError):
    """A structural check failed without echoing untrusted content."""


def _fail(message: str):
    raise CheckError(message)


def _safe_name(name: str) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        _fail("invalid member name")
    if len(name) > MAX_MEMBER_NAME or "\\" in name or ":" in name:
        _fail("invalid member name")
    if name.startswith("/"):
        _fail("absolute member path")
    raw = name[:-1] if name.endswith("/") else name
    path = PurePosixPath(raw)
    if not raw or str(path) != raw or any(part in ("", ".", "..") for part in path.parts):
        _fail("unsafe member path")
    return name


def _check_regular(path: Path, label: str):
    try:
        st = path.lstat()
    except OSError:
        _fail(f"missing or unreadable {label}")
    if stat.S_ISLNK(st.st_mode):
        _fail(f"{label} is a symlink")
    if not stat.S_ISREG(st.st_mode):
        _fail(f"{label} is not a regular file")
    if st.st_size > MAX_ARTIFACT_BYTES:
        _fail(f"{label} is too large")
    return st


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), size


def parse_sha256sums(data: bytes) -> dict[str, str]:
    if len(data) > MAX_SHA256SUMS_BYTES:
        _fail("SHA256SUMS is too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        _fail("SHA256SUMS is not ASCII")
    if "\r" in text or "\x00" in text:
        _fail("invalid SHA256SUMS line endings")
    lines = text.splitlines()
    if not lines or any(not line for line in lines):
        _fail("empty SHA256SUMS line")
    entries: dict[str, str] = {}
    for line in lines:
        match = SHA256_LINE.fullmatch(line)
        if not match:
            _fail("malformed SHA256SUMS line")
        digest, name = match.groups()
        if name in (".", "..") or "/" in name or "\\" in name:
            _fail("unsafe SHA256SUMS name")
        if name in entries:
            _fail("duplicate SHA256SUMS entry")
        entries[name] = digest
    return entries


def _validate_windows(path: Path, arch: str):
    st = _check_regular(path, "Windows executable")
    if st.st_size <= MIN_WINDOWS_BYTES:
        _fail("Windows executable is too small")
    try:
        with path.open("rb") as handle:
            dos = handle.read(0x40)
            if len(dos) < 0x40 or dos[:2] != b"MZ":
                _fail("missing MZ header")
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_offset < 0x40 or pe_offset > st.st_size - 26:
                _fail("invalid PE offset")
            handle.seek(pe_offset)
            header = handle.read(26)
    except CheckError:
        raise
    except OSError:
        _fail("unreadable Windows executable")
    if len(header) < 26 or header[:4] != b"PE\x00\x00":
        _fail("missing PE header")
    machine = struct.unpack_from("<H", header, 4)[0]
    optional_magic = struct.unpack_from("<H", header, 24)[0]
    if machine != PE_MACHINE[arch]:
        _fail("Windows executable architecture mismatch")
    if optional_magic != 0x20B:
        _fail("Windows executable is not PE32+")


def _zip_infos(raw_infos, label: str) -> dict[str, object]:
    if len(raw_infos) > MAX_ARCHIVE_MEMBERS:
        _fail(f"{label} has too many members")
    seen: set[str] = set()
    total = 0
    files = {}
    for info in raw_infos:
        name = _safe_name(info.filename)
        is_dir = info.is_dir() or info.filename.endswith("/")
        if name in seen:
            _fail(f"duplicate member in {label}")
        seen.add(name)
        if info.flag_bits & 0x1:
            _fail(f"encrypted member in {label}")
        mode = info.external_attr >> 16
        if mode:
            kind = stat.S_IFMT(mode)
            if kind == stat.S_IFLNK:
                _fail(f"symlink member in {label}")
            if is_dir:
                if kind not in (0, stat.S_IFDIR):
                    _fail(f"special member in {label}")
            elif kind not in (0, stat.S_IFREG):
                _fail(f"special member in {label}")
        if info.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
            _fail(f"unsupported compression in {label}")
        size = info.file_size
        if not isinstance(size, int) or size < 0:
            _fail(f"invalid member size in {label}")
        total += size
        if total > MAX_ARCHIVE_BYTES:
            _fail(f"{label} is too large uncompressed")
        if not is_dir:
            files[name] = info
    return files


def _find_embedded_payload(data: bytes):
    """Locate the contiguous ZIP payload embedded in a Go launcher binary."""
    limit = len(data)
    for _ in range(MAX_EMBEDDED_SEARCH):
        index = data.rfind(ZIP_EOCD, 0, limit)
        if index < 0:
            break
        limit = index
        if index + 22 > len(data):
            continue
        try:
            disk, cd_disk, on_disk, total, cd_size, cd_offset, comment = struct.unpack_from(
                "<HHHHIIH", data, index + 4
            )
        except struct.error:
            continue
        if disk or cd_disk or on_disk != total or total == 0 or total > MAX_ARCHIVE_MEMBERS:
            continue
        end = index + 22 + comment
        if end > len(data):
            continue
        cd_start = index - cd_size
        zip_start = cd_start - cd_offset
        if zip_start < 0 or cd_start < 0:
            continue
        if data[zip_start:zip_start + 4] != ZIP_LOCAL or data[cd_start:cd_start + 4] != ZIP_CD:
            continue
        blob = data[zip_start:end]
        try:
            with ZipFile(io.BytesIO(blob)) as archive:
                infos = archive.infolist()
                if len(infos) != total:
                    continue
                return infos
        except (BadZipFile, LargeZipFile, OSError, RuntimeError, EOFError, ValueError):
            continue
    return None


def _payload_names(data: bytes, label: str) -> set[str]:
    infos = _find_embedded_payload(data)
    if infos is None:
        _fail(f"missing embedded payload in {label}")
    files = _zip_infos(infos, "embedded payload")
    names = set(files)
    missing = [name for name in PAYLOAD_MARKERS if name not in names]
    if missing:
        _fail("incomplete embedded payload")
    return names


def _validate_macho(data: bytes, arch: str, label: str):
    if len(data) < 32:
        _fail(f"short Mach-O header in {label}")
    endian = MACH_MAGIC_64.get(data[:4])
    if endian is None:
        _fail(f"invalid Mach-O magic in {label}")
    cputype, _subtype, filetype = struct.unpack_from(endian + "III", data, 4)
    if filetype != 2:
        _fail(f"Mach-O is not an executable in {label}")
    if cputype != MACH_CPU[arch]:
        _fail(f"Mach-O architecture mismatch in {label}")
    ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
    if ncmds == 0 or 32 + sizeofcmds > len(data):
        _fail(f"invalid Mach-O load commands in {label}")


def _validate_macos(path: Path, arch: str):
    st = _check_regular(path, "macOS archive")
    if st.st_size > MAX_ARTIFACT_BYTES:
        _fail("macOS archive is too large")
    try:
        with ZipFile(path) as archive:
            files = _zip_infos(archive.infolist(), "macOS archive")
            if set(files) != set(MACOS_REQUIRED):
                _fail("unexpected macOS bundle layout")
            plist_info = files[MACOS_PLIST]
            if plist_info.file_size > MAX_PLIST_BYTES:
                _fail("Info.plist is too large")
            try:
                info = plistlib.loads(archive.read(plist_info))
            except Exception:
                _fail("invalid Info.plist")
            if not isinstance(info, dict):
                _fail("invalid Info.plist")
            required = ("CFBundleIdentifier", "CFBundleName", "CFBundleExecutable",
                        "CFBundleVersion", "CFBundleShortVersionString")
            for key in required:
                value = info.get(key)
                if not isinstance(value, str) or not value or value != value.strip() or len(value) > 200:
                    _fail(f"invalid Info.plist field: {key}")
            if " " in info["CFBundleIdentifier"] or "." not in info["CFBundleIdentifier"]:
                _fail("invalid Info.plist bundle identifier")
            if info["CFBundleExecutable"] != "CyberSnipe":
                _fail("Info.plist executable mismatch")
            if info.get("CFBundlePackageType", "APPL") != "APPL":
                _fail("Info.plist package type mismatch")
            icon_info = files[MACOS_ICON]
            if icon_info.file_size < 8:
                _fail("invalid macOS icon")
            with archive.open(icon_info) as icon_stream:
                if icon_stream.read(4) != b"icns":
                    _fail("invalid macOS icon")
            executable_info = files[MACOS_EXECUTABLE]
            mode = executable_info.external_attr >> 16
            if mode and not (stat.S_IMODE(mode) & 0o111):
                _fail("macOS executable is not executable")
            if executable_info.file_size > MAX_LAUNCHER_BYTES:
                _fail("macOS executable is too large")
            executable = archive.read(executable_info)
            _validate_macho(executable, arch, "macOS executable")
            _payload_names(executable, "macOS executable")
            return info["CFBundleVersion"], info["CFBundleShortVersionString"]
    except CheckError:
        raise
    except (BadZipFile, LargeZipFile, OSError, RuntimeError, EOFError, ValueError,
            KeyError, OverflowError):
        _fail("invalid macOS archive")


def _tar_safe_members(archive: tarfile.TarFile):
    members = archive.getmembers()
    if len(members) > MAX_ARCHIVE_MEMBERS:
        _fail("Linux archive has too many members")
    seen: set[str] = set()
    total = 0
    result = []
    for item in members:
        name = _safe_name(item.name)
        if name in seen:
            _fail("duplicate member in Linux archive")
        seen.add(name)
        if item.issym() or item.islnk():
            _fail("link member in Linux archive")
        if not (item.isreg() or item.isdir()):
            _fail("special member in Linux archive")
        if hasattr(item, "issparse") and item.issparse():
            _fail("sparse member in Linux archive")
        if item.isreg() and item.size < 0:
            _fail("invalid Linux member size")
        total += item.size if item.isreg() else 0
        if total > MAX_ARCHIVE_BYTES:
            _fail("Linux archive is too large uncompressed")
        result.append(item)
    return result


def _validate_linux(path: Path):
    st = _check_regular(path, "Linux archive")
    if st.st_size > MAX_ARTIFACT_BYTES:
        _fail("Linux archive is too large")
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = _tar_safe_members(archive)
            by_name = {item.name: item for item in members}
            launcher = by_name.get("CyberSnipe")
            if launcher is None or not launcher.isreg():
                _fail("missing Linux CyberSnipe executable")
            if not (launcher.mode & 0o111):
                _fail("Linux CyberSnipe is not executable")
            if launcher.size > MAX_LAUNCHER_BYTES:
                _fail("Linux CyberSnipe is too large")
            stream = archive.extractfile(launcher)
            if stream is None:
                _fail("unreadable Linux CyberSnipe executable")
            data = stream.read()
    except CheckError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError):
        _fail("invalid Linux archive")
    if len(data) != launcher.size or len(data) > MAX_LAUNCHER_BYTES:
        _fail("invalid Linux executable size")
    infos = _find_embedded_payload(data)
    if infos is not None:
        _zip_infos(infos, "embedded payload")
        payload_names = {item.filename for item in infos if not (item.is_dir() or item.filename.endswith("/"))}
    else:
        # Allow a directly bundled tar layout as well as the embedded-payload launcher.
        payload_names = {item.name for item in members if item.isreg()}
    if any(name not in payload_names for name in PAYLOAD_MARKERS):
        _fail("incomplete Linux bundled runtime")


def safe_extract_linux_tar(path: Path, destination: Path):
    """Extract a verified Linux tar.gz securely, preserving executable modes."""
    destination = destination.resolve()
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    seen: set[str] = set()
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = _tar_safe_members(archive)
            for item in members:
                if item.name in seen:
                    _fail("duplicate Linux archive member")
                seen.add(item.name)
                name = _safe_name(item.name)
                target = destination.joinpath(*PurePosixPath(name.rstrip("/")).parts)
                try:
                    target.resolve(strict=False).relative_to(destination)
                except ValueError:
                    _fail("Linux member escapes destination")
                if item.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                stream = archive.extractfile(item)
                if stream is None:
                    _fail("unreadable Linux archive member")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    fd = os.open(target, flags, 0o600)
                except OSError:
                    _fail("unsafe Linux archive destination")
                with os.fdopen(fd, "wb") as handle:
                    remaining = item.size
                    while remaining:
                        chunk = stream.read(min(1024 * 1024, remaining))
                        if not chunk:
                            _fail("truncated Linux archive member")
                        handle.write(chunk)
                        remaining -= len(chunk)
                    if stream.read(1):
                        _fail("oversized Linux archive member")
                mode = item.mode & 0o777
                os.chmod(target, mode or 0o600)
    except CheckError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError):
        _fail("unable to extract Linux archive")


def _atomic_run(executable: Path, args: list[str], *, env: dict[str, str],
                cwd: Path, timeout: float, label: str) -> dict:
    with tempfile.TemporaryFile(dir=cwd.parent) as stdout_file, \
            tempfile.TemporaryFile(dir=cwd.parent) as stderr_file:
        try:
            process = subprocess.Popen(
                [str(executable), *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
            )
        except OSError:
            return {"ok": False, "label": label, "timed_out": False,
                    "exit_code": None, "stdout_bytes": 0, "stderr_bytes": 0,
                    "detail": "unable to start packaged executable"}
        timed_out = False
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                process.kill()
            try:
                code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                code = None
        stdout_size = os.fstat(stdout_file.fileno()).st_size
        stderr_size = os.fstat(stderr_file.fileno()).st_size
    ok = (not timed_out) and code == 0
    detail = "ok"
    if timed_out:
        detail = "timed out"
    elif code != 0:
        detail = f"exited with status {code}"
    return {
        "ok": ok,
        "label": label,
        "timed_out": timed_out,
        "exit_code": code,
        "stdout_bytes": stdout_size,
        "stderr_bytes": stderr_size,
        "detail": detail,
    }


def run_linux_execution(path: Path, timeout: float) -> dict:
    """Run a verified Linux artifact in an isolated temporary home and cwd."""
    result = {"requested": True, "ok": False, "detail": "", "commands": {}}
    if not sys.platform.startswith("linux") or platform.machine().lower() not in ("x86_64", "amd64"):
        result["detail"] = "Linux x86_64 execution is required"
        return result
    try:
        with tempfile.TemporaryDirectory(prefix="cybersnipe-smoke-") as temporary:
            root = Path(temporary).resolve()
            extract = root / "extract"
            home = root / "home"
            work = root / "work"
            tmp = root / "tmp"
            dirs = {
                "HOME": home,
                "XDG_CONFIG_HOME": root / "config",
                "XDG_CACHE_HOME": root / "cache",
                "XDG_DATA_HOME": root / "data",
                "XDG_STATE_HOME": root / "state",
                "XDG_RUNTIME_DIR": root / "runtime",
                "TMPDIR": tmp,
                "TMP": tmp,
                "TEMP": tmp,
            }
            for directory in (extract, work, *dirs.values()):
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            safe_extract_linux_tar(path, extract)
            executable = extract / "CyberSnipe"
            st = executable.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
                _fail("extracted Linux launcher is invalid")
            env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "BOUNTY_WORKSPACE": str(root / "workspace"),
                **{key: str(value) for key, value in dirs.items()},
            }
            # A GUI self-test needs the operator's display connection, but no
            # other host environment (keys, proxies, Python paths) is forwarded.
            for key in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"):
                value = os.environ.get(key)
                if value:
                    env[key] = value
            commands = {}
            for name, args in (("self_test", ["--self-test"]), ("help", ["--help"])):
                outcome = _atomic_run(executable, args, env=env, cwd=work,
                                      timeout=timeout, label=name)
                commands[name] = outcome
            result["commands"] = commands
            result["ok"] = all(item["ok"] for item in commands.values())
            if not result["ok"]:
                result["detail"] = "; ".join(
                    f"{name}: {item['detail']}" for name, item in commands.items() if not item["ok"]
                )
            else:
                result["detail"] = "ok"
    except CheckError as error:
        result["detail"] = str(error)
    except OSError:
        result["detail"] = "unable to prepare isolated execution"
    return result


def check_metadata(path: Path, artifacts: dict, expected_digest: str | None = None,
                   versions: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    try:
        st = path.lstat()
    except FileNotFoundError:
        return errors
    except OSError:
        return ["unreadable build metadata"]
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ["build metadata is not a regular file"]
    if st.st_size > MAX_METADATA_BYTES:
        return ["build metadata is too large"]

    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("invalid constant")

    try:
        raw = path.read_bytes()
        metadata = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates,
                              parse_constant=reject_constant)
    except Exception:
        return ["invalid build metadata"]
    if expected_digest is not None and hashlib.sha256(raw).hexdigest() != expected_digest:
        errors.append("build metadata digest mismatch")
    if not isinstance(metadata, dict):
        return ["invalid build metadata"]
    if "schema" in metadata and (type(metadata["schema"]) is not int or metadata["schema"] != 1):
        errors.append("unsupported build metadata schema")
    if "version" in metadata:
        version = metadata["version"]
        if not isinstance(version, str) or not version:
            errors.append("invalid build metadata version")
        elif versions and any(value != version for value in versions):
            errors.append("build metadata version mismatch")
    recorded = metadata.get("artifacts")
    if not isinstance(recorded, dict) or set(recorded) != set(ARTIFACT_NAMES):
        return ["build metadata artifact set mismatch"]
    for name in ARTIFACT_NAMES:
        item = recorded.get(name)
        actual = artifacts.get(name, {})
        if not isinstance(item, dict):
            errors.append(f"build metadata entry invalid: {name}")
            continue
        digest = item.get("sha256")
        if not isinstance(digest, str) or digest != actual.get("sha256"):
            errors.append(f"build metadata digest mismatch: {name}")
        sizes = [item[key] for key in ("bytes", "size") if key in item]
        if not sizes:
            errors.append(f"build metadata missing size: {name}")
        elif any(isinstance(value, bool) or not isinstance(value, int) or value != actual.get("bytes")
                 for value in sizes):
            errors.append(f"build metadata size mismatch: {name}")
    return errors


def verify_release(release_dir: Path, *, execute_linux: bool = False,
                   timeout: float = 120.0) -> dict:
    release_dir = Path(release_dir)
    artifacts = {
        name: {"ok": False, "sha256": None, "bytes": None, "errors": ["not checked"]}
        for name in ARTIFACT_NAMES
    }
    checks: list[dict] = []

    def add_check(name: str, errors: list[str]):
        checks.append({"name": name, "ok": not errors, "errors": errors})

    if not release_dir.exists() or not release_dir.is_dir():
        add_check("release_directory", ["release directory does not exist"])
        if execute_linux:
            execution = {"requested": True, "ok": False,
                         "detail": "release directory unavailable"}
        else:
            execution = {"requested": False, "ok": True, "detail": "not requested"}
        return {
            "release_dir": str(release_dir),
            "ok": False,
            "checks": checks,
            "artifacts": artifacts,
            "execution": execution,
        }
    add_check("release_directory", [])

    layout_errors: list[str] = []
    try:
        entries = sorted(release_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        entries = []
        layout_errors.append("unable to list release directory")
    present = set()
    for entry in entries:
        name = entry.name
        if name not in ALLOWED_FILES:
            layout_errors.append(f"unexpected release entry: {name}")
            continue
        present.add(name)
        try:
            st = entry.lstat()
        except OSError:
            layout_errors.append(f"unreadable release entry: {name}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            layout_errors.append(f"release entry is not a regular file: {name}")
    for required in (*ARTIFACT_NAMES, CHECKSUM_FILE):
        if required not in present:
            layout_errors.append(f"missing required release file: {required}")
    add_check("layout", layout_errors)

    metadata_path = release_dir / METADATA_FILE
    metadata_present = metadata_path.exists() or metadata_path.is_symlink()
    expected_manifest_names = set(ARTIFACT_NAMES)
    if metadata_present:
        expected_manifest_names.add(METADATA_FILE)
    manifest: dict[str, str] | None = None
    manifest_errors: list[str] = []
    checksum_path = release_dir / CHECKSUM_FILE
    try:
        st = checksum_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            manifest_errors.append("SHA256SUMS is not a regular file")
        else:
            manifest = parse_sha256sums(checksum_path.read_bytes())
            if set(manifest) != expected_manifest_names:
                manifest_errors.append("SHA256SUMS artifact set mismatch")
    except CheckError as error:
        manifest_errors.append(str(error))
    except OSError:
        manifest_errors.append("missing or unreadable SHA256SUMS")
    add_check("sha256sums", manifest_errors)

    plist_versions: set[str] = set()
    for name in ARTIFACT_NAMES:
        entry_report = artifacts[name]
        entry_errors: list[str] = []
        path = release_dir / name
        try:
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                _fail("artifact is not a regular file")
            if st.st_size > MAX_ARTIFACT_BYTES:
                _fail("artifact is too large")
        except CheckError as error:
            entry_report["errors"] = [str(error)]
            continue
        except OSError:
            entry_report["errors"] = ["missing or unreadable artifact"]
            continue
        try:
            digest, size = sha256_file(path)
        except OSError:
            entry_report["errors"] = ["missing or unreadable artifact"]
            continue
        entry_report["sha256"] = digest
        entry_report["bytes"] = size
        if manifest is not None:
            if name not in manifest:
                entry_errors.append("missing from SHA256SUMS")
            elif manifest[name] != digest:
                entry_errors.append("SHA256SUMS digest mismatch")
        try:
            if name.endswith(".exe"):
                _validate_windows(path, ARTIFACTS[name])
            elif name.endswith(".zip"):
                versions = _validate_macos(path, ARTIFACTS[name])
                if versions:
                    plist_versions.update(versions)
            else:
                _validate_linux(path)
        except CheckError as error:
            entry_errors.append(str(error))
        except OSError:
            entry_errors.append("unreadable artifact")
        entry_report["errors"] = entry_errors
        entry_report["ok"] = not entry_errors

    metadata_errors: list[str] = []
    if metadata_present:
        expected = manifest.get(METADATA_FILE) if manifest is not None else None
        metadata_errors = check_metadata(metadata_path, artifacts, expected, plist_versions)
    add_check("build_metadata", metadata_errors)

    if execute_linux:
        execution = run_linux_execution(release_dir / "CyberSnipe-Beta-Linux-x64.tar.gz", timeout)
    else:
        execution = {"requested": False, "ok": True, "detail": "not requested"}

    ok = (not layout_errors and not manifest_errors and not metadata_errors
          and all(item["ok"] for item in artifacts.values())
          and (execution["ok"] if execute_linux else True))
    return {
        "release_dir": str(release_dir),
        "ok": ok,
        "checks": checks,
        "artifacts": artifacts,
        "execution": execution,
    }


def _print_human(report: dict):
    status = "PASS" if report["ok"] else "FAIL"
    print(f"desktop release smoke: {status} ({report['release_dir']})")
    for check in report["checks"]:
        label = "ok" if check["ok"] else "FAIL"
        detail = "" if check["ok"] else ": " + "; ".join(check["errors"])
        print(f"  [{label}] {check['name']}{detail}")
    for name, item in report["artifacts"].items():
        label = "ok" if item["ok"] else "FAIL"
        detail = "" if item["ok"] else ": " + "; ".join(item["errors"])
        print(f"  [{label}] {name}{detail}")
    execution = report.get("execution", {})
    if execution.get("requested"):
        label = "ok" if execution["ok"] else "FAIL"
        print(f"  [{label}] linux_execution: {execution.get('detail', '')}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify a built desktop-full release directory offline; optionally run the Linux artifact in an isolated temporary home."
    )
    parser.add_argument("release_dir", type=Path, help="release directory to verify")
    parser.add_argument("--json", action="store_true", help="print the deterministic JSON report")
    parser.add_argument(
        "--execute-linux",
        action="store_true",
        help="on Linux x86_64, extract the verified Linux tar.gz to a temporary directory and run --self-test and --help in an isolated environment",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        metavar="SECONDS",
        help="per-command timeout for --execute-linux (default: 120)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    report = verify_release(
        args.release_dir,
        execute_linux=args.execute_linux,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        _print_human(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
