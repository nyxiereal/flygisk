#!/usr/bin/env python3
"""Build deterministic KernelSU archives from the two Android release builds."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import tomllib
import zipfile

DEFAULT_REPOSITORY = "nyxiereal/flygisk"
DEFAULT_EPOCH = 315532800


def metadata(root, repository, tag):
    if (not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9_.-]+", repository)
            or repository.rsplit("/", 1)[-1] in (".", "..")):
        raise ValueError("Repository must be a GitHub owner/repository")
    with (root / "Cargo.toml").open("rb") as source:
        version = tomllib.load(source)["workspace"]["package"]["version"]
    number = r"(?:0|[1-9][0-9]*)"
    prerelease = rf"(?:{number}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    if not re.fullmatch(rf"{number}\.{number}\.{number}(?:-{prerelease}(?:\.{prerelease})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", version):
        raise ValueError("Workspace version must be a semantic version")
    properties = {}
    for line in (root / "module/module.prop").read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in properties or not key or not value:
            raise ValueError("Invalid or duplicate module.prop property")
        properties[key] = value
    if properties.get("id") != "flygisk" or properties.get("version") != f"v{version}":
        raise ValueError("module.prop id/version does not match the Flygisk workspace")
    if any(not properties.get(key, "").strip() for key in ("name", "author", "description")):
        raise ValueError("module.prop must contain name, author, and description")
    code = properties.get("versionCode", "")
    if not re.fullmatch(r"[1-9][0-9]*", code) or int(code) > 2147483647:
        raise ValueError("module.prop versionCode must be a positive 32-bit integer")
    if tag is not None and tag != properties["version"]:
        raise ValueError(f"Tag {tag!r} does not match module version {properties['version']!r}")
    properties["updateJson"] = f"https://github.com/{repository}/releases/latest/download/update.json"
    return properties


def package(root, repository=DEFAULT_REPOSITORY, tag=None, epoch=DEFAULT_EPOCH, target_dir=None):
    properties = metadata(root, repository, tag)
    stamp = datetime.fromtimestamp(epoch, timezone.utc)
    if not 1980 <= stamp.year <= 2107:
        raise ValueError("SOURCE_DATE_EPOCH must fit ZIP's 1980-2107 date range")
    timestamp = stamp.timetuple()[:6]
    target_dir = target_dir or root / "target"
    payload = {}
    for source in sorted((root / "module").rglob("*")):
        name = source.relative_to(root / "module").as_posix()
        if name == "system" or name.startswith("system/"):
            raise ValueError("System overlay entries are not supported")
        if source.is_symlink() or "\\" in name or any(ord(char) < 32 for char in name):
            raise ValueError(f"Unsafe module path: {name!r}")
        if source.is_dir():
            continue
        if not source.is_file():
            raise ValueError(f"Module entry is not a regular file: {name}")
        payload[name] = source.read_bytes()
    for required in ("customize.sh", "common.sh", "post-fs-data.sh", "service.sh", "boot-completed.sh", "action.sh", "uninstall.sh",
                     "webroot/index.html", "webroot/NOTICE", "webroot/LICENSE-material-icons.txt"):
        if required not in payload:
            raise ValueError(f"Missing required module file: {required}")
    payload["module.prop"] = "".join(f"{key}={value}\n" for key, value in properties.items()).encode()
    payload["LICENSE"] = (root / "LICENSE").read_bytes()
    vendor=root / "tools/native-vendor"
    notices=[vendor / name for name in ("NOTICE", "lock.json", "rust-dependencies.json")]
    notices.extend(sorted(vendor.glob("LICENSE*")))
    for notice in notices:
        if notice.is_symlink() or not notice.is_file():
            raise ValueError(f"Invalid native dependency notice: {notice}")
        payload["licenses/native-host/" + notice.name] = notice.read_bytes()
    for target, elf_class, machine, entries in (
        ("aarch64-linux-android", 2, 183, {"flygiskd": "bin/flygiskd", "libflygisk.so": "lib64/libflygisk.so", "libflygisk_native.so": "lib64/libflygisk_native.so", "libshadowhook.so": "lib64/libshadowhook.so", "libshadowhook_nothing.so": "lib64/libshadowhook_nothing.so"}),
        ("armv7-linux-androideabi", 1, 40, {"flygiskd": "bin/flygisk-cp32", "libflygisk.so": "lib/libflygisk.so", "libflygisk_native.so": "lib/libflygisk_native.so", "libshadowhook.so": "lib/libshadowhook.so", "libshadowhook_nothing.so": "lib/libshadowhook_nothing.so"}),
    ):
        for binary, name in entries.items():
            source = target_dir / target / "release" / binary
            data = source.read_bytes()
            if (len(data) < (64 if elf_class == 2 else 52) or data[:6] != b"\x7fELF" + bytes([elf_class, 1])
                    or int.from_bytes(data[16:18], "little") != 3
                    or int.from_bytes(data[18:20], "little") != machine):
                raise ValueError(f"Expected a {target} ELF shared library or PIE: {source}")
            if name in payload:
                raise ValueError(f"Module file conflicts with a build artifact: {name}")
            payload[name] = data
    dist = root / "dist"
    dist.mkdir(exist_ok=True)
    filename = f"flygisk-{properties['version']}.zip"
    with tempfile.TemporaryDirectory(prefix="package-", dir=dist) as temporary:
        archive = Path(temporary) / filename
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as output:
            for name, data in sorted(payload.items()):
                mode = 0o755 if name.endswith(".sh") or name.startswith("bin/") else 0o644
                info = zipfile.ZipInfo(name, timestamp)
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                output.writestr(info, data, compresslevel=9)
        archive.replace(dist / filename)
    shutil.copyfile(dist / filename, dist / "flygisk.zip")
    stage = dist / "stage"
    if stage.exists():
        shutil.rmtree(stage)
    for name, data in payload.items():
        destination = stage / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        destination.chmod(0o755 if name.endswith(".sh") or name.startswith("bin/") else 0o644)
    base = f"https://github.com/{repository}/releases/download/{properties['version']}"
    update = {"version": properties["version"], "versionCode": int(properties["versionCode"]),
              "zipUrl": f"{base}/{filename}", "changelog": f"{base}/changelog.md"}
    (dist / "update.json").write_text(json.dumps(update, indent=2) + "\n")
    (dist / "changelog.md").write_text((root / "CHANGELOG.md").read_text())
    sums = []
    for name in (filename, "flygisk.zip", "update.json", "changelog.md"):
        checksum = f"{hashlib.sha256((dist / name).read_bytes()).hexdigest()}  {name}\n"
        sums.append(checksum)
        if name.endswith(".zip"):
            (dist / f"{name}.sha256").write_text(checksum)
    (dist / "SHA256SUMS").write_text("".join(sums))
    return dist / filename


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPOSITORY))
    parser.add_argument("--tag", help="Require this release tag to match module.prop")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    archive = package(root, args.repository, args.tag, int(os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)), target_dir)
    print(f"==> Packaged {archive} and dist/flygisk.zip; checksums in dist/SHA256SUMS")


if __name__ == "__main__":
    try:
        main()
    except (OSError, OverflowError, ValueError, KeyError) as error:
        sys.exit(f"flygisk: {error}")
