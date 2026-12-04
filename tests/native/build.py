#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build disposable Zygisk API 1-5 fixtures without contacting a device."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parents[1]
TARGETS = {"arm64-v8a": "aarch64-linux-android", "armeabi-v7a": "armv7-linux-androideabi"}


def run(*arguments):
    subprocess.run([str(value) for value in arguments], check=True)


def ndk_tools():
    spec = importlib.util.spec_from_file_location("fixture_ndk", ROOT / "tools/android-ndk.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compile_probe(output):
    roots = [Path(os.environ[name]).expanduser() for name in ("ANDROID_HOME", "ANDROID_SDK_ROOT")
             if os.environ.get(name)]
    roots.extend([Path.home() / "Android/Sdk", Path.home() / "Library/Android/sdk"])
    sdk = next((sdk for sdk in roots if (sdk / "platforms/android-36/android.jar").is_file()
                and (sdk / "build-tools/36.0.0/d8").is_file()), None)
    if sdk is None or shutil.which("javac") is None:
        raise ValueError("The owned JNI test needs javac, Android SDK platform 36 and build-tools 36.0.0")
    classes = output / "java-classes"
    dex = output / "dex"
    classes.mkdir(exist_ok=True)
    dex.mkdir(exist_ok=True)
    run("javac", "-proc:none", "-source", "8", "-target", "8", "-Xlint:-options",
        "-d", classes, SOURCE / "NativeProbe.java")
    run(sdk / "build-tools/36.0.0/d8", "--min-api", "29", "--lib",
        sdk / "platforms/android-36/android.jar", "--output", dex, *sorted(classes.rglob("*.class")))
    data = (dex / "classes.dex").read_bytes()
    if not data.startswith(b"dex\n"):
        raise ValueError("D8 did not produce a DEX file")
    rows = [", ".join(f"0x{value:02x}" for value in data[index:index + 16])
            for index in range(0, len(data), 16)]
    (output / "probe_dex.h").write_text(
        "// Generated from tests/native/NativeProbe.java.\n"
        "static const unsigned char PROBE_DEX[] = {\n    " + ",\n    ".join(rows) + "\n};\n")


def build(output, make_zips):
    output.mkdir(parents=True, exist_ok=True)
    compile_probe(output)
    ndk = ndk_tools()
    modules = output / "modules"
    manifest = {"target": "meow.nyx.flygisk.target", "logcat_tag": "FLYGISK_CONFORMANCE", "modules": []}
    for api in range(1, 6):
        module_id = f"flygisk_test_api{api}"
        module = modules / module_id
        (module / "zygisk").mkdir(parents=True, exist_ok=True)
        (module / "skip_mount").write_bytes(b"")
        (module / "module.prop").write_text(
            f"id={module_id}\nname=Flygisk API {api} conformance fixture\nversion=1\nversionCode=1\n"
            "author=Flygisk\ndescription=Temporary native tests scoped to meow.nyx.flygisk.target\n")
        for abi, target in TARGETS.items():
            clang = ndk.linker(target)
            common = [clang, "-x", "c++", "-std=c++17", "-O2", "-fno-exceptions", "-fno-rtti",
                      "-fvisibility=hidden", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
                      "-shared", "-fPIC", "-Wl,-z,defs", "-Wl,-z,relro,-z,now", "-Wl,--build-id=none"]
            helper = module / "fixtures" / abi / f"libflygisk_fixture_api{api}.so"
            helper.parent.mkdir(parents=True, exist_ok=True)
            run(*common, SOURCE / "helper.cpp", "-Wl,-soname," + helper.name, "-o", helper)
            library = module / "zygisk" / f"{abi}.so"
            run(*common, f"-DFIXTURE_API={api}", "-I", output, SOURCE / "fixture.cpp",
                "-landroid", "-llog", "-ldl", "-o", library)
            print(f"API {api} {abi}: {library}", flush=True)
        if make_zips:
            archive_path = output / f"{module_id}.zip"
            with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(module.rglob("*")):
                    if path.is_file():
                        archive.write(path, path.relative_to(module))
        manifest["modules"].append({"api": api, "id": module_id, "directory": str(module)})
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=SOURCE / "out")
    parser.add_argument("--zip", action="store_true", help="also create five plain module ZIPs")
    args = parser.parse_args()
    build(args.output.expanduser().resolve(), args.zip)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"native conformance: {error}")
