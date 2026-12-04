#!/usr/bin/env python3
"""Build checksum-pinned ShadowHook with the shared Android NDK resolver."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
LOCK = json.loads(Path(__file__).with_name("lock.json").read_text())


def build(target, output):
    cache = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "native-vendor" / LOCK["commit"]
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / "source.tar.gz"
    if not archive.exists():
        temporary = archive.with_suffix(".download")
        with urllib.request.urlopen(LOCK["url"], timeout=60) as response:
            temporary.write_bytes(response.read(4 * 1024 * 1024))
        temporary.replace(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != LOCK["sha256"]:
        raise ValueError("ShadowHook source checksum mismatch")
    source = cache / f'android-inline-hook-{LOCK["commit"]}'
    if not source.exists():
        with tarfile.open(archive) as compressed:
            members = compressed.getmembers()
            for entry in members:
                path = Path(entry.name)
                if path.is_absolute() or ".." in path.parts or entry.issym() or entry.islnk():
                    raise ValueError("Unsafe path in ShadowHook source archive")
            compressed.extractall(cache, members=members, filter="data")
    output.mkdir(parents=True, exist_ok=True)
    # Upstream's -Weverything includes new Clang 22 diagnostics from NDK 30.
    # Keep its diagnostics in build.log while retaining real compiler errors.
    policy = output / "warnings.cmake"
    policy.write_text("cmake_language(DEFER CALL target_compile_options shadowhook PRIVATE -Wno-error)\n"
                      "cmake_language(DEFER CALL target_compile_options shadowhook_nothing PRIVATE -Wno-error)\n")
    options = ["-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
               f"-DCMAKE_PROJECT_INCLUDE={policy}", "-DCMAKE_C_FLAGS=", "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,--undefined-version"]
    if target.endswith("android") or target.endswith("androideabi"):
        spec = importlib.util.spec_from_file_location("native_ndk", ROOT / "tools/android-ndk.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ndk = module.find_ndk(os.environ, Path.home())
        abi = {"aarch64-linux-android": "arm64-v8a", "armv7-linux-androideabi": "armeabi-v7a"}[target]
        options += [f"-DCMAKE_TOOLCHAIN_FILE={ndk}/build/cmake/android.toolchain.cmake",
                    f"-DANDROID_ABI={abi}", f"-DANDROID_PLATFORM=android-{module.API_LEVEL}",
                    "-DANDROID_STL=c++_static"]
    else:
        raise ValueError(f"Unsupported native host target: {target}")
    environment = dict(os.environ, SOURCE_DATE_EPOCH=os.environ.get("SOURCE_DATE_EPOCH", "315532800"))
    with (output / "build.log").open("w") as log:
        for command in (["cmake", "-S", source / "shadowhook/src/main/cpp", "-B", output, "-G", "Ninja", *options],
                        ["cmake", "--build", output, "--target", "shadowhook", "shadowhook_nothing", "--parallel", "4"]):
            result = subprocess.run([str(x) for x in command], env=environment, stdout=log, stderr=subprocess.STDOUT)
            if result.returncode:
                log.flush()
                raise ValueError(f"ShadowHook build failed, see {output / 'build.log'}")
    library = output / "libshadowhook.so"
    if not library.is_file():
        raise ValueError("ShadowHook shared library was not produced")
    return library


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        print(build(args.target, args.output.resolve()))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"native vendor: {error}")
