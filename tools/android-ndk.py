#!/usr/bin/env python3
"""Resolve the Android linker for Cargo and the module build."""

import os
from pathlib import Path
import platform
import sys

NDK_VERSION = "30.0.16248370"
API_LEVEL = 29
TARGETS = {
    "aarch64-linux-android": "aarch64-linux-android",
    "armv7-linux-androideabi": "armv7a-linux-androideabi",
}


def find_ndk(env, home):
    for key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        if env.get(key):
            ndk = Path(env[key]).expanduser().resolve()
            if not (ndk / "toolchains/llvm/prebuilt").is_dir():
                raise ValueError(f"{key}={ndk} is not an Android NDK directory")
            return ndk
    sdk_roots = [Path(env[key]).expanduser() for key in
                 ("ANDROID_HOME", "ANDROID_SDK_ROOT") if env.get(key)]
    sdk_roots.extend([home / "Android/Sdk", home / "Library/Android/sdk"])
    for sdk in sdk_roots:
        ndk = sdk / "ndk" / NDK_VERSION
        if (ndk / "toolchains/llvm/prebuilt").is_dir():
            return ndk.resolve()
    searched = ", ".join(str(sdk / "ndk" / NDK_VERSION) for sdk in sdk_roots)
    raise ValueError(
        f"Android NDK {NDK_VERSION} not found. Set ANDROID_NDK_HOME or "
        f"ANDROID_NDK_ROOT, or install it with sdkmanager 'ndk;{NDK_VERSION}'. "
        f"Searched: {searched}"
    )


def linker(target, env=None, home=None):
    if target not in TARGETS:
        raise ValueError(f"Unsupported Android target: {target}")
    ndk = find_ndk(os.environ if env is None else env, Path.home() if home is None else home)
    host = {"Linux": "linux-x86_64", "Darwin": "darwin-x86_64"}.get(platform.system())
    if host is None or (platform.system() == "Linux" and platform.machine() != "x86_64"):
        raise ValueError("The pinned NDK supports Linux x86_64 and macOS hosts")
    executable = ndk / "toolchains/llvm/prebuilt" / host / "bin" / f"{TARGETS[target]}{API_LEVEL}-clang"
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError(f"Android NDK linker is missing or not executable: {executable}")
    return executable


def main():
    if sys.argv[1:] == ["--ndk-version"]:
        print(NDK_VERSION)
        return
    if len(sys.argv) < 2:
        raise ValueError("Usage: android-ndk.py TARGET [--print | LINKER_ARGUMENTS...]")
    executable = linker(sys.argv[1])
    if sys.argv[2:] == ["--print"]:
        print(executable)
        return
    os.execv(str(executable), [str(executable), *sys.argv[2:]])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"flygisk: {error}")
