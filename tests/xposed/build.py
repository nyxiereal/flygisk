#!/usr/bin/env python3
"""Build the temporary, non-UI Xposed instrumentation fixture."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
import zipfile

API_URL = "https://api.xposed.info/de/robv/android/xposed/api/82/api-82.jar"
API_SHA256 = "f48c635f1c7469fdec0e00ad2ea0b7a6b2f5b55065784a35b7ca3a84615e8e25"


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


def main():
    source = Path(__file__).resolve().parent
    output = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else source.parents[1] / "dist/xposed-validation"
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "Android/Sdk")
    android = sdk / "platforms/android-36/android.jar"
    build_tools = sdk / "build-tools/36.0.0"
    if not android.is_file() or not (build_tools / "aapt2").is_file():
        raise SystemExit("Install Android SDK platform 36 and build-tools 36.0.0")
    output.mkdir(parents=True, exist_ok=True)
    api = output / "xposed-api-82.jar"
    if not api.is_file():
        with urllib.request.urlopen(API_URL, timeout=30) as response:
            api.write_bytes(response.read())
    if hashlib.sha256(api.read_bytes()).hexdigest() != API_SHA256:
        raise SystemExit("Xposed API download checksum mismatch")
    classes = output / "classes"
    dex = output / "dex"
    for path in (classes, dex):
        if path.exists():
            shutil.rmtree(path)
        path.mkdir()
    run("javac", "-proc:none", "-source", "8", "-target", "8", "-classpath",
        os.pathsep.join(map(str, (android, api))), "-d", classes, *sorted(source.glob("*.java")))
    key = output / "test.keystore"
    if not key.exists():
        run("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "fixture", "-keyalg", "RSA", "-validity", "3650", "-dname", "CN=Flygisk test fixture")
    for name, manifest, module in (("flygisk-validation", "AndroidManifest.xml", True),
                                    ("flygisk-target", "TargetManifest.xml", False)):
        selected = [path for path in sorted(classes.rglob("*.class")) if path.name.startswith("Module") == module]
        run(build_tools / "d8", "--min-api", "29", "--lib", android, "--classpath", api,
            "--output", dex, *selected)
        unsigned = output / (name + "-unsigned.apk")
        run(build_tools / "aapt2", "link", "-I", android, "--manifest", source / manifest, "-o", unsigned)
        with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.write(dex / "classes.dex", "classes.dex")
            if module:
                archive.writestr("assets/xposed_init", "meow.nyx.flygisk.validation.Module\n")
        aligned = output / (name + "-aligned.apk")
        run(build_tools / "zipalign", "-f", "4", unsigned, aligned)
        apk = output / (name + ".apk")
        run(build_tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture",
            "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", apk, aligned)
        run(build_tools / "apksigner", "verify", apk)
        print(apk)


if __name__ == "__main__":
    main()
