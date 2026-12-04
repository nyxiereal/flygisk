#!/usr/bin/env python3
"""Build a temporary zn_modules.txt module to validate automatic init attachment."""
import argparse
import importlib.util
from pathlib import Path
import subprocess

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parents[1]


def run(*args):
    subprocess.run([str(x) for x in args], check=True)


def build(output, target64, target32):
    spec = importlib.util.spec_from_file_location("ndk", ROOT / "tools/android-ndk.py")
    ndk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ndk)

    module = output / "modules/flygisk_test_init"
    module.mkdir(parents=True, exist_ok=True)
    (module / "skip_mount").write_bytes(b"")
    (module / "module.prop").write_text(
        "id=flygisk_test_init\n"
        "name=Flygisk init attachment probe\n"
        "version=1\n"
        "versionCode=1\n"
        "author=Flygisk\n"
        "description=Temporary native init attachment conformance probe\n"
    )
    flags = [
        "-x", "c++", "-std=c++17", "-O1", "-fPIC", "-fno-exceptions", "-fno-rtti",
        "-fno-builtin", "-Wall", "-Wextra", "-Werror", "-Wl,-z,relro,-z,now",
        "-Wl,--build-id=none", "-shared",
    ]
    manifest = []
    for abi, triple, target in [
        ("arm64-v8a", "aarch64-linux-android", target64),
        ("armeabi-v7a", "armv7-linux-androideabi", target32),
    ]:
        compiler = ndk.linker(triple)
        native = module / "native" / abi
        native.mkdir(parents=True, exist_ok=True)
        library = native / "init_module.so"
        run(compiler, *flags, SOURCE / "init_module.cpp", "-ldl", "-o", library)
        if target:
            manifest.append(f"{target} companion native/{abi}/init_module.so")
        print(f"{abi}: {library}", flush=True)
    (module / "zn_modules.txt").write_text("\n".join(manifest) + "\n")
    print(module)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=SOURCE / "out")
    parser.add_argument("--target64", default="path=/system/bin/rss_hwm_reset")
    parser.add_argument("--target32", default="name=drmserver")
    args = parser.parse_args()
    build(args.output.expanduser().resolve(), args.target64, args.target32)
