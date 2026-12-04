import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile

if __package__:
    from . import package
else:
    import package

SPEC = importlib.util.spec_from_file_location("android_ndk", Path(__file__).with_name("android-ndk.py"))
ndk = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ndk)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        project = Path(__file__).resolve().parent.parent
        for name in ("LICENSE", "CHANGELOG.md"):
            shutil.copyfile(project / name, self.root / name)
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
        shutil.copytree(project / "module", self.root / "module")
        shutil.copytree(project / "tools/native-vendor", self.root / "tools/native-vendor")
        self.properties = self.root / "module/module.prop"
        self.properties.write_text("id=flygisk\nname=Flygisk\nversion=v0.1.0\nversionCode=1\n"
                                   "author=test\ndescription=Release test fixture\n")
        for target, bits, machine in (("aarch64-linux-android", 2, 183), ("armv7-linux-androideabi", 1, 40)):
            directory = self.root / "target" / target / "release"
            directory.mkdir(parents=True)
            header = bytearray(64)
            header[:6] = b"\x7fELF" + bytes([bits, 1])
            header[16:18] = (3).to_bytes(2, "little")
            header[18:20] = machine.to_bytes(2, "little")
            for name in ("flygiskd", "libflygisk.so", "libflygisk_native.so", "libshadowhook.so", "libshadowhook_nothing.so"):
                (directory / name).write_bytes(header + name.encode())

    def test_archive_is_reproducible_after_source_mtime_and_mode_changes(self):
        archive = package.package(self.root)
        before = archive.read_bytes()
        sums = (self.root / "dist/SHA256SUMS").read_bytes()
        for source in (self.root / "module").rglob("*"):
            if source.is_file():
                os.utime(source, (1750000000, 1750000000))
                source.chmod(0o600)
        self.assertEqual(package.package(self.root).read_bytes(), before)
        self.assertEqual((self.root / "dist/flygisk.zip").read_bytes(), before)
        self.assertEqual((self.root / "dist/SHA256SUMS").read_bytes(), sums)
        with zipfile.ZipFile(archive) as output:
            self.assertEqual(output.namelist(), sorted(output.namelist()))
            self.assertFalse(any(name == "system" or name.startswith("system/") for name in output.namelist()))
            self.assertEqual({entry.date_time for entry in output.infolist()}, {(1980, 1, 1, 0, 0, 0)})
            for name, mode in (("bin/flygiskd", 0o755), ("bin/flygisk-cp32", 0o755),
                               ("post-fs-data.sh", 0o755), ("lib/libflygisk.so", 0o644),
                               ("lib64/libflygisk.so", 0o644), ("LICENSE", 0o644)):
                entry = output.getinfo(name)
                self.assertEqual(stat.S_IMODE(entry.external_attr >> 16), mode)
                self.assertEqual(output.read(name), (self.root / "dist/stage" / name).read_bytes())
            for name in ("LICENSE", "webroot/NOTICE", "webroot/LICENSE-material-icons.txt"):
                source = self.root / "LICENSE" if name == "LICENSE" else self.root / "module" / name
                self.assertEqual(output.read(name), source.read_bytes())
            self.assertIn(b"updateJson=https://github.com/nyxiereal/flygisk/releases/latest/download/update.json\n", output.read("module.prop"))

    def test_archive_rejects_system_overlay_payloads(self):
        overlay = self.root / "module/system/lib64"
        overlay.mkdir(parents=True)
        (overlay / "old.so").write_bytes(b"old")
        with self.assertRaisesRegex(ValueError, "System overlay"):
            package.package(self.root)

    def test_release_metadata_and_checksums_match_downloads(self):
        archive = package.package(self.root, "example/flygisk", "v0.1.0", epoch=1700000000)
        update = json.loads((self.root / "dist/update.json").read_text())
        self.assertEqual(update, {"version": "v0.1.0", "versionCode": 1,
                                 "zipUrl": "https://github.com/example/flygisk/releases/download/v0.1.0/flygisk-v0.1.0.zip",
                                 "changelog": "https://github.com/example/flygisk/releases/download/v0.1.0/changelog.md"})
        for line in (self.root / "dist/SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.root / "dist" / name).read_bytes()).hexdigest(), digest)
        self.assertEqual((self.root / "dist" / f"{archive.name}.sha256").read_text(),
                         (self.root / "dist/SHA256SUMS").read_text().splitlines()[0] + "\n")

    def test_rejects_mismatched_versions_tags_and_unsafe_repositories(self):
        original = self.properties.read_text()
        for replacement in ("version=v0.2.0", "version=../../outside", "versionCode=0", "versionCode=2147483648"):
            with self.subTest(replacement=replacement):
                key = replacement.partition("=")[0]
                self.properties.write_text("\n".join(replacement if line.startswith(key + "=") else line
                                                     for line in original.splitlines()) + "\n")
                with self.assertRaises(ValueError):
                    package.package(self.root)
                self.assertFalse((self.root / "dist").exists())
        self.properties.write_text(original)
        for arguments in ({"tag": "v0.2.0"}, {"repository": "owner/repo/../../bad"},
                          {"repository": "owner/.."},
                          {"repository": "https://github.com/owner/repo"}, {"epoch": 0}):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                package.package(self.root, **arguments)

    def test_rejects_malformed_workspace_semver_and_duplicate_properties(self):
        cargo = self.root / "Cargo.toml"
        original = cargo.read_text()
        for invalid in ("../0.1.0", "01.0.0", "0.1.0-..", "0.1.0-01", "0.1.0+.."):
            with self.subTest(version=invalid):
                cargo.write_text(original.replace('version = "0.1.0"', f'version = "{invalid}"'))
                with self.assertRaisesRegex(ValueError, "semantic version"):
                    package.package(self.root)
        cargo.write_text(original)
        self.properties.write_text(self.properties.read_text() + "id=other\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            package.package(self.root)

    def test_rejects_escaping_paths_missing_notices_and_wrong_architecture(self):
        unsafe = self.root / "module/webroot/link"
        unsafe.symlink_to(self.root / "Cargo.toml")
        with self.assertRaisesRegex(ValueError, "Unsafe module path"):
            package.package(self.root)
        unsafe.unlink()
        unsafe = self.root / "module" / "bad\\path"
        unsafe.write_text("bad")
        with self.assertRaisesRegex(ValueError, "Unsafe module path"):
            package.package(self.root)
        unsafe.unlink()
        (self.root / "target/armv7-linux-androideabi/release/libflygisk.so").write_bytes(
            (self.root / "target/aarch64-linux-android/release/libflygisk.so").read_bytes())
        with self.assertRaisesRegex(ValueError, "Expected a armv7"):
            package.package(self.root)
        for required in ("webroot/NOTICE", "common.sh", "boot-completed.sh"):
            source = self.root / "module" / required
            data = source.read_bytes()
            source.unlink()
            with self.subTest(required=required), self.assertRaisesRegex(ValueError, "Missing required module file"):
                package.package(self.root)
            source.write_bytes(data)
        self.assertFalse((self.root / "dist").exists())


class NdkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"

    def fake_ndk(self, root):
        host = "darwin-x86_64" if ndk.platform.system() == "Darwin" else "linux-x86_64"
        directory = root / "toolchains/llvm/prebuilt" / host / "bin"
        directory.mkdir(parents=True)
        for target in ndk.TARGETS.values():
            compiler = directory / f"{target}29-clang"
            compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            compiler.chmod(0o755)
        return root

    def test_explicit_ndk_precedence_and_invalid_override(self):
        first = self.fake_ndk(self.root / "ndk with spaces")
        second = self.fake_ndk(self.root / "other")
        env = {"ANDROID_NDK_HOME": str(first), "ANDROID_NDK_ROOT": str(second)}
        self.assertEqual(ndk.find_ndk(env, self.home), first)
        self.assertEqual(ndk.find_ndk({"ANDROID_NDK_ROOT": str(second)}, self.home), second)
        env["ANDROID_NDK_HOME"] = str(self.root / "missing")
        with self.assertRaisesRegex(ValueError, "ANDROID_NDK_HOME"):
            ndk.find_ndk(env, self.home)

    def test_sdk_variables_and_default_home_find_the_pinned_version(self):
        sdk = self.root / "sdk"
        expected = self.fake_ndk(sdk / "ndk" / ndk.NDK_VERSION)
        for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
            with self.subTest(key=key):
                self.assertEqual(ndk.find_ndk({key: str(sdk)}, self.home), expected)
        with self.assertRaisesRegex(ValueError, "sdkmanager"):
            ndk.find_ndk({}, self.home)
        expected = self.fake_ndk(self.home / "Android/Sdk/ndk" / ndk.NDK_VERSION)
        self.assertEqual(ndk.find_ndk({}, self.home), expected)

    def test_wrappers_preserve_arguments_with_spaces_and_choose_correct_target(self):
        root = self.fake_ndk(self.root / "ndk with spaces")
        env = dict(os.environ, ANDROID_NDK_HOME=str(root))
        for target, name in (("aarch64-linux-android", "aarch64"), ("armv7-linux-androideabi", "armv7")):
            wrapper = Path(__file__).resolve().parent / f"ndk-link-{name}.sh"
            result = subprocess.run([str(wrapper), "--print"], check=True, capture_output=True, text=True, env=env)
            self.assertEqual(Path(result.stdout.strip()), ndk.linker(target, env, self.home))
            result = subprocess.run([str(wrapper), "one argument", "-o", "output file"], check=True,
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.stdout.splitlines(), ["one argument", "-o", "output file"])


if __name__ == "__main__":
    unittest.main()
