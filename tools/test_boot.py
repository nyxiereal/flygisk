import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class BootHookTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.module = self.root / "module"
        shutil.copytree(Path(__file__).resolve().parent.parent / "module", self.module)
        self.commands = self.root / "commands"
        self.commands.mkdir()
        (self.module / "bin").mkdir(exist_ok=True)
        self.calls = self.root / "calls"
        self.env = dict(os.environ, MODDIR=str(self.module), CALLS=str(self.calls),
                        FIXTURE=str(self.root), PATH=f"{self.commands}:{os.environ['PATH']}")
        self.executable(self.commands / "getprop", '#!/bin/sh\ncase "$1" in\n'
                        'sys.boot_completed) echo 1 ;;\n*) printf "%s\\n" "${BRIDGE_VALUE:-0}" ;;\nesac\n')
        self.executable(self.commands / "sleep", '#!/bin/sh\nexit 0\n')

    def executable(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def run_common(self, script):
        return subprocess.run(["sh", "-c", '. "$MODDIR/common.sh"\n' + script],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_resetprop_tries_root_manager_tools_and_apd_fallback_in_order(self):
        candidates = ["/data/adb/ksu/bin/resetprop", "/data/adb/ap/bin/resetprop",
                      "/data/adb/magisk/resetprop", "/bin/resetprop", "/data/adb/apd"]
        for candidate in candidates:
            self.executable(self.root / candidate.lstrip("/"), '#!/bin/sh\n'
                            'printf "%s|%s\\n" "$0" "$*" >> "$CALLS"\n[ "$0" = "$SUCCESS" ]\n')
        script = '''
fg_run_resetprop() {
    case "$1" in /*) binary="$FIXTURE$1" ;; *) binary="$FIXTURE/bin/$1" ;; esac
    shift
    "$binary" "$@"
}
fg_resetprop ro.dalvik.vm.native.bridge 0
'''
        for index, candidate in enumerate(candidates):
            with self.subTest(candidate=candidate):
                self.calls.unlink(missing_ok=True)
                self.env["SUCCESS"] = str(self.root / candidate.lstrip("/"))
                result = self.run_common(script)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.calls.read_text().splitlines()
                self.assertEqual(len(calls), index + 1)
                expected_args = "resetprop ro.dalvik.vm.native.bridge 0" if candidate.endswith("apd") else "ro.dalvik.vm.native.bridge 0"
                self.assertEqual(calls[-1], self.env["SUCCESS"] + "|" + expected_args)

    def test_foreign_bridge_is_neither_armed_nor_restored(self):
        self.env["BRIDGE_VALUE"] = "libhoudini.so"
        result = self.run_common('fg_resetprop() { echo changed >> "$CALLS"; }\n'
                                 'fg_restore_bridge || exit 20\n'
                                 'if fg_arm_bridge; then exit 21; fi\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.calls.exists())
        self.env["BRIDGE_VALUE"] = "libflygisk.so"
        self.executable(self.module / "bin/flygiskd", '#!/bin/sh\n'
                        '[ "$*" = "boot original-bridge" ] && echo 0\n')
        result = self.run_common('fg_resetprop() { printf "%s\\n" "$*" >> "$CALLS"; }\nfg_restore_bridge\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text(), "ro.dalvik.vm.native.bridge 0\n")

    def test_installer_rejects_unsupported_android_before_installing_files(self):
        for api, message in [("29", "requires Android 11"),
                             ("invalid", "Cannot determine"),
                             ("30", "Install Flygisk through")]:
            with self.subTest(api=api):
                env = dict(self.env, API=api, ARCH="arm64", KSU="false", APATCH="false",
                           APATCH_VER_CODE="", MAGISK_VER_CODE="",
                           TEST_CUSTOMIZE=str(self.module / "customize.sh"))
                result = subprocess.run(["sh", "-c", 'abort() { echo "$*"; exit 1; }\n. "$TEST_CUSTOMIZE"'],
                                        env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stdout)

    def test_service_safe_disables_after_ready_daemon_dies_without_restarting_it(self):
        self.executable(self.module / "bin/flygiskd", '''#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
    'ctl status')
        if [ -f "$FIXTURE/status-seen" ]; then
            echo '{"daemon_running":false}'
        else
            : > "$FIXTURE/status-seen"
            echo '{"daemon_running":true}'
        fi ;;
    'boot original-bridge') echo 0 ;;
    'boot check'|'boot ready'|'boot complete'|'boot fail daemon_lost_reboot_required') exit 0 ;;
    *) exit 30 ;;
esac
''')
        result = subprocess.run(["sh", str(self.module / "service.sh")], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertIn("boot ready", calls)
        self.assertIn("boot complete", calls)
        self.assertIn("boot fail daemon_lost_reboot_required", calls)
        self.assertNotIn("daemon", calls)

    def test_post_fs_data_stops_after_three_failed_initial_daemon_attempts(self):
        self.executable(self.module / "bin/flygiskd", '''#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
    'boot begin'|'mount'|'boot fail startup_retry_limit') exit 0 ;;
    'boot attempt')
        count=$(cat "$FIXTURE/attempts" 2>/dev/null) || count=0
        [ "$count" -lt 3 ] || exit 1
        echo $((count + 1)) > "$FIXTURE/attempts" ;;
    'ctl status') echo '{"daemon_running":false}' ;;
    daemon) exit 1 ;;
    'boot original-bridge') echo 0 ;;
    *) exit 30 ;;
esac
''')
        result = subprocess.run(["sh", str(self.module / "post-fs-data.sh")], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls.count("daemon"), 3)
        self.assertEqual(calls.count("boot attempt"), 4)
        self.assertIn("boot fail startup_retry_limit", calls)

    def test_service_retries_a_transient_status_failure_while_the_daemon_is_alive(self):
        with (self.module / "common.sh").open("a") as script:
            script.write('\nfg_daemon_alive() { return 0; }\n')
        self.executable(self.module / "bin/flygiskd", '''#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
    'boot check')
        count=$(cat "$FIXTURE/checks" 2>/dev/null) || count=0
        echo $((count + 1)) > "$FIXTURE/checks"
        [ "$count" -lt 2 ] ;;
    'ctl status')
        if [ ! -f "$FIXTURE/status-seen" ]; then
            : > "$FIXTURE/status-seen"
            exit 75
        fi
        echo '{"daemon_running":true}' ;;
    'boot original-bridge') echo 0 ;;
    'boot ready'|'boot complete') exit 0 ;;
    *) exit 30 ;;
esac
''')
        result = subprocess.run(["sh", str(self.module / "service.sh")], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls.count("ctl status"), 2)
        self.assertIn("boot ready", calls)
        self.assertFalse(any(call.startswith("boot fail ") for call in calls))

    def test_service_bounds_retries_and_distinguishes_an_unresponsive_daemon(self):
        with (self.module / "common.sh").open("a") as script:
            script.write('\nfg_daemon_alive() { return 0; }\n')
        self.executable(self.module / "bin/flygiskd", '''#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
    'ctl status') exit 75 ;;
    'boot original-bridge') echo 0 ;;
    'boot check'|'boot fail daemon_unresponsive_reboot_required') exit 0 ;;
    *) exit 30 ;;
esac
''')
        result = subprocess.run(["sh", str(self.module / "service.sh")], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls.count("ctl status"), 3)
        self.assertIn("boot fail daemon_unresponsive_reboot_required", calls)
        self.assertNotIn("boot fail daemon_lost_reboot_required", calls)
        self.assertNotIn("daemon", calls)


if __name__ == "__main__":
    unittest.main()
