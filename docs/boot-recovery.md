# Boot recovery

Flygisk records boot progress in `/data/adb/flygisk/boot.state`, protected by a
separate `boot.lock`. The directory uses mode 0700 and the record and lock use
0600. Writes use a new private file, fsync, atomic rename, and directory fsync.
Directory symlinks, file symlinks, hard-linked records, unexpected owners,
and unsafe permissions are rejected. A malformed record prevents startup and
puts the module into safe mode.

`post-fs-data.sh` starts the guard before mounting or changing NativeBridge.
It records `/proc/sys/kernel/random/boot_id`, the current property value,
and a startup deadline 120 seconds after initialization. Repeated hook calls
in one boot retain the original deadline and retry counter. A distinct boot
increments the failure counter only if the previous boot remained incomplete.
Two incomplete boots create the module's `disable` marker and prevent startup.
Explicit runtime failures and an expired deadline enter safe mode immediately.

Initial daemon startup allows at most three attempts. The late-start service
does not restart a daemon. Once required Zygotes are ready, the guard records
the daemon PID. Losing or replacing that daemon requires a reboot because its
random IPC address cannot reconnect existing Zygote clients. The service
records a safe-mode reason, restores NativeBridge if Flygisk still owns it,
and stops the daemon. It checks every three seconds after startup.

A failed status query first checks the recorded daemon PID and command line.
A missing daemon enters safe mode immediately. A matching live process gets
up to three consecutive failed health queries before the service records
`daemon_unresponsive_reboot_required`. A successful query clears that count.
Root-manager subprocesses have execution and output-collection deadlines, so
a stalled helper cannot hold a control command indefinitely.

Each captured root-manager output stream is limited to 1 MiB. A failed policy
refresh preserves validated exclusions, clears cached grant metadata, and
uses conservative Automatic policy until a refresh succeeds. `ctl status`
reports the refresh error in `root_error`.

A boot completes only after `sys.boot_completed=1`, the daemon responds, and
its required companion and Zygote flags are ready, with live Zygote PIDs.
`ro.zygote` determines
whether 64-bit, 32-bit, or both Zygotes are required. Unknown values do not
satisfy readiness. Completion clears the consecutive failure counter.

The hooks try resetprop in KernelSU, APatch, and Magisk directories, then on
PATH, then `/data/adb/apd resetprop`. They arm Flygisk only when the property
is empty or `0`. A different nonzero NativeBridge value prevents startup and
is preserved during recovery and uninstall. Restoration changes the property
only while its value is `libflygisk.so`. An orphaned Flygisk value without a
valid current boot record enters safe mode and is cleared to `0`.

All boot CLI commands require root:

```sh
/data/adb/modules/flygisk/bin/flygiskd boot status
/data/adb/modules/flygisk/bin/flygiskd boot reset
```

`boot reset` clears the failure record and removes a disable marker only if
the guard created it and its token still matches. An existing user marker,
a replaced marker, or a marker whose ownership cannot be established remains
in place. Reset blocks activation for the rest of the current boot. Reboot
after resetting, and re-enable the module through the root manager if a user
disable marker remains. Reset does not attempt live recovery.

The daemon can record a fatal failure through
`boot::command(&["fail".into(), reason])`. Reasons must be one line of at most
256 bytes. The first reason is retained. The CLI equivalent is
`flygiskd boot fail REASON`. Internal hook commands are `begin`, `attempt`,
`check`, `ready`, `complete`, and `original-bridge`. The last returns the raw
saved property value; other successful commands return JSON.

`ctl status` includes `boot_guard` with the boot ID, pending flag, failure and
attempt counts, readiness, pinned daemon PID, deadline, safe-mode reason,
disable-marker ownership, and reboot requirement. It can report malformed
state without making the rest of the status response unavailable.

These checks use isolated temporary directories and fake commands:

```sh
cargo test -p flygiskd --locked boot::tests
python3 -m unittest discover -s tools -p 'test_boot.py' -v
```

The guard cannot restore a previous property value after its record is lost.
For an orphaned Flygisk bridge it uses `0`. Device testing is required to
verify root-manager hook timing and the startup deadline on each ROM.
