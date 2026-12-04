`flygisk-zygisk` builds the Zygisk runtime library, `libflygisk.so`.
On Android, its constructor activates inside root Zygote processes, contacts
`flygiskd`, and initializes the runtime hooks. The exported `flygisk_entry`
validates the shared entry ABI and calls the same runtime initialization path.

The runtime loads selected Zygisk modules and handles their specialization
callbacks. The KernelSU module's boot script supplies the NativeBridge startup
property. A metamodule or Flygisk's fallback mounter publishes the libraries.

The runtime requires Android 11 or later. Android 10 returns `ENOTSUP` before
installing hooks. Unknown app or server JNI signatures produce an Android log
diagnostic and prevent the daemon's Zygote-ready event. A successful direct
entry reports hook installation, not completed JNI registration.

Runtime state belongs to the thread that initializes Zygote and its forked
copy. State-dependent module API calls on other threads return their failure
or empty result. Runtime access uses short checked borrows. No borrow survives
an ART, module, loader or fork call. Initialization becomes successful only
after required hooks install. An installation error restores installed hooks
before allowing retry. A failed rollback blocks retry with `EIO`.

System-server callbacks and app fork callbacks without matching ForkCommon deferral
cannot replace scalar arguments or Java object handles. These callbacks still
run, but Flygisk detects and restores such changes after each pre callback,
logs the rejection even when debug logging is off, and omits the child's
success event. Post callbacks see the restored values. Changes to the contents
of an existing Java array remain possible. `exemptFd` rejects fork paths
that cannot forward a replacement `fds_to_ignore` handle. Direct specialization
has already passed the FD sweep and does not need that handle. Modules that require
scalar or handle replacement must use a supported app deferral or direct
specialization path. Flygisk never runs these callbacks in the Zygote parent.

Build and symbol-export checks do not establish runtime compatibility. Test
the installed module after reboot on the target Android device.
