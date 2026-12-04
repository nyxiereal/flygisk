`flygisk-zygisk` builds the Zygisk runtime library, `libflygisk.so`.
On Android, its constructor activates inside root Zygote processes, contacts
`flygiskd`, and initializes the runtime hooks. The exported `flygisk_entry`
validates the shared entry ABI and calls the same runtime initialization path.

The runtime loads selected Zygisk modules and handles their specialization
callbacks. The KernelSU module's boot script supplies the NativeBridge startup
property. A metamodule or Flygisk's fallback mounter publishes the libraries.

Build and symbol-export checks do not establish runtime compatibility. Test
the installed module after reboot on the target Android device.
