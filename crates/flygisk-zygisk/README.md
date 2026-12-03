`flygisk-zygisk` builds `libflygisk.so` and exports `flygisk_entry`.
The entry function validates the shared entry ABI and returns `-ENOTSUP`
for valid requests or `-EINVAL` for malformed requests. Loading the library
does not install hooks or contact a daemon.

This crate does not implement a Zygisk runtime. It does not load modules,
alter Zygote JNI methods, change mount namespaces, or unload itself.
Build and symbol-export checks do not establish runtime compatibility.
