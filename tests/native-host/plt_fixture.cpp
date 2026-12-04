// SPDX-License-Identifier: GPL-3.0-or-later
#include <unistd.h>

extern "C" __attribute__((visibility("default"), noinline)) uid_t fixture_plt_uid() {
    return getuid();
}
extern "C" __attribute__((visibility("default"), noinline)) gid_t fixture_plt_gid() {
    return getgid();
}
