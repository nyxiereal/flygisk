// SPDX-License-Identifier: GPL-3.0-or-later
#include <unistd.h>

extern "C" __attribute__((visibility("default"))) int fixture_pid() { return getpid(); }
extern "C" __attribute__((visibility("default"))) int fixture_parent_pid() { return getppid(); }
