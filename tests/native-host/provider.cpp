// SPDX-License-Identifier: GPL-3.0-or-later
extern "C" __attribute__((visibility("default"),noinline)) int fixture_value(){return 23;}
extern "C" __attribute__((visibility("default"),noinline)) int fixture_inline(int argument){volatile int input=argument;return input+31;}
extern "C" __attribute__((visibility("hidden"),used,noinline)) int fixture_debug_only(int argument){return argument+91;}
