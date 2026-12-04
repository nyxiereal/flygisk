// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stdbool.h>
#include <stddef.h>
// Independent declarations of the functional ZygiskNext API v4 ABI.
struct NativeApi {
    int (*plt_hook)(void *,const char *,void *,void **);
    int (*inline_hook)(void *,void *,void **);
    int (*inline_unhook)(void *);
    void *(*new_resolver)(const char *,void *);
    void (*free_resolver)(void *);
    void *(*get_base)(void *);
    void *(*lookup)(void *,const char *,bool,size_t *);
    void (*for_each)(void *,bool (*)(const char *,void *,size_t,void *),void *);
    int (*connect_companion)(void *);
    const void *(*get_runtime)();
};
struct NativeModule {int version;void (*loaded)(void *,const NativeApi *);};
struct CompanionModule {int version;void (*loaded)();void (*connected)(int);};
static_assert(sizeof(NativeApi)==10*sizeof(void *));
static_assert(offsetof(NativeModule,loaded)==sizeof(void *));
static_assert(sizeof(NativeModule)==2*sizeof(void *));
static_assert(sizeof(CompanionModule)==3*sizeof(void *));
