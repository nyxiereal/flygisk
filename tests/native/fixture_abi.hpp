// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifndef FIXTURE_API
#error FIXTURE_API must select API 1 through 5
#endif
static_assert(FIXTURE_API >= 1 && FIXTURE_API <= 5);

// Own declarations of the layouts documented in Magisk's zygisk/module.hpp.
struct AppArgs {
    jint *uid;
    jint *gid;
    jintArray *gids;
    jint *runtime_flags;
#if FIXTURE_API >= 3
    jobjectArray *rlimits;
#endif
    jint *mount_external;
    jstring *se_info;
    jstring *nice_name;
    jstring *instruction_set;
    jstring *app_data_dir;
#if FIXTURE_API >= 3
    jintArray *fds_to_ignore;
#endif
    jboolean *is_child_zygote;
    jboolean *is_top_app;
    jobjectArray *pkg_data_info_list;
    jobjectArray *whitelisted_data_info_list;
    jboolean *mount_data_dirs;
    jboolean *mount_storage_dirs;
#if FIXTURE_API >= 5
    jboolean *mount_sysprop_overrides;
#endif
};

struct ServerArgs {
    jint *uid;
    jint *gid;
    jintArray *gids;
    jint *runtime_flags;
    jlong *permitted_capabilities;
    jlong *effective_capabilities;
};

struct ModuleAbi {
    long api_version;
    void *instance;
    void (*pre_app)(void *, AppArgs *);
    void (*post_app)(void *, const AppArgs *);
    void (*pre_server)(void *, ServerArgs *);
    void (*post_server)(void *, const ServerArgs *);
};

struct Api {
    void *instance;
    bool (*register_module)(Api *, ModuleAbi *);
    void (*hook_jni)(JNIEnv *, const char *, JNINativeMethod *, int);
#if FIXTURE_API >= 4
    void (*plt_register)(dev_t, ino_t, const char *, void *, void **);
    bool (*exempt_fd)(int);
#else
    void (*plt_register)(const char *, const char *, void *, void **);
    void (*plt_exclude)(const char *, const char *);
#endif
    bool (*plt_commit)();
    int (*connect_companion)(void *);
    void (*set_option)(void *, int);
#if FIXTURE_API >= 2
    int (*get_module_dir)(void *);
    uint32_t (*get_flags)(void *);
#endif
};

static_assert(sizeof(ModuleAbi) == 6 * sizeof(void *));
static_assert(sizeof(ServerArgs) == 6 * sizeof(void *));
static_assert(sizeof(Api) == (FIXTURE_API == 1 ? 8 : 10) * sizeof(void *));
static_assert(sizeof(AppArgs) == (FIXTURE_API <= 2 ? 15 : FIXTURE_API <= 4 ? 17 : 18) * sizeof(void *));
static_assert(offsetof(Api, plt_register) == 3 * sizeof(void *));
static_assert(offsetof(Api, plt_commit) == 5 * sizeof(void *));
static_assert(offsetof(AppArgs, nice_name) == (FIXTURE_API <= 2 ? 6 : 7) * sizeof(void *));
