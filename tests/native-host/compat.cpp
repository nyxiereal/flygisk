// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_api.h"
#include <android/dlext.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uid_t replacement_uid() { return 73331; }
static gid_t replacement_gid() { return 74442; }
static int replacement_inline(int value) { return value + 41; }

#if defined(__aarch64__)
#define BODY_ONE "add w0, w0, #1\nnop\nnop\nret\n"
#define BODY_TWO "add w0, w0, #2\nnop\nnop\nret\n"
#else
#define BODY_ONE "add r0, r0, #1\nnop\nnop\nbx lr\n"
#define BODY_TWO "add r0, r0, #2\nnop\nnop\nbx lr\n"
asm(".syntax unified\n.arm\n");
#endif
asm(".text\n.balign 16\n.global zn_adjacent_one\n.hidden zn_adjacent_one\n"
    ".type zn_adjacent_one, %function\nzn_adjacent_one:\n" BODY_ONE
    ".size zn_adjacent_one, .-zn_adjacent_one\n"
    ".global zn_adjacent_two\n.hidden zn_adjacent_two\n"
    ".type zn_adjacent_two, %function\nzn_adjacent_two:\n" BODY_TWO
    ".size zn_adjacent_two, .-zn_adjacent_two\n");
extern "C" int zn_adjacent_one(int);
extern "C" int zn_adjacent_two(int);

struct Work {
    const NativeApi *api;
    void *base;
    const char *symbol;
    void *replacement;
    void *expected_original;
    unsigned (*call)();
    unsigned expected;
    pthread_barrier_t *barrier;
    bool passed;
};

static void *patch_repeatedly(void *data) {
    auto &work = *static_cast<Work *>(data);
    work.passed = true;
    for (unsigned i = 0; i < 50; ++i) {
        pthread_barrier_wait(work.barrier);
        void *original = nullptr;
        int status = work.api->plt_hook(work.base, work.symbol, work.replacement, &original);
        work.passed &= status == 0 && original == work.expected_original && work.call() == work.expected;
        pthread_barrier_wait(work.barrier);
        if (original) {
            work.passed &= work.api->plt_hook(work.base, work.symbol, original, nullptr) == 0;
        }
    }
    return nullptr;
}

unsigned native_compat_checks(const NativeApi *api) {
    unsigned mask = 0;
    void *one = reinterpret_cast<void *>(zn_adjacent_one);
    void *two = reinterpret_cast<void *>(zn_adjacent_two);
    void *original_one = nullptr;
    void *original_two = nullptr;
    bool first = api->inline_hook(one, reinterpret_cast<void *>(replacement_inline), &original_one) == 0;
    bool second = api->inline_hook(two, reinterpret_cast<void *>(replacement_inline), &original_two) == 0;
    bool adjacent = first && second && zn_adjacent_one(1) == 42 && zn_adjacent_two(1) == 42;
    if (first) adjacent &= api->inline_unhook(one) == 0 && zn_adjacent_one(1) == 2;
    if (second) adjacent &= zn_adjacent_two(1) == 42 && api->inline_unhook(two) == 0 && zn_adjacent_two(1) == 3;
    if (adjacent) mask |= 256;

    char path[4096];
    ssize_t length = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (length <= 0) return mask;
    path[length] = 0;
    char *filename = strrchr(path, '/');
    if (!filename || static_cast<size_t>(filename - path) + sizeof("/libplt_fixture.so") > sizeof(path)) return mask;
    strcpy(filename, "/libplt_fixture.so");
    void *first_image = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    android_dlextinfo extension{};
    extension.flags = ANDROID_DLEXT_FORCE_LOAD;
    void *second_image = android_dlopen_ext(path, RTLD_NOW | RTLD_LOCAL, &extension);
    auto uid_one = first_image ? reinterpret_cast<unsigned (*)()>(dlsym(first_image, "fixture_plt_uid")) : nullptr;
    auto uid_two = second_image ? reinterpret_cast<unsigned (*)()>(dlsym(second_image, "fixture_plt_uid")) : nullptr;
    auto gid_one = first_image ? reinterpret_cast<unsigned (*)()>(dlsym(first_image, "fixture_plt_gid")) : nullptr;
    Dl_info image_one{}, image_two{};
    if (uid_one && uid_two && gid_one && dladdr(reinterpret_cast<void *>(uid_one), &image_one) &&
        dladdr(reinterpret_cast<void *>(uid_two), &image_two) && image_one.dli_fbase != image_two.dli_fbase) {
        void *original = nullptr;
        bool patched = api->plt_hook(image_one.dli_fbase, "getuid", reinterpret_cast<void *>(replacement_uid), &original) == 0;
        bool isolated = patched && original && uid_one() == 73331 && uid_two() == getuid();
        if (original) isolated &= api->plt_hook(image_one.dli_fbase, "getuid", original, nullptr) == 0;
        if (isolated && uid_one() == getuid() && uid_two() == getuid()) mask |= 512;

        pthread_barrier_t barrier;
        if (pthread_barrier_init(&barrier, nullptr, 2) == 0) {
            Work workers[] = {
                {api, image_one.dli_fbase, "getuid", reinterpret_cast<void *>(replacement_uid),
                 dlsym(RTLD_DEFAULT, "getuid"), uid_one, 73331, &barrier, false},
                {api, image_one.dli_fbase, "getgid", reinterpret_cast<void *>(replacement_gid),
                 dlsym(RTLD_DEFAULT, "getgid"), gid_one, 74442, &barrier, false},
            };
            pthread_t thread;
            if (pthread_create(&thread, nullptr, patch_repeatedly, &workers[1]) == 0) {
                patch_repeatedly(&workers[0]);
                pthread_join(thread, nullptr);
                if (workers[0].passed && workers[1].passed) mask |= 1024;
            }
            pthread_barrier_destroy(&barrier);
        }
    }
    if (second_image) dlclose(second_image);
    if (first_image) dlclose(first_image);
    fprintf(stderr, "FLYGISK_NATIVE_COMPAT {\"adjacent\":%s,\"instance\":%s,\"concurrent\":%s}\n",
            (mask & 256) ? "true" : "false", (mask & 512) ? "true" : "false", (mask & 1024) ? "true" : "false");
    return mask;
}
