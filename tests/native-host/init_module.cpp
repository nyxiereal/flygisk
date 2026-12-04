// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_api.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uid_t replacement_getuid() { return 77777; }

__attribute__((noinline, visibility("default")))
extern "C" int init_probe_inline_target(int x) {
    asm volatile("" : "+r"(x));
    return x + 10;
}

static int replacement_inline(int x) { return x + 100; }

__attribute__((noinline))
static uid_t call_getuid_via_plt() {
    return getuid();
}

static bool walk_once(const char *name, void *address, size_t, void *data) {
    auto *count = static_cast<int *>(data);
    if (name && address) ++*count;
    return *count < 1;
}

struct InitReport {
    uint32_t magic;
    uint32_t nonce;
    uint32_t abi_bits;
    uint32_t pid;
    uint32_t uid;
    uint32_t mask;
    char exe[128];
};

struct InitAck {
    uint32_t magic;
    uint32_t nonce;
    uint32_t comp_pid;
    uint32_t comp_uid;
};

static bool transfer(int fd, void *buffer, size_t size, bool sending) {
    auto *bytes = static_cast<unsigned char *>(buffer);
    size_t count = 0;
    while (count < size) {
        ssize_t done = sending ? send(fd, bytes + count, size - count, MSG_NOSIGNAL)
                               : recv(fd, bytes + count, size - count, 0);
        if (done <= 0) return false;
        count += static_cast<size_t>(done);
    }
    return true;
}

static void companion_loaded() {}

static void companion_connected(int fd) {
    timeval timeout{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    InitReport req{};
    if (!transfer(fd, &req, sizeof(req), false) || req.magic != 0x4647494eu) {
        close(fd);
        return;
    }
    req.exe[sizeof(req.exe) - 1] = '\0';
    InitAck ack{req.magic, req.nonce, static_cast<uint32_t>(getpid()),
                static_cast<uint32_t>(geteuid())};
    if (!transfer(fd, &ack, sizeof(ack), true)) {
        close(fd);
        return;
    }
    uint32_t final_mask = req.mask;
    (void)transfer(fd, &final_mask, sizeof(final_mask), false);
    close(fd);

    char path[128];
    snprintf(path, sizeof(path), "/data/adb/flygisk-init-test/report-%u.json", req.abi_bits);
    FILE *out = fopen(path, "w");
    if (out) {
        fprintf(out,
                "{\"abi\":%u,\"pid\":%u,\"uid\":%u,\"companion_pid\":%u,"
                "\"companion_uid\":%u,\"mask\":%u,\"exe\":\"%s\"}\n",
                req.abi_bits, req.pid, req.uid, ack.comp_pid, ack.comp_uid, final_mask, req.exe);
        fclose(out);
    }
}

static void loaded(void *self, const NativeApi *api) {
    unsigned mask = 1;
    if (api->get_runtime() == nullptr) mask |= 2;

    void *libc_res = api->new_resolver("libc.so", nullptr);
    size_t sz = 0;
    void *exact = libc_res ? api->lookup(libc_res, "getpid", false, &sz) : nullptr;
    void *pref = libc_res ? api->lookup(libc_res, "getpi", true, nullptr) : nullptr;
    int walked = 0;
    if (libc_res) api->for_each(libc_res, walk_once, &walked);
    size_t miss_sz = 99;
    bool miss_ok =
        libc_res && api->lookup(libc_res, "flygisk_missing_sym", false, &miss_sz) == nullptr &&
        miss_sz == 0;
    void *wrong = api->new_resolver("libc.so", reinterpret_cast<void *>(1));
    void *absent = api->new_resolver("lib_flygisk_definitely_absent.so", nullptr);
    if (libc_res && api->get_base(libc_res) && exact && sz > 0 && pref && walked == 1) mask |= 4;
    if (miss_ok && !wrong && !absent) mask |= 128;
    if (wrong) api->free_resolver(wrong);
    if (absent) api->free_resolver(absent);
    if (libc_res) api->free_resolver(libc_res);

    Dl_info self_info{};
    uid_t real_uid = call_getuid_via_plt();
    if (dladdr(reinterpret_cast<void *>(&loaded), &self_info) && self_info.dli_fbase) {
        void *orig = nullptr;
        int rc = api->plt_hook(self_info.dli_fbase, "getuid",
                               reinterpret_cast<void *>(replacement_getuid), &orig);
        bool hooked = rc == 0 && orig != nullptr && call_getuid_via_plt() == 77777;
        int unrc = orig ? api->plt_hook(self_info.dli_fbase, "getuid", orig, nullptr) : 1;
        if (hooked && unrc == 0 && call_getuid_via_plt() == real_uid) mask |= 8;
    }

    void *tramp = nullptr;
    void *target_addr = reinterpret_cast<void *>(&init_probe_inline_target);
    int irc = api->inline_hook(target_addr, reinterpret_cast<void *>(replacement_inline), &tramp);
    bool iok = irc == 0 && tramp != nullptr && init_probe_inline_target(10) == 110 &&
               reinterpret_cast<int (*)(int)>(tramp)(10) == 20;
    void *dup = nullptr;
    bool dup_rej =
        irc == 0 &&
        api->inline_hook(target_addr, reinterpret_cast<void *>(replacement_inline), &dup) != 0 &&
        dup == nullptr;
    int iun = irc == 0 ? api->inline_unhook(target_addr) : 1;
    if (iok && iun == 0 && init_probe_inline_target(10) == 20) mask |= 16;
    if (dup_rej && api->inline_unhook(target_addr) != 0) mask |= 64;

    int fd = api->connect_companion(self);
    if (fd >= 0) {
        timeval timeout{3, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        InitReport req{};
        req.magic = 0x4647494eu;
        req.nonce = 0x13572468u;
        req.abi_bits = sizeof(void *) == 8 ? 64u : 32u;
        req.pid = static_cast<uint32_t>(getpid());
        req.uid = static_cast<uint32_t>(real_uid);
        req.mask = mask;
        ssize_t n = readlink("/proc/self/exe", req.exe, sizeof(req.exe) - 1);
        if (n > 0) req.exe[n] = '\0';
        InitAck ack{};
        if (transfer(fd, &req, sizeof(req), true) && transfer(fd, &ack, sizeof(ack), false) &&
            ack.magic == req.magic && ack.nonce == req.nonce && ack.comp_pid > 0 &&
            ack.comp_uid == 0) {
            mask |= 32;
            uint32_t final_mask = mask;
            (void)transfer(fd, &final_mask, sizeof(final_mask), true);
        }
        close(fd);
    }
}

extern "C" {
__attribute__((visibility("default"))) NativeModule zn_module{4, loaded};
__attribute__((visibility("default"))) CompanionModule zn_companion_module{4, companion_loaded,
                                                                         companion_connected};
}
