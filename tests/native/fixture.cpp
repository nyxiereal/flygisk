// SPDX-License-Identifier: GPL-3.0-or-later
#include "fixture_abi.hpp"
#include "probe_dex.h"

#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define STRINGIFY_INNER(x) #x
#define STRINGIFY(x) STRINGIFY_INNER(x)
#if defined(__aarch64__)
constexpr const char *ABI = "arm64-v8a";
#else
constexpr const char *ABI = "armeabi-v7a";
#endif
constexpr const char *TARGET = "meow.nyx.flygisk.target";
constexpr const char *PROBE_CLASS = "meow/nyx/flygisk/nativefixture/NativeProbe";
constexpr uint32_t ECHO_MAGIC = 0x46474331;
[[maybe_unused]] constexpr uint32_t DIRECTORY_REQUEST = 0xffffffff;
constexpr int DLCLOSE_MODULE_LIBRARY = 1;

struct State {
    Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool target = false;
    bool safe_unload = true;
    bool unload_requested = false;
    int exempt_fd = -1;
    dev_t exempt_dev = 0;
    ino_t exempt_ino = 0;
};
static State state;

static void event(const char *phase, const char *format, ...) {
    char fields[640];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(fields, sizeof(fields), format, arguments);
    va_end(arguments);
    __android_log_print(ANDROID_LOG_INFO, "FLYGISK_CONFORMANCE",
        "{\"api\":%d,\"abi\":\"%s\",\"pid\":%d,\"phase\":\"%s\",%s}",
        FIXTURE_API, ABI, getpid(), phase, fields);
}

static bool consume_exception(JNIEnv *env) {
    if (!env->ExceptionCheck()) return false;
    env->ExceptionClear();
    return true;
}

static bool is_target(const AppArgs *args) {
    if (!args || !args->nice_name || !*args->nice_name || state.env->ExceptionCheck()) return false;
    const char *name = state.env->GetStringUTFChars(*args->nice_name, nullptr);
    if (!name) {
        consume_exception(state.env);
        return false;
    }
    bool matches = strcmp(name, TARGET) == 0;
    state.env->ReleaseStringUTFChars(*args->nice_name, name);
    return matches;
}

static void allow_unload() {
    if (state.safe_unload && state.api->set_option) {
        state.api->set_option(state.api->instance, DLCLOSE_MODULE_LIBRARY);
        state.unload_requested = true;
    }
}

static int array_length(JNIEnv *env, jobjectArray *array) {
    if (!array || !*array) return -1;
    int count = env->GetArrayLength(*array);
    return consume_exception(env) ? -2 : count;
}

static void report_args(const char *phase, const AppArgs *a) {
    unsigned required = 0;
    const void *refs[] = { a->uid, a->gid, a->gids, a->runtime_flags, a->mount_external,
        a->se_info, a->nice_name, a->instruction_set, a->app_data_dir };
    for (unsigned i = 0; i < sizeof(refs) / sizeof(refs[0]); ++i) required |= (!!refs[i]) << i;
    unsigned optional = (!!a->is_child_zygote) | ((!!a->is_top_app) << 1)
        | ((!!a->pkg_data_info_list) << 2) | ((!!a->whitelisted_data_info_list) << 3)
        | ((!!a->mount_data_dirs) << 4) | ((!!a->mount_storage_dirs) << 5);
    int fds_present = -1, rlimits_present = -1, sysprop_present = -1;
#if FIXTURE_API >= 3
    fds_present = a->fds_to_ignore != nullptr;
    rlimits_present = a->rlimits != nullptr;
#endif
#if FIXTURE_API >= 5
    sysprop_present = a->mount_sysprop_overrides != nullptr;
#endif
    event(phase, "\"register\":true,\"target\":\"%s\",\"uid\":%d,\"euid\":%d,"
        "\"required_mask\":%u,\"optional_mask\":%u,\"pkg_count\":%d,\"whitelist_count\":%d,"
        "\"child_zygote\":%d,\"top_app\":%d,\"fds_member\":%d,\"rlimits_member\":%d,\"sysprop_member\":%d",
        TARGET, a->uid ? *a->uid : -1, geteuid(), required, optional,
        array_length(state.env, a->pkg_data_info_list), array_length(state.env, a->whitelisted_data_info_list),
        a->is_child_zygote ? *a->is_child_zygote : -1, a->is_top_app ? *a->is_top_app : -1,
        fds_present, rlimits_present, sysprop_present);
}

struct Ping { uint32_t magic, api, nonce; };
struct Pong { uint32_t magic, api, nonce, pid, uid; };
static_assert(sizeof(Ping) == 12 && sizeof(Pong) == 20);

static bool transfer(int fd, void *data, size_t size, bool sending) {
    auto *bytes = static_cast<unsigned char *>(data);
    size_t done = 0;
    while (done < size) {
        ssize_t result = sending ? send(fd, bytes + done, size - done, MSG_NOSIGNAL)
                                 : recv(fd, bytes + done, size - done, 0);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) return false;
        done += static_cast<size_t>(result);
    }
    return true;
}

static void socket_timeout(int fd) {
    timeval timeout{1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

#if FIXTURE_API == 1
static int companion_directory() {
    int socket = state.api->connect_companion ? state.api->connect_companion(state.api->instance) : -1;
    if (socket < 0) return -1;
    socket_timeout(socket);
    Ping request{ECHO_MAGIC, FIXTURE_API, DIRECTORY_REQUEST};
    if (!transfer(socket, &request, sizeof(request), true)) { close(socket); return -1; }
    char marker = 0;
    iovec data{&marker, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &data;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    ssize_t received = recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    close(socket);
    cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (received != 1 || !header || header->cmsg_level != SOL_SOCKET
        || header->cmsg_type != SCM_RIGHTS || header->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
    int directory = -1;
    memcpy(&directory, CMSG_DATA(header), sizeof(directory));
    if (marker != 'D' || (message.msg_flags & MSG_CTRUNC)) { close(directory); return -1; }
    return directory;
}
#endif

static void check_companion(int attempt) {
    int fd = state.api->connect_companion ? state.api->connect_companion(state.api->instance) : -1;
    int error = fd < 0 ? errno : 0;
    Pong reply{};
    bool echo = false;
    if (fd >= 0) {
        socket_timeout(fd);
        Ping request{ECHO_MAGIC, FIXTURE_API, static_cast<uint32_t>(getpid()) ^ static_cast<uint32_t>(attempt)};
        echo = transfer(fd, &request, sizeof(request), true) && transfer(fd, &reply, sizeof(reply), false)
            && reply.magic == request.magic && reply.api == request.api && reply.nonce == request.nonce
            && reply.pid != 0 && reply.uid == 0;
        if (!echo) error = errno;
        close(fd);
    }
    event("companion", "\"attempt\":%d,\"fd\":%d,\"echo\":%s,\"companion_pid\":%u,\"companion_uid\":%u,\"errno\":%d",
        attempt, fd, echo ? "true" : "false", reply.pid, reply.uid, error);
}

extern "C" __attribute__((visibility("default"))) void zygisk_companion_entry(int fd) {
    socket_timeout(fd);
    Ping request{};
    bool ok = transfer(fd, &request, sizeof(request), false)
        && request.magic == ECHO_MAGIC && request.api == FIXTURE_API;
#if FIXTURE_API == 1
    if (ok && request.nonce == DIRECTORY_REQUEST) {
        int directory = open("/data/adb/modules/flygisk_test_api1", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        char marker = 'D';
        iovec data{&marker, 1};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &data;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &directory, sizeof(directory));
        if (directory >= 0) { sendmsg(fd, &message, MSG_NOSIGNAL); close(directory); }
        close(fd);
        return;
    }
#endif
    if (ok) {
        Pong reply{ECHO_MAGIC, FIXTURE_API, request.nonce, static_cast<uint32_t>(getpid()), static_cast<uint32_t>(geteuid())};
        ok = transfer(fd, &reply, sizeof(reply), true);
    }
    event("companion_server", "\"echo\":%s,\"uid\":%d", ok ? "true" : "false", geteuid());
    close(fd);
}

static void check_exempt_fd([[maybe_unused]] int directory) {
#if FIXTURE_API >= 4
    int descriptor = directory >= 0 ? openat(directory, "module.prop", O_RDONLY | O_CLOEXEC) : -1;
    if (descriptor < 0) {
        event("exempt_pre", "\"available\":true,\"accepted\":false,\"errno\":%d", errno);
        return;
    }
    struct stat identity{};
    bool valid = fstat(descriptor, &identity) == 0;
    bool accepted = valid && state.api->exempt_fd && state.api->exempt_fd(descriptor);
    bool invalid_rejected = state.api->exempt_fd && !state.api->exempt_fd(-1);
    if (accepted) {
        state.exempt_fd = descriptor;
        state.exempt_dev = identity.st_dev;
        state.exempt_ino = identity.st_ino;
    } else close(descriptor);
    event("exempt_pre", "\"available\":true,\"accepted\":%s,\"invalid_rejected\":%s,\"fd\":%d",
        accepted ? "true" : "false", invalid_rejected ? "true" : "false", accepted ? state.exempt_fd : -1);
#else
    event("exempt_pre", "\"available\":false");
#endif
}

static jint probe_original(JNIEnv *, jclass) { return 47; }
static jint probe_replacement(JNIEnv *, jclass) {
    asm volatile("" ::: "memory");
    return 83;
}

static void check_missing_class() {
    JNINativeMethod requests[] = {
        {const_cast<char *>("absentOne"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_replacement)},
        {const_cast<char *>("absentTwo"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_replacement)},
    };
    if (!state.api->hook_jni) {
        event("jni_missing", "\"available\":false");
        return;
    }
    state.api->hook_jni(state.env, "meow/nyx/flygisk/nativefixture/Absent", requests, 2);
    bool pending = consume_exception(state.env);
    event("jni_missing", "\"available\":true,\"all_null\":%s,\"exception\":%s",
        !requests[0].fnPtr && !requests[1].fnPtr ? "true" : "false", pending ? "true" : "false");
}

// FindClass uses the defining loader of this owned native frame.
static jint probe_check(JNIEnv *env, jclass cls) {
    JNINativeMethod request{const_cast<char *>("value"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_replacement)};
    state.api->hook_jni(env, PROBE_CLASS, &request, 1);
    bool hook_exception = consume_exception(env);
    jmethodID method = env->GetStaticMethodID(cls, "value", "()I");
    bool method_exception = consume_exception(env);
    int replacement_value = method && !method_exception ? env->CallStaticIntMethod(cls, method) : -1;
    bool replacement_exception = consume_exception(env);
    JNINativeMethod restore{const_cast<char *>("value"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_original)};
    int restore_result = env->RegisterNatives(cls, &restore, 1);
    bool restore_exception = consume_exception(env);
    bool restored = restore_result == 0 && !restore_exception;
    if (!restored) state.safe_unload = false;
    int value = method && !method_exception && restored ? env->CallStaticIntMethod(cls, method) : -1;
    bool value_exception = consume_exception(env);
    bool original = request.fnPtr == reinterpret_cast<void *>(probe_original);
    bool pass = original && restored && replacement_value == 83 && value == 47
        && !hook_exception && !method_exception && !replacement_exception && !value_exception;
    event("jni_owned", "\"available\":%s,\"original_match\":%s,\"restored\":%s,\"replacement_value\":%d,\"value\":%d,\"pass\":%s",
        request.fnPtr ? "true" : "false", original ? "true" : "false", restored ? "true" : "false", replacement_value, value, pass ? "true" : "false");
    return pass;
}

static jclass load_probe(JNIEnv *env) {
    jclass buffer_class = env->FindClass("java/nio/ByteBuffer");
    if (!buffer_class || env->ExceptionCheck()) return nullptr;
    jmethodID wrap = env->GetStaticMethodID(buffer_class, "wrap", "([B)Ljava/nio/ByteBuffer;");
    if (!wrap || env->ExceptionCheck()) return nullptr;
    jbyteArray bytes = env->NewByteArray(sizeof(PROBE_DEX));
    if (!bytes || env->ExceptionCheck()) return nullptr;
    env->SetByteArrayRegion(bytes, 0, sizeof(PROBE_DEX), reinterpret_cast<const jbyte *>(PROBE_DEX));
    if (env->ExceptionCheck()) return nullptr;
    jobject buffer = env->CallStaticObjectMethod(buffer_class, wrap, bytes);
    if (!buffer || env->ExceptionCheck()) return nullptr;
    jclass loader_class = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    if (!loader_class || env->ExceptionCheck()) return nullptr;
    jmethodID constructor = env->GetMethodID(loader_class, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    if (!constructor || env->ExceptionCheck()) return nullptr;
    jobject loader = env->NewObject(loader_class, constructor, buffer, nullptr);
    if (!loader || env->ExceptionCheck()) return nullptr;
    jmethodID load = env->GetMethodID(loader_class, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!load || env->ExceptionCheck()) return nullptr;
    jstring name = env->NewStringUTF("meow.nyx.flygisk.nativefixture.NativeProbe");
    if (!name || env->ExceptionCheck()) return nullptr;
    return static_cast<jclass>(env->CallObjectMethod(loader, load, name));
}

static void check_owned_jni() {
    JNIEnv *env = state.env;
    if (!state.api->hook_jni || env->ExceptionCheck()) {
        event("jni_owned", "\"available\":false,\"reason\":\"api_or_pending_exception\"");
        return;
    }
    if (env->PushLocalFrame(32) != 0) {
        consume_exception(env);
        event("jni_owned", "\"available\":false,\"reason\":\"local_frame\"");
        return;
    }
    jclass probe = load_probe(env);
    bool failed = consume_exception(env);
    if (!probe || failed) {
        event("jni_owned", "\"available\":false,\"reason\":\"owned_class_load\"");
    } else {
        JNINativeMethod methods[] = {
            {const_cast<char *>("value"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_original)},
            {const_cast<char *>("check"), const_cast<char *>("()I"), reinterpret_cast<void *>(probe_check)},
        };
        int registered = env->RegisterNatives(probe, methods, 2);
        failed = consume_exception(env);
        if (registered != 0 || failed) {
            event("jni_owned", "\"available\":false,\"reason\":\"register_owned_methods\"");
        } else {
            jmethodID check = env->GetStaticMethodID(probe, "check", "()I");
            failed = consume_exception(env);
            if (check && !failed) {
                env->CallStaticIntMethod(probe, check);
                if (consume_exception(env)) event("jni_owned", "\"available\":false,\"reason\":\"owned_call_exception\"");
            } else event("jni_owned", "\"available\":false,\"reason\":\"owned_check_lookup\"");
        }
        int unregistered = env->UnregisterNatives(probe);
        bool cleanup_exception = consume_exception(env);
        bool cleaned = unregistered == 0 && !cleanup_exception;
        if (!cleaned) state.safe_unload = false;
        event("jni_cleanup", "\"unregistered\":%s", cleaned ? "true" : "false");
    }
    env->PopLocalFrame(nullptr);
}

static pid_t hook_pid() { return getpid() + 1; }
#if FIXTURE_API <= 3
static pid_t hook_parent_pid() { return getppid() + 1; }
#endif

static void check_plt(int module_dir) {
    constexpr const char *leaf = "libflygisk_fixture_api" STRINGIFY(FIXTURE_API) ".so";
    char relative[160];
    snprintf(relative, sizeof(relative), "fixtures/%s/%s", ABI, leaf);
    int fd = module_dir < 0 ? -1 : openat(module_dir, relative, O_RDONLY | O_CLOEXEC);
    int error = errno;
    if (fd < 0 || !state.api->plt_register || !state.api->plt_commit) {
        event("plt", "\"available\":false,\"errno\":%d", fd < 0 ? error : 0);
        if (fd >= 0) close(fd);
        return;
    }
    struct stat identity{};
    bool identity_ok = fstat(fd, &identity) == 0;
    android_dlextinfo extension{};
    extension.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    extension.library_fd = fd;
    void *handle = identity_ok ? android_dlopen_ext(leaf, RTLD_NOW | RTLD_LOCAL, &extension) : nullptr;
    close(fd);
    if (!handle) {
        event("plt", "\"available\":false,\"reason\":\"owned_helper_load\"");
        return;
    }
    auto pid = reinterpret_cast<int (*)()>(dlsym(handle, "fixture_pid"));
    auto parent_pid = reinterpret_cast<int (*)()>(dlsym(handle, "fixture_parent_pid"));
    void *libc_pid = dlsym(RTLD_DEFAULT, "getpid");
    void *libc_parent_pid = dlsym(RTLD_DEFAULT, "getppid");
    if (!pid || !parent_pid || !libc_pid || !libc_parent_pid) {
        event("plt", "\"available\":false,\"reason\":\"owned_helper_symbols\"");
        dlclose(handle);
        return;
    }
    int baseline_pid = pid(), baseline_parent = parent_pid();
    void *original = nullptr;
#if FIXTURE_API >= 4
    state.api->plt_register(identity.st_dev, identity.st_ino, "getpid", reinterpret_cast<void *>(hook_pid), &original);
#else
    constexpr const char *pattern = "/libflygisk_fixture_api" STRINGIFY(FIXTURE_API) "\\.so$";
    void *excluded_original = nullptr;
    state.api->plt_register(pattern, "getpid", reinterpret_cast<void *>(hook_pid), &original);
    state.api->plt_register(pattern, "getppid", reinterpret_cast<void *>(hook_parent_pid), &excluded_original);
    if (state.api->plt_exclude) state.api->plt_exclude(pattern, "getppid");
#endif
    bool committed = state.api->plt_commit();
    bool changed = pid() == getpid() + 1;
    bool excluded = parent_pid() == baseline_parent;
#if FIXTURE_API <= 3
    excluded = excluded && excluded_original == nullptr;
    state.api->plt_register(pattern, "getpid", original ? original : libc_pid, nullptr);
    state.api->plt_register(pattern, "getppid", libc_parent_pid, nullptr);
#else
    state.api->plt_register(identity.st_dev, identity.st_ino, "getpid", original ? original : libc_pid, nullptr);
    state.api->plt_register(identity.st_dev, identity.st_ino, "getppid", libc_parent_pid, nullptr);
#endif
    bool restore_commit = state.api->plt_commit();
    bool restored = pid() == baseline_pid && parent_pid() == baseline_parent;
    if (!restored) state.safe_unload = false;
    event("plt", "\"available\":true,\"legacy_regex\":%s,\"commit\":%s,\"changed\":%s,\"excluded\":%s,"
        "\"original_present\":%s,\"restore_commit\":%s,\"restored\":%s",
        FIXTURE_API <= 3 ? "true" : "false", committed ? "true" : "false", changed ? "true" : "false",
        excluded ? "true" : "false", original ? "true" : "false", restore_commit ? "true" : "false", restored ? "true" : "false");
    if (restored) dlclose(handle);
}

static int check_module_dir() {
    int fd = -1;
#if FIXTURE_API >= 2
    fd = state.api->get_module_dir ? state.api->get_module_dir(state.api->instance) : -1;
    struct stat identity{};
    bool directory = fd >= 0 && fstat(fd, &identity) == 0 && S_ISDIR(identity.st_mode);
    int property = directory ? openat(fd, "module.prop", O_RDONLY | O_CLOEXEC) : -1;
    char properties[512]{};
    ssize_t count = property >= 0 ? read(property, properties, sizeof(properties) - 1) : -1;
    if (property >= 0) close(property);
    bool own_id = count > 0 && strstr(properties, "id=flygisk_test_api" STRINGIFY(FIXTURE_API) "\n") != nullptr;
    event("module_dir", "\"available\":true,\"fd\":%d,\"directory\":%s,\"own_id\":%s",
        fd, directory ? "true" : "false", own_id ? "true" : "false");
#else
    event("module_dir", "\"available\":false");
    fd = companion_directory();
#endif
    return fd;
}

static void pre_app(void *, AppArgs *args) {
    state.target = is_target(args);
    if (!state.target) { allow_unload(); return; }
    report_args("pre", args);
#if FIXTURE_API >= 2
    bool flags_available = state.api->get_flags != nullptr;
    uint32_t flags = flags_available ? state.api->get_flags(state.api->instance) : 0;
    event("flags", "\"available\":%s,\"value\":%u", flags_available ? "true" : "false", flags);
#else
    event("flags", "\"available\":false");
#endif
    int directory = check_module_dir();
    check_companion(1);
    check_companion(2);
    check_exempt_fd(directory);
    check_missing_class();
    check_owned_jni();
    check_plt(directory);
    if (directory >= 0) close(directory);
    allow_unload();
}

static void post_app(void *, const AppArgs *args) {
    if (!state.target) return;
    report_args("post", args);
#if FIXTURE_API >= 4
    struct stat identity{};
    int stat_result = state.exempt_fd >= 0 ? fstat(state.exempt_fd, &identity) : -1;
    int stat_error = stat_result < 0 ? errno : 0;
    bool same = stat_result == 0
        && identity.st_dev == state.exempt_dev && identity.st_ino == state.exempt_ino;
    char content[64]{};
    ssize_t count = same ? read(state.exempt_fd, content, sizeof(content) - 1) : -1;
    int read_error = same && count < 0 ? errno : 0;
    bool survived = same && count > 0 && strstr(content, "id=flygisk_test_api" STRINGIFY(FIXTURE_API) "\n") == content;
    if (same) close(state.exempt_fd);
    state.exempt_fd = -1;
    event("exempt_post", "\"survived\":%s,\"same\":%s,\"stat_errno\":%d,\"read_errno\":%d",
        survived ? "true" : "false", same ? "true" : "false", stat_error, read_error);
#endif
    event("complete", "\"unload_requested\":%s", state.unload_requested ? "true" : "false");
}

static void pre_server(void *, ServerArgs *) { allow_unload(); }
static void post_server(void *, const ServerArgs *) {}
static ModuleAbi module{FIXTURE_API, &state, pre_app, post_app, pre_server, post_server};

extern "C" __attribute__((visibility("default"))) void zygisk_module_entry(Api *api, JNIEnv *env) {
    state.api = api;
    state.env = env;
    bool registered = api && api->register_module && api->register_module(api, &module);
    if (!registered) event("entry", "\"register\":false");
}
