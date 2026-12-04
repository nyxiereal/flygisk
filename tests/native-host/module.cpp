// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_api.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
unsigned native_compat_checks(const NativeApi *api);

static int replacement_value(){return 41;}
static int replacement_inline(int value){return value+41;}
static bool walk(const char *name,void *address,size_t,void *data){
    auto *count=static_cast<int *>(data);
    if(name&&address)++*count;
    return *count<1;
}
struct Ping{uint32_t magic,nonce;};
struct Pong{uint32_t magic,nonce,pid,uid;};
static bool transfer(int fd,void *buffer,size_t size,bool sending){
    auto *bytes=static_cast<unsigned char *>(buffer);size_t count=0;
    while(count<size){ssize_t done=sending?send(fd,bytes+count,size-count,MSG_NOSIGNAL):recv(fd,bytes+count,size-count,0);if(done<=0)return false;count+=static_cast<size_t>(done);}return true;
}
static void companion_loaded(){fprintf(stderr,"FLYGISK_NATIVE_PROBE {\"phase\":\"companion_loaded\",\"pid\":%d,\"uid\":%d}\n",getpid(),geteuid());}
static void companion_connected(int fd){
    timeval timeout{2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    Ping request{};if(transfer(fd,&request,sizeof(request),false)&&request.magic==0x46474e34){Pong reply{request.magic,request.nonce,static_cast<uint32_t>(getpid()),static_cast<uint32_t>(geteuid())};transfer(fd,&reply,sizeof(reply),true);}close(fd);
}
static void loaded(void *self,const NativeApi *api){
    auto *marker=static_cast<int *>(dlsym(RTLD_DEFAULT,"fixture_loaded"));
    auto *result=static_cast<unsigned *>(dlsym(RTLD_DEFAULT,"fixture_result"));
    if(!marker||!result)return;*marker=1;unsigned mask=1;
    if(api->get_runtime()==nullptr)mask|=2;
    void *resolver=api->new_resolver("libnative_fixture.so",nullptr);
    size_t size=0;void *symbol=resolver?api->lookup(resolver,"fixture_inline",false,&size):nullptr;
    void *prefix=resolver?api->lookup(resolver,"fixture_inl",true,nullptr):nullptr;
    int count=0;if(resolver)api->for_each(resolver,walk,&count);
    void *debug=resolver?api->lookup(resolver,"fixture_debug_only",false,nullptr):nullptr;
    if(resolver&&api->get_base(resolver)&&symbol&&size>0&&prefix==symbol&&count==1&&debug&&reinterpret_cast<int (*)(int)>(debug)(1)==92)mask|=4;
    void *main_image=api->new_resolver("/proc/self/exe",nullptr);
    auto imported=reinterpret_cast<int (*)()>(dlsym(RTLD_DEFAULT,"fixture_imported"));
    void *original=nullptr;
    int hook=main_image?api->plt_hook(api->get_base(main_image),"fixture_value",reinterpret_cast<void *>(replacement_value),&original):1;
    bool changed=hook==0&&original&&imported&&imported()==41;
    int restore=original?api->plt_hook(api->get_base(main_image),"fixture_value",original,nullptr):1;
    if(changed&&restore==0&&imported()==23)mask|=8;
    void *trampoline=nullptr;
    auto target=reinterpret_cast<int (*)(int)>(symbol);
    int inline_status=symbol?api->inline_hook(symbol,reinterpret_cast<void *>(replacement_inline),&trampoline):1;
    bool inline_ok=inline_status==0&&trampoline&&target(1)==42&&reinterpret_cast<int (*)(int)>(trampoline)(1)==32;
    void *duplicate=nullptr;
    bool rejected=inline_status==0&&api->inline_hook(symbol,reinterpret_cast<void *>(replacement_inline),&duplicate)!=0&&duplicate==nullptr;
    int unhook=inline_status==0?api->inline_unhook(symbol):1;
    if(inline_ok&&unhook==0&&target(1)==32)mask|=16;
    if(rejected&&api->inline_unhook(symbol)!=0)mask|=64;
    int fd=api->connect_companion(self);Pong reply{};bool echo=false;
    if(fd>=0){timeval timeout{2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));Ping request{0x46474e34,31337};echo=transfer(fd,&request,sizeof(request),true)&&transfer(fd,&reply,sizeof(reply),false)&&reply.magic==request.magic&&reply.nonce==request.nonce&&reply.pid&&reply.uid==0;close(fd);}
    if(echo)mask|=32;
    size=99;
    bool missing=resolver&&api->lookup(resolver,"fixture_missing",false,&size)==nullptr&&size==0;
    void *wrong=api->new_resolver("libnative_fixture.so",reinterpret_cast<void *>(1));
    void *absent=api->new_resolver("lib_flygisk_definitely_absent.so",nullptr);
    if(missing&&!wrong&&!absent)mask|=128;
    if(wrong)api->free_resolver(wrong);if(absent)api->free_resolver(absent);
    if(main_image)api->free_resolver(main_image);if(resolver)api->free_resolver(resolver);
    auto *compat = reinterpret_cast<unsigned (**)(const NativeApi *)>(dlsym(RTLD_DEFAULT,"fixture_compat_check"));
    auto *saved_api = reinterpret_cast<const NativeApi **>(dlsym(RTLD_DEFAULT,"fixture_api"));
    if (compat && saved_api) { *compat = native_compat_checks; *saved_api = api; }
    *result=mask;
    fprintf(stderr,"FLYGISK_NATIVE_PROBE {\"phase\":\"module\",\"pid\":%d,\"mask\":%u,\"plt\":%s,\"inline\":%s,\"companion\":%s,\"companion_pid\":%u}\n",getpid(),mask,(mask&8)?"true":"false",(mask&16)?"true":"false",echo?"true":"false",reply.pid);
}
extern "C" {
__attribute__((visibility("default"))) NativeModule zn_module{4,loaded};
__attribute__((visibility("default"))) CompanionModule zn_companion_module{4,companion_loaded,companion_connected};
}
