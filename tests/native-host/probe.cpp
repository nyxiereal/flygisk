// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdio.h>
#include <string.h>
#include <unistd.h>
extern "C" int fixture_value();
extern "C" int fixture_inline(int);
extern "C" {
__attribute__((visibility("default"))) int fixture_loaded=0;
__attribute__((visibility("default"))) unsigned fixture_result=0;
__attribute__((visibility("default"),noinline)) int fixture_imported(){return fixture_value();}
}
int main(int argc,char **argv){
    bool arguments=argc==1||(argc==2&&strcmp(argv[1],"literal ; $(unused) *")==0);
    bool pass=fixture_loaded==1&&fixture_result==255&&fixture_imported()==23&&fixture_inline(1)==32&&arguments;
    printf("FLYGISK_NATIVE_PROBE {\"phase\":\"main\",\"pid\":%d,\"uid\":%d,\"before_main\":%s,\"mask\":%u,\"argv_literal\":%s,\"pass\":%s}\n",getpid(),geteuid(),fixture_loaded?"true":"false",fixture_result,arguments?"true":"false",pass?"true":"false");
    return pass?0:1;
}
