#!/usr/bin/env python3
"""Build owned executable/native modules for the explicit native-run route."""
import argparse
import importlib.util
import lzma
import json
import shutil
from pathlib import Path
import subprocess

SOURCE=Path(__file__).resolve().parent
ROOT=SOURCE.parents[1]

def run(*args):subprocess.run([str(x) for x in args],check=True)

def build(output):
    spec=importlib.util.spec_from_file_location('ndk',ROOT/'tools/android-ndk.py')
    ndk=importlib.util.module_from_spec(spec);spec.loader.exec_module(ndk)
    module=output/'modules/flygisk_test_native'
    module.mkdir(parents=True,exist_ok=True)
    (module/'skip_mount').write_bytes(b'')
    (module/'module.prop').write_text('id=flygisk_test_native\nname=Flygisk explicit native host probe\nversion=1\nversionCode=1\nauthor=Flygisk\ndescription=Temporary opt-in native process conformance probe\n')
    manifest=[]
    for abi,target,bits in [('arm64-v8a','aarch64-linux-android',64),('armeabi-v7a','armv7-linux-androideabi',32)]:
        compiler=ndk.linker(target)
        folder=module/'bin'/abi;folder.mkdir(parents=True,exist_ok=True)
        native=module/'native'/abi;native.mkdir(parents=True,exist_ok=True)
        flags=['-x','c++','-std=c++17','-O1','-fPIC','-fno-exceptions','-fno-rtti','-fno-builtin','-Wall','-Wextra','-Werror','-Wl,-z,relro,-z,now','-Wl,--build-id=none']
        provider=folder/'libnative_fixture.so'
        run(compiler,*flags,'-shared',SOURCE/'plt_fixture.cpp','-o',folder/'libplt_fixture.so')
        run(compiler,*flags,'-shared',SOURCE/'provider.cpp','-Wl,-soname,libnative_fixture.so','-o',provider)
        debugdata=folder/'debugdata.xz';debugdata.write_bytes(lzma.compress(provider.read_bytes()))
        run(compiler.parent/'llvm-strip','--strip-all',provider)
        run(compiler.parent/'llvm-objcopy','--add-section',f'.gnu_debugdata={debugdata}',provider)
        debugdata.unlink()
        executable=folder/f'native-probe{bits}'
        run(compiler,*flags,SOURCE/'probe.cpp','-L',folder,'-lnative_fixture','-Wl,-rpath,$ORIGIN','-Wl,--export-dynamic','-o',executable)
        library=native/'module.so'
        run(compiler,*flags,'-shared',SOURCE/'module.cpp',SOURCE/'compat.cpp','-ldl','-landroid','-o',library)
        manifest.extend([f'name=native-probe{bits} companion native/{abi}/module.so',
                         f'path=/data/adb/modules/flygisk_test_native/bin/{abi}/native-probe{bits} native/{abi}/module.so companion'])
        print(f'{abi}: {executable}',flush=True)
    (module/'zn_modules.txt').write_text('\n'.join(manifest)+'\n')
    launcher=output/'launcher'
    payload=[]
    for abi,target,bits in [('arm64-v8a','aarch64-linux-android',64),('armeabi-v7a','armv7-linux-androideabi',32)]:
        profile=ROOT/'target'/target/'release'
        binary=launcher/'bin'/('flygiskd' if bits==64 else 'flygisk-cp32');binary.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(profile/'flygiskd',binary);binary.chmod(0o755)
        libraries=launcher/('lib64' if bits==64 else 'lib');libraries.mkdir(exist_ok=True)
        for name in ['libflygisk_native.so','libshadowhook.so','libshadowhook_nothing.so']:
            source=profile/name
            data=source.read_bytes()
            expected_class,expected_machine=(2,183) if bits==64 else (1,40)
            if data[:6]!=b'\x7fELF'+bytes([expected_class,1]) or int.from_bytes(data[18:20],'little')!=expected_machine:raise ValueError(f'Native payload architecture mismatch: {source}')
            shutil.copyfile(source,libraries/name)
            payload.append({'abi':abi,'bits':bits,'path':str((libraries/name).relative_to(output)),'bytes':len(data)})
    (output/'payload.json').write_text(json.dumps(payload,indent=2)+'\n')
    print(module)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=SOURCE/'out');args=parser.parse_args()
    build(args.output.expanduser().resolve())
