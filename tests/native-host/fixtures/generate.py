#!/usr/bin/env python3
"""Generate owned minimal ELF mini-debug images for parser bounds tests."""
import lzma
from pathlib import Path
import struct
import zlib

folder=Path(__file__).resolve().parent
for wide,machine in [(False,40),(True,183)]:
    bits=64 if wide else 32
    header=bytearray(64 if wide else 52)
    header[:7]=b'\x7fELF'+bytes([2 if wide else 1,1,1])
    struct.pack_into('<HHI',header,16,3,machine,1)
    strings=b'\0owned_debug_symbol\0';names=b'\0.strtab\0.symtab\0.shstrtab\0'
    symbol=(struct.pack('<IBBHQQ',1,0x12,0,1,0x40,4) if wide else struct.pack('<IIIBBH',1,0x40,4,0x12,0,1))
    symbol=bytes(24 if wide else 16)+symbol
    strings_offset=len(header);symbol_offset=strings_offset+len(strings);names_offset=symbol_offset+len(symbol)
    data=header+strings+symbol+names
    data.extend(bytes((-len(data))%8));table_offset=len(data)
    size=64 if wide else 40
    def section(name,kind,offset,length,link=0,entry=0):
        if wide:return struct.pack('<IIQQQQIIQQ',name,kind,0,0,offset,length,link,0,1,entry)
        return struct.pack('<IIIIIIIIII',name,kind,0,0,offset,length,link,0,1,entry)
    data.extend(bytes(size));data.extend(section(1,3,strings_offset,len(strings)));data.extend(section(9,2,symbol_offset,len(symbol),1,24 if wide else 16));data.extend(section(17,3,names_offset,len(names)))
    if wide:
        struct.pack_into('<Q',data,40,table_offset);struct.pack_into('<HHHHHH',data,52,64,0,0,64,4,3)
    else:
        struct.pack_into('<I',data,32,table_offset);struct.pack_into('<HHHHHH',data,40,52,0,0,40,4,3)
    compressed=lzma.compress(data,filters=[{'id':lzma.FILTER_LZMA2,'dict_size':4096}])
    (folder/f'symbols{bits}.xz').write_bytes(compressed)
    if wide:
        bad=bytearray(compressed);length=(bad[12]+1)*4;block=bad[12:12+length];index=block.index(b'\x21\x01')+2;block[index]=40
        block[-4:]=struct.pack('<I',zlib.crc32(block[:-4]));bad[12:12+length]=block
        (folder/'over-budget.xz').write_bytes(bad)
