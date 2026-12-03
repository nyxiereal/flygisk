`flygisk-plt` inspects `/proc/self/maps`, little-endian ELF32 and ELF64 files,
and REL, RELA, JMPREL, and Android APS2 relocation records. It preserves map
permission bits and file identity when parsing. It does not patch mappings,
install hooks, or change page permissions.

ELF addresses refer to the file's PT_LOAD virtual address ranges. This API
does not dereference addresses in a running process. APS2 decoding rejects
more than 1,000,000 records to bound memory use. Extended ELF program header
counts and big-endian files are unsupported.
