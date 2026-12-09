import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
ncmds = struct.unpack('<I', data[16:20])[0]
sections = {}
symtab = dysymtab = None
segments = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segments.append((vmaddr, vmsize, fileoff, filesize))
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        so = off + 72
        for _i in range(nsects):
            s = data[so:so+80]
            sect = s[:16].split(b'\x00')[0].decode()
            seg = s[16:32].split(b'\x00')[0].decode()
            addr, size = struct.unpack('<QQ', s[32:48])
            fo = struct.unpack('<I', s[48:52])[0]
            res1 = struct.unpack('<I', s[68:72])[0]
            sections[(seg, sect)] = (addr, size, fo, res1)
            so += 80
    elif cmd == 0x02:
        symtab = struct.unpack('<IIII', data[off+8:off+24])
    elif cmd == 0x0b:
        dysymtab = struct.unpack('<18I', data[off+8:off+80])
    off += cmdsize

symoff, nsyms, stroff, strsize = symtab
syms = []
for i in range(nsyms):
    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack('<IBBHQ', data[symoff+i*16:symoff+i*16+16])
    name = data[stroff+n_strx:data.find(b'\x00', stroff+n_strx)].decode('utf-8', 'replace') if n_strx else ''
    syms.append((name, n_type, n_sect, n_value))

indirectsymoff, nindirectsyms = dysymtab[12], dysymtab[13]
name_of_got = {}
for key, (addr, size, fo, res1) in sections.items():
    if key[1] not in ('__got', '__la_symbol_ptr'):
        continue
    for i in range(size // 8):
        gi = res1 + i
        if gi < nindirectsyms:
            idx = struct.unpack('<I', data[indirectsymoff+gi*4:indirectsymoff+gi*4+4])[0]
            if idx < len(syms):
                name_of_got[addr + i*8] = syms[idx][0]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
stub_addr, stub_size, stub_fo, _ = sections[('__TEXT', '__stubs')]
stub_name = {}
for i in range(0, stub_size, 12):
    insns = list(md.disasm(data[stub_fo+i:stub_fo+i+12], stub_addr+i))
    if len(insns) >= 2 and insns[0].mnemonic == 'adrp' and insns[1].mnemonic == 'ldr':
        got = insns[0].operands[1].imm + insns[1].operands[1].mem.disp
        stub_name[stub_addr+i] = name_of_got.get(got)

print('--- imports containing Class/alloc/msgSend ---')
for a, n in sorted(stub_name.items()):
    if n and ('Class' in n or 'alloc' in n or 'msgSend' in n or 'getClass' in n):
        print(hex(a), n)
print('--- all undefined symbols (%d) ---' % len(syms))
for name, t, sect, val in syms:
    if t == 0x01 or (t & 0x0e) == 0x00:  # undefined
        print('U', name)
