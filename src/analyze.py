import struct, sys
from capstone import *

PATH = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(PATH, 'rb').read()

ncmds = struct.unpack('<I', data[16:20])[0]
segments = []
sections = {}
symtab = None
dysymtab = None
off = 32
cmd_list = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    cmd_list.append((cmd, off, cmdsize))
    if cmd == 0x19:
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        so = off + 72
        for _i in range(nsects):
            s = data[so:so+80]
            sect = s[:16].split(b'\x00')[0].decode()
            seg = s[16:32].split(b'\x00')[0].decode()
            addr, size = struct.unpack('<QQ', s[32:48])
            fo = struct.unpack('<I', s[48:52])[0]
            sections[(seg, sect)] = (addr, size, fo)
            so += 80
    elif cmd == 0x02:
        symtab = struct.unpack('<IIII', data[off+8:off+24])
    elif cmd == 0x0b:
        dysymtab = struct.unpack('<18I', data[off+8:off+80])
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize:
                return fileoff + rel
    return None

def cstr(va):
    o = va2off(va)
    if o is None: return None
    e = data.find(b'\x00', o)
    return data[o:e].decode('utf-8', 'replace')

syms = []
if symtab:
    symoff, nsyms, stroff, strsize = symtab
    for i in range(nsyms):
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack('<IBBHQ', data[symoff+i*16:symoff+i*16+16])
        name = ''
        if n_strx:
            end = data.find(b'\x00', stroff+n_strx)
            name = data[stroff+n_strx:end].decode('utf-8', 'replace')
        syms.append((name, n_type, n_sect, n_value, n_desc & 0xffff))

indirect = []
if dysymtab:
    indirectsymoff, nindirectsyms = dysymtab[12], dysymtab[13]
    for i in range(nindirectsyms):
        idx = struct.unpack('<I', data[indirectsymoff+i*4:indirectsymoff+i*4+4])[0]
        indirect.append(idx)

name_of_got = {}
for key in [('__DATA', '__got'), ('__DATA_CONST', '__got'), ('__DATA', '__la_symbol_ptr'), ('__DATA_CONST', '__la_symbol_ptr')]:
    if key not in sections: continue
    addr, size, fo = sections[key]
    r1 = struct.unpack('<I', data[fo - 0:fo][0:0] or b'\x00\x00\x00\x00')[0]
    # reserved1 is at section offset 64..68; recompute
    # find section header again by scanning
for key, (addr, size, fo) in list(sections.items()):
    if key[1] not in ('__got', '__la_symbol_ptr'):
        continue
    # find reserved1 (indirect offset) from load command by locating section header
    # easier: reconstruct from segment scan is messy; use reserved1 embedded in header we didn't store
    pass

# re-parse with reserved1 stored
sections2 = {}
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        so = off + 72
        for _i in range(nsects):
            s = data[so:so+80]
            sect = s[:16].split(b'\x00')[0].decode()
            seg = s[16:32].split(b'\x00')[0].decode()
            addr, size = struct.unpack('<QQ', s[32:48])
            fo2 = struct.unpack('<I', s[48:52])[0]
            flags, res1, res2, res3 = struct.unpack('<IIII', s[64:80])
            sections2[(seg, sect)] = (addr, size, fo2, res1)
            so += 80
    off += cmdsize

for key, (addr, size, fo2, res1) in sections2.items():
    if key[1] not in ('__got', '__la_symbol_ptr'):
        continue
    cnt = size // 8
    for i in range(cnt):
        gi = res1 + i
        if gi < len(indirect):
            idx = indirect[gi]
            if idx < len(syms):
                name_of_got[addr + i*8] = syms[idx][0]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

stub_addr, stub_size, stub_fo = sections[('__TEXT', '__stubs')]
stub_name = {}
for i in range(0, stub_size, 12):
    insns = list(md.disasm(data[stub_fo+i:stub_fo+i+12], stub_addr+i))
    if len(insns) >= 2 and insns[0].mnemonic == 'adrp' and insns[1].mnemonic == 'ldr':
        page = insns[0].operands[1].imm
        mem = insns[1].operands[1].mem
        got = page + mem.disp
        stub_name[stub_addr+i] = name_of_got.get(got)

def fn_bounds(a):
    if 'funcs' not in globals():
        pass
    return funcs

# function starts
funcs = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x26:
        do, ds = struct.unpack('<II', data[off+8:off+16])
        raw = data[do:do+ds]
        cur = 0; i = 0
        while i < len(raw):
            sh = 0; v = 0
            while True:
                b = raw[i]; i += 1; v |= (b & 0x7f) << sh; sh += 7
                if not b & 0x80: break
            if v == 0: break
            cur += v; funcs.append(cur)
    off += cmdsize

def bounds(va):
    prev = [f for f in funcs if f <= va]
    s = max(prev) if prev else va
    nxt = [f for f in funcs if f > va]
    e = min(nxt) if nxt else s + 0x400
    return s, e

def dis(va, limit=0x1000000):
    s, e = bounds(va)
    for insn in md.disasm(data[s:e], s):
        if insn.address >= va + limit:
            break
        extra = ''
        if insn.mnemonic == 'bl':
            t = insn.operands[0].imm
            if t in stub_name:
                extra = '   ; ' + str(stub_name[t])
            elif t in funcs:
                extra = '   ; internal'
        print(f'0x{insn.address:06x}: {insn.mnemonic:<8} {insn.op_str}{extra}')

print('== objc class ==')
cls = 0x118f70
ro = struct.unpack('<Q', data[cls+32:cls+40])[0]
o2 = va2off(ro)
mstart = struct.unpack('<Q', data[o2+32:o2+40])[0]
mo = va2off(mstart)
mcount = struct.unpack('<I', data[mo+4:mo+8])[0]
for i in range(mcount):
    namep, typesp, imp = struct.unpack('<QQQ', data[mo+8+i*24:mo+8+i*24+24])
    print(repr(cstr(namep)), hex(imp), repr(cstr(typesp)))
print('super', struct.unpack('<Q', data[cls+8:cls+16])[0])
print('ivars', struct.unpack('<I', data[o2+44:o2+48])[0])

for a in sys.argv[1:]:
    print(f'==== 0x{int(a,0):x} ====')
    dis(int(a, 0))
