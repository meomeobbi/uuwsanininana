import struct
from capstone import *

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
ncmds = struct.unpack('<I', data[16:20])[0]
segments = []
funcs = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
    if cmd == 0x26:
        dataoff, datasize = struct.unpack('<II', data[off+8:off+16])
        raw = data[dataoff:dataoff+datasize]
        cur = 0
        i = 0
        while i < len(raw):
            shift = 0; val = 0
            while True:
                b = raw[i]; i += 1
                val |= (b & 0x7f) << shift; shift += 7
                if not (b & 0x80): break
            if val == 0 and i >= len(raw): break
            cur += val
            funcs.append(cur)
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize:
                return fileoff + rel
    return None

def func_at(va):
    starts = [f for f in funcs if f <= va]
    if not starts: return None
    s = max(starts)
    nxt = [f for f in funcs if f > s]
    e = min(nxt) if nxt else s + 0x400
    return s, e

def dis(fn, maxins=2000, show=2000):
    s, e = func_at(fn)
    print(f'==== function 0x{s:x}-0x{e:x} ({e-s} B) ====')
    o = va2off(s)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    n = 0
    for insn in md.disasm(data[o:o+(e-s)], s):
        print(f'0x{insn.address:06x}: {insn.mnemonic:<10} {insn.op_str}')
        n += 1
        if n >= show: break
    print()

import sys
args = sys.argv[1:]
if args:
    for a in args:
        dis(int(a, 0))
else:
    dis(0x4AA88)
    dis(0xC70)
