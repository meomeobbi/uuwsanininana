import struct, sys
from capstone import *

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
# parse function starts
n = struct.unpack('<I', data[16:20])[0]
off = 32
funcs = []
for _ in range(n):
    cmd, sz = struct.unpack('<II', data[off:off+8])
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
    off += sz

def func_at(va):
    prev = [f for f in funcs if f <= va]
    if not prev: return va, va+0x400
    s = max(prev)
    nxt = [f for f in funcs if f > s]
    e = min(nxt) if nxt else s+0x400
    return s, e

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for a in sys.argv[1:]:
    va = int(a, 0)
    s, e = func_at(va)
    print(f'==== fn 0x{s:x}-0x{e:x} ====')
    for insn in md.disasm(data[s:e], s):
        mark = ''
        if insn.mnemonic == 'bl':
            mark = '  BL ' + insn.op_str
        if insn.mnemonic in ('adrp', 'add') and ('0x10' in insn.op_str or '0x11' in insn.op_str):
            pass
        print(f'0x{insn.address:06x}: {insn.mnemonic:<9} {insn.op_str}{mark}')
    print()
