import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
ncmds = struct.unpack('<I', data[16:20])[0]
segments = []
sections = {}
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
            sections[(seg, sect)] = (addr, size, fo)
            so += 80
    off += cmdsize

def va2off(va):
    for vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize and va - vmaddr < filesize:
            return fileoff + (va - vmaddr)
    return None

def cstr(va):
    o = va2off(va)
    if o is None: return None
    e = data.find(b'\x00', o)
    return data[o:e].decode('utf-8', 'replace')

selrefs = {}
addr, size, fo = sections[('__DATA', '__objc_selrefs')]
for i in range(size // 8):
    p = struct.unpack('<Q', data[fo+i*8:fo+i*8+8])[0]
    selrefs[addr+i*8] = cstr(p)

classrefs = {}
addr, size, fo = sections[('__DATA', '__objc_classrefs')]
for i in range(size // 8):
    classrefs[addr+i*8] = struct.unpack('<Q', data[fo+i*8:fo+i*8+8])[0]

want_sels = {'setRootViewController:', 'addSubview:', 'new', 'init', 'viewDidLoad', 'isHidden'}
want_slots = {}
for slot, name in selrefs.items():
    if name in want_sels:
        want_slots[slot] = 'sel:' + str(name)
want_slots[0x118f28] = 'classref:_CAIyUMiJcwTqKjOmkK'
print('want slots:', {hex(k): v for k, v in want_slots.items()})

text_addr, text_size, text_off = sections[('__TEXT', '__text')]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
code = data[text_off:text_off+text_size]

BRANCHES = {'b', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz'}
regvals = {}
hits = []
for insn in md.disasm(code, text_addr):
    m = insn.mnemonic
    ops = insn.operands
    if m in BRANCHES or m.startswith('b.'):
        regvals = {}
        continue
    if m == 'bl':
        for r in range(0, 19):
            regvals.pop(r, None)
        continue
    if m == 'adrp' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        regvals[ops[0].reg] = ops[1].imm
    elif m == 'add' and len(ops) >= 3 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
        base = regvals.get(ops[1].reg)
        if base is not None:
            regvals[ops[0].reg] = base + ops[2].imm
            if base + ops[2].imm in want_slots:
                hits.append((insn.address, 'add->' + want_slots[base + ops[2].imm]))
    elif m in ('ldr', 'ldur') and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_MEM:
        mem = ops[1].mem
        base = regvals.get(mem.base)
        if base is not None:
            target = base + mem.disp
            if target in want_slots:
                hits.append((insn.address, 'ldr ' + want_slots[target]))
            regvals[ops[0].reg] = target
    elif m == 'mov' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG:
        regvals[ops[0].reg] = regvals.get(ops[1].reg)

for addr, what in hits:
    print('0x%x %s' % (addr, what))
print('total hits', len(hits))
