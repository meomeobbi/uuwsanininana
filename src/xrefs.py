import struct
from capstone import *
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
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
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

selrefs = {}
addr, size, fo = sections[('__DATA', '__objc_selrefs')]
for i in range(size // 8):
    p = struct.unpack('<Q', data[fo+i*8:fo+i*8+8])[0]
    selrefs[addr+i*8] = cstr(p)

classrefs = {}
addr, size, fo = sections[('__DATA', '__objc_classrefs')]
for i in range(size // 8):
    p = struct.unpack('<Q', data[fo+i*8:fo+i*8+8])[0]
    classrefs[addr+i*8] = p

# class name map
classname = {}
addr, size, fo = sections[('__DATA', '__objc_classlist')]
for i in range(size // 8):
    cls = struct.unpack('<Q', data[fo+i*8:fo+i*8+8])[0]
    o = va2off(cls)
    if o is None: continue
    ro = struct.unpack('<Q', data[o+32:o+40])[0]
    o2 = va2off(ro)
    namep = struct.unpack('<Q', data[o2+24:o2+32])[0]
    classname[cls] = cstr(namep)
print('selrefs', len(selrefs), 'classrefs', len(classrefs), 'classes', classname)

text_addr, text_size, text_off = sections[('__TEXT', '__text')]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
code = data[text_off:text_off+text_size]
regvals = {}
print('---- selref xrefs ----')
for insn in md.disasm(code, text_addr):
    m = insn.mnemonic
    ops = insn.operands
    if m == 'adrp':
        rd = ops[0].reg
        regvals[rd] = ops[1].imm
    elif m == 'add' and len(ops) >= 3 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
        base = regvals.get(ops[1].reg)
        if base is not None:
            regvals[ops[0].reg] = base + ops[2].imm
    elif m in ('ldr', 'ldur') and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_MEM:
        mem = ops[1].mem
        base = regvals.get(mem.base)
        if base is not None:
            target = base + mem.disp
            if target in selrefs:
                print('0x%x ldr sel %s' % (insn.address, selrefs[target]))
            elif target in classrefs:
                cls = classrefs[target]
                print('0x%x ldr classref %s (0x%x)' % (insn.address, classname.get(cls), cls))
            regvals[ops[0].reg] = target
    elif m == 'mov' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG:
        regvals[ops[0].reg] = regvals.get(ops[1].reg)
    elif m in ('bl', 'b', 'ret', 'br', 'blr'):
        # conservatively drop volatile regs? keep simple
        pass
    else:
        # unknown writes might invalidate; keep
        pass
