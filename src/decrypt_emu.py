import struct, sys
from unicorn import *
from unicorn.arm64_const import *

PATH = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(PATH, 'rb').read()

# --- parse Mach-O ---
ncmds = struct.unpack('<I', data[16:20])[0]
segments = []
sections = {}
symtab = None
dysymtab = None
bind_off = bind_size = 0
lazy_bind_off = lazy_bind_size = 0
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:  # SEGMENT_64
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
            flags, r1, r2, r3 = struct.unpack('<IIII', s[64:80])
            sections[(seg, sect)] = (addr, size, fo, r1)
            so += 80
    elif cmd == 0x02:  # LC_SYMTAB
        symoff, nsyms, stroff, strsize = struct.unpack('<IIII', data[off+8:off+24])
        symtab = (symoff, nsyms, stroff, strsize)
    elif cmd == 0x0b:  # LC_DYSYMTAB
        dysymtab = struct.unpack('<18I', data[off+8:off+80])
    elif cmd == 0x22:  # LC_DYLD_INFO
        (rebase_off, rebase_size, bind_off, bind_size,
         weak_bind_off, weak_bind_size, lazy_bind_off, lazy_bind_size,
         export_off, export_size) = struct.unpack('<IIIIIIIIII', data[off+8:off+48])
    elif cmd == 0x80000022:  # LC_DYLD_INFO_ONLY
        (rebase_off, rebase_size, bind_off, bind_size,
         weak_bind_off, weak_bind_size, lazy_bind_off, lazy_bind_size,
         export_off, export_size) = struct.unpack('<IIIIIIIIII', data[off+8:off+48])
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize:
                return fileoff + rel
    return None

# symbol names
syms = []
if symtab:
    symoff, nsyms, stroff, strsize = symtab
    for i in range(nsyms):
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack('<IBBHQ', data[symoff+i*16:symoff+i*16+16])
        if n_strx == 0:
            name = ''
        else:
            end = data.find(b'\x00', stroff+n_strx)
            name = data[stroff+n_strx:end].decode('utf-8', 'replace')
        syms.append((name, n_type, n_sect, n_value))

# indirect symbol names for __got / __la_symbol_ptr
indirect = []
if dysymtab:
    indirectsymoff, nindirectsyms = dysymtab[12], dysymtab[13]
    for i in range(nindirectsyms):
        idx = struct.unpack('<I', data[indirectsymoff+i*4:indirectsymoff+i*4+4])[0]
        if idx == 0 or idx == 0xffffffff:
            indirect.append(None)
        else:
            indirect.append(syms[idx][0] if idx < len(syms) else None)

# map key sections
got_sec = sections.get(('__DATA', '__got')) or sections.get(('__DATA_CONST', '__got'))
la_sec = sections.get(('__DATA', '__la_symbol_ptr'))
got_names = {}
for sec in (got_sec, la_sec):
    if not sec: continue
    addr, size, fo = sec
    count = size // 8
    for i in range(count):
        # indirect table is usually after __got entry; find corresponding index by section base
        pass

# Instead, find names by matching GOT target stub logic later. Build addr->name from LC_DYLD_INFO binds.
bind_names = {}
# parse bind opcodes (simplified)
def uleb(b, i):
    shift = 0; val = 0
    while True:
        c = b[i]; i += 1
        val |= (c & 0x7f) << shift; shift += 7
        if not c & 0x80: return val, i

if bind_size:
    b = data[bind_off:bind_off+bind_size]
    i = 0
    seg_idx = 0; seg_off = 0; name = None
    while i < len(b):
        op = b[i]; i += 1
        imm = op & 0x0f; opcode = op & 0xf0
        if opcode == 0x00:  # done
            if imm == 0: break
        elif opcode == 0x10:  # set dylib ordinal
            _, i = uleb(b, i)
        elif opcode == 0x20:  # set symbol
            idx, i = uleb(b, i)
            name = syms[idx][0] if idx < len(syms) else None
        elif opcode == 0x30:  # set type
            i += 1
        elif opcode == 0x40:  # set addend
            _, i = uleb(b, i)
        elif opcode == 0x50:  # set segment
            seg_idx, i = uleb(b, i)
            if seg_idx < len(segments):
                tgt_seg = segments[seg_idx]
                seg_off = 0
        elif opcode == 0x60:  # set offset
            seg_off, i = uleb(b, i)
        elif opcode == 0x70:  # add addr
            seg_off += imm * 8
        elif opcode == 0x80:  # do bind
            if seg_idx < len(segments):
                va = segments[seg_idx][1] + seg_off
                bind_names[va] = name
        else:
            pass

# parse lazy bind too (same format)
if lazy_bind_size:
    b = data[lazy_bind_off:lazy_bind_off+lazy_bind_size]
    i = 0; seg_idx = 0; seg_off = 0; name = None
    while i < len(b):
        op = b[i]; i += 1; imm = op & 0x0f; opcode = op & 0xf0
        if opcode == 0x00:
            if imm == 0: break
        elif opcode == 0x10: _, i = uleb(b, i)
        elif opcode == 0x20:
            idx, i = uleb(b, i); name = syms[idx][0] if idx < len(syms) else None
        elif opcode == 0x30: i += 1
        elif opcode == 0x40: _, i = uleb(b, i)
        elif opcode == 0x50: seg_idx, i = uleb(b, i)
        elif opcode == 0x60: seg_off, i = uleb(b, i)
        elif opcode == 0x70: seg_off += imm * 8
        elif opcode == 0x80:
            if seg_idx < len(segments):
                va = segments[seg_idx][1] + seg_off
                bind_names[va] = name
        else:
            pass

print('binds', len(bind_names))
# stubs map: __stubs entries 12 bytes, target GOT via adrp/ldr
stub_addr, stub_size, stub_fo = sections[('__TEXT', '__stubs')]
stub_names = {}
for i in range(0, stub_size, 12):
    # decode adrp x16, ...; ldr x16, [x16, #imm]; br x16
    pass

# We'll hook at stub addresses and infer name by reading the GOT entry the stub loads, then bind_names.
# decode with capstone
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
stub_name = {}
for i in range(0, stub_size, 12):
    insns = list(md.disasm(data[stub_fo+i:stub_fo+i+12], stub_addr+i))
    if len(insns) >= 2 and insns[0].mnemonic == 'adrp' and insns[1].mnemonic == 'ldr':
        page = insns[0].operands[1].imm
        mem = insns[1].operands[1].mem
        got = page + mem.disp
        stub_name[stub_addr+i] = bind_names.get(got)
print('stubs', len(stub_name), list(stub_name.items())[:5])

# --- Unicorn setup ---
BASE = 0
mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for name, vmaddr, vmsize, fileoff, filesize in segments:
    start = vmaddr & ~0xfff
    end = (vmaddr + vmsize + 0xfff) & ~0xfff
    mu.mem_map(start, end - start)
    mu.mem_write(vmaddr, data[fileoff:fileoff+filesize])

STACK = 0x7000000000
STACK_SIZE = 0x200000
mu.mem_map(STACK, STACK_SIZE)
HEAP = 0x7100000000
HEAP_SIZE = 0x1000000
mu.mem_map(HEAP, HEAP_SIZE)

class Heap:
    addr = HEAP + 0x1000
    def alloc(self, size):
        size = (size + 0xf) & ~0xf
        a = self.addr
        self.addr += size
        return a
heap = Heap()

def hook_code(uc, address, size, user_data):
    if address in stub_name:
        nm = stub_name[address]
        if nm in ('_malloc', 'malloc'):
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            p = heap.alloc(x0)
            uc.reg_write(UC_ARM64_REG_X0, p)
            uc.reg_write(UC_ARM64_REG_X30, LR_SENTINEL)
            # skip stub and return
            uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
            return
        if nm in ('_free', 'free'):
            uc.reg_write(UC_ARM64_REG_X30, LR_SENTINEL)
            uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
            return
        if nm in ('_memcpy', 'memcpy'):
            d = uc.reg_read(UC_ARM64_REG_X0); s = uc.reg_read(UC_ARM64_REG_X1); n = uc.reg_read(UC_ARM64_REG_X2)
            uc.mem_write(d, bytes(uc.mem_read(s, n)))
            uc.reg_write(UC_ARM64_REG_X0, d)
            uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
            return
        if nm in ('_memset', 'memset'):
            d = uc.reg_read(UC_ARM64_REG_X0); v = uc.reg_read(UC_ARM64_REG_X1); n = uc.reg_read(UC_ARM64_REG_X2)
            uc.mem_write(d, bytes([v & 0xff])*n)
            uc.reg_write(UC_ARM64_REG_X0, d)
            uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
            return
        if nm in ('_strlen', 'strlen'):
            s = uc.reg_read(UC_ARM64_REG_X0)
            n = 0
            while uc.mem_read(s+n, 1)[0] != 0: n += 1
            uc.reg_write(UC_ARM64_REG_X0, n)
            uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
            return
        # default return 0
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, LR_SENTINEL)
        return

LR_SENTINEL = 0xFFFF0000
mu.hook_add(UC_HOOK_CODE, hook_code)

def call(fn, args, max_insns=2000000):
    # set up regs
    for i, v in enumerate(args):
        mu.reg_write(UC_ARM64_REG_X0 + i, v)
    sp = STACK + STACK_SIZE - 0x1000
    mu.reg_write(UC_ARM64_REG_SP, sp)
    mu.reg_write(UC_ARM64_REG_LR, LR_SENTINEL)
    mu.mem_map(LR_SENTINEL & ~0xfff, 0x2000)
    try:
        mu.emu_start(fn, LR_SENTINEL, count=max_insns)
    except UcError as e:
        print('emu error', e, hex(mu.reg_read(UC_ARM64_REG_PC)))
    return mu.reg_read(UC_ARM64_REG_X0)

if __name__ == '__main__':
    if len(sys.argv) >= 4:
        fn = int(sys.argv[1], 0)
        ptr = int(sys.argv[2], 0)
        ln = int(sys.argv[3], 0)
        r = call(fn, [ptr, ln])
        print('ret', hex(r))
        if r:
            mem = bytes(mu.mem_read(r, min(ln*4+64, 4096)))
            print(mem)
            print(mem.split(b'\x00'))
