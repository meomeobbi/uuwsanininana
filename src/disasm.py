import struct
from capstone import *

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()

magic = struct.unpack('<I', data[:4])[0]
print('magic', hex(magic))
ncmds = struct.unpack('<I', data[16:20])[0]
print('ncmds', ncmds)

segments = []
off = 32
for i in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:  # LC_SEGMENT_64
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        print('SEG', segname, 'vmaddr', hex(vmaddr), 'vmsize', hex(vmsize), 'fileoff', hex(fileoff), 'filesize', hex(filesize))
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize

def va_to_off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize:
                return fileoff + rel
            return None
    return None

def find_func_starts():
    """Parse LC_FUNCTION_STARTS"""
    off = 32
    for i in range(ncmds):
        cmd, cmdsize = struct.unpack('<II', data[off:off+8])
        if cmd == 0x26:  # LC_FUNCTION_STARTS
            dataoff, datasize = struct.unpack('<II', data[off+8:off+16])
            raw = data[dataoff:dataoff+datasize]
            addrs = []
            i = 0
            addr = None
            # function starts are deltas appended ULEB128 relative to __TEXT vmaddr
            text_vmaddr = 0
            for name, vmaddr, vmsize, fileoff, filesize in segments:
                if name == '__TEXT':
                    text_vmaddr = vmaddr
                    break
            cur = text_vmaddr
            while i < len(raw):
                shift = 0
                val = 0
                while True:
                    b = raw[i]; i += 1
                    val |= (b & 0x7f) << shift
                    shift += 7
                    if not (b & 0x80):
                        break
                cur += val
                addrs.append(cur)
            return addrs
        off += cmdsize
    return []

funcs = find_func_starts()
print('funcs', len(funcs))
target = 0x9EE44
# find enclosing function
starts = [a for a in funcs if a <= target]
func_start = max(starts) if starts else target - 0x200
next_starts = [a for a in funcs if a > target]
func_end = min(next_starts) if next_starts else target + 0x200
print('func_start', hex(func_start), 'func_end', hex(func_end))

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

start = func_start
end = func_end
file_off = va_to_off(start)
size = end - start
code = data[file_off:file_off+size]

# Also scan backwards/forwards for context
for insn in md.disasm(code, start):
    mark = '  <<<' if insn.address <= target < insn.address + insn.size else ''
    print(f'0x{insn.address:06x}: {insn.mnemonic:<8} {insn.op_str}{mark}')
