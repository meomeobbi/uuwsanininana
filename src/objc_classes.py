import struct

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()

# Parse segments/sections addr->file offset
ncmds = struct.unpack('<I', data[16:20])[0]
sections = {}
segments = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        soff = off + 72
        for _s in range(nsects):
            s = data[soff:soff+80]
            sectname = s[:16].split(b'\x00')[0].decode()
            segn = s[16:32].split(b'\x00')[0].decode()
            addr, size = struct.unpack('<QQ', s[32:48])
            offset = struct.unpack('<I', s[48:52])[0]
            sections[(segn, sectname)] = (addr, size, offset)
            soff += 80
    off += cmdsize

def va2off(va):
    for name, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize:
                return fileoff + rel
    return None

def read_u64(va):
    o = va2off(va)
    return struct.unpack('<Q', data[o:o+8])[0] if o is not None else None

def read_u32(va):
    o = va2off(va)
    return struct.unpack('<I', data[o:o+4])[0] if o is not None else None

def cstr(va):
    o = va2off(va)
    if o is None: return None
    e = data.find(b'\x00', o)
    return data[o:e].decode('utf-8', 'replace')

def ptr_off(va):
    o = va2off(va)
    return o

def read_ptr(va):
    o = va2off(va)
    if o is None: return None
    return struct.unpack('<Q', data[o:o+8])[0]

def method_list(va):
    o = va2off(va)
    if o is None: return []
    flags, count = struct.unpack('<II', data[o:o+8])
    entsize = flags & 0xfffc
    p = o + 8
    out = []
    for i in range(count):
        name_ptr, types_ptr = struct.unpack('<QQ', data[p:p+16])
        out.append((cstr(name_ptr), cstr(types_ptr), name_ptr, types_ptr))
        p += entsize
    return out

# find objc classlist
classlist_sec = sections.get(('__DATA', '__objc_classlist')) or sections.get(('__DATA_CONST', '__objc_classlist'))
print('classlist', classlist_sec)
classes = []
if classlist_sec:
    addr, size, offset = classlist_sec
    for i in range(size // 8):
        cls = struct.unpack('<Q', data[offset+i*8:offset+i*8+8])[0]
        if cls == 0: continue
        o = va2off(cls)
        if o is None: continue
        isa, superclass, cache, vtable, ro = struct.unpack('<QQQQQ', data[o:o+40])
        print('class_t 0x%x isa=0x%x super=0x%x ro=0x%x' % (cls, isa, superclass, ro))
        o2 = va2off(ro)
        if o2 is None: continue
        flags, instStart, instSize, reserved, ivarLayout, name, baseMethods, baseProto, ivars, weakIvar, baseProps = struct.unpack('<IIIIQQQQQQQ', data[o2:o2+72])
        cname = cstr(name)
        print('  NAME', cname, 'flags', hex(flags), 'instSize', instSize, 'methods', hex(baseMethods))
        if baseMethods:
            for n, t, np, tp in method_list(baseMethods):
                print('    -[%s %s] %s' % (cname, n, t))
        classes.append((cls, cname, ro, baseMethods, ivars))
