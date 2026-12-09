import struct
path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
ncmds = struct.unpack('<I', data[16:20])[0]
sections = {}
segments = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        so = off + 72
        for _s in range(nsects):
            s = data[so:so+80]
            sections[(s[16:32].split(b'\x00')[0].decode(), s[:16].split(b'\x00')[0].decode())] = (
                struct.unpack('<Q', s[32:40])[0], struct.unpack('<Q', s[40:48])[0], struct.unpack('<I', s[48:52])[0])
            so += 80
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segments.append((vmaddr, vmsize, fileoff, filesize))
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

addr, size, offset = sections[('__DATA', '__objc_classlist')]
for i in range(size // 8):
    cls = struct.unpack('<Q', data[offset+i*8:offset+i*8+8])[0]
    o = va2off(cls)
    print('class 0x%x' % cls)
    ro = struct.unpack('<Q', data[o+32:o+40])[0]
    o2 = va2off(ro)
    name = struct.unpack('<Q', data[o2+24:o2+32])[0]
    bm = struct.unpack('<Q', data[o2+32:o2+40])[0]
    print(' name', cstr(name), 'baseMethods 0x%x' % bm)
    mo = va2off(bm)
    flags, count = struct.unpack('<II', data[mo:mo+8])
    entsize = flags & 0xfffc
    print(' count', count, 'entsize', entsize)
    p = mo + 8
    for j in range(count):
        namep, typesp, imp = struct.unpack('<QQQ', data[p:p+24])
        print('  %-16s imp 0x%-8x  %s' % (cstr(namep), imp, cstr(typesp)))
        p += entsize
