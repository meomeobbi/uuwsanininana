import struct, re

path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()

ncmds = struct.unpack('<I', data[16:20])[0]
sections = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        segname = data[off+8:off+24].split(b'\x00')[0].decode()
        nsects = struct.unpack('<I', data[off+64:off+68])[0]
        soff = off + 72
        for _s in range(nsects):
            s = data[soff:soff+80]
            sectname = s[:16].split(b'\x00')[0].decode()
            segn = s[16:32].split(b'\x00')[0].decode()
            addr, size = struct.unpack('<QQ', s[32:48])
            offset, align, reloff, nreloc, flags, r1, r2, r3 = struct.unpack('<IIIIIIII', s[48:80])
            sections.append((segn, sectname, addr, size, offset, flags))
            soff += 80
    off += cmdsize

def cstrs(buf):
    out = []
    i = 0
    while i < len(buf):
        j = buf.find(b'\x00', i)
        if j == -1: break
        if j > i:
            out.append(buf[i:j])
        i = j + 1
    return out

for segn, sect, addr, size, offset, flags in sections:
    if sect in ('__objc_classname', '__objc_methname', '__objc_methtype', '__cstring'):
        buf = data[offset:offset+size]
        ss = cstrs(buf)
        print(f'==== {segn},{sect} addr=0x{addr:x} size=0x{size:x} count={len(ss)} ====')
        for s in ss:
            try: t = s.decode()
            except: continue
            if sect == '__objc_classname' or len(t) < 140:
                print(t)
        print()
