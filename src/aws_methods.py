import struct, sys

PATH = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final3\Payload\kgvn.app\Frameworks\AWSCognito.framework\AWSCognito'
OUTP = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\aws_objc.txt'
data = open(PATH, 'rb').read()

ncmds = struct.unpack('<I', data[16:20])[0]
off = 32
segs = []
sects = {}
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', data[off:off+8])
    if cmd == 0x19:
        vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', data[off+24:off+56])
        segs.append((vmaddr, vmsize, fileoff, filesize))
        ns = struct.unpack('<I', data[off+64:off+68])[0]
        so = off + 72
        for _s in range(ns):
            s = data[so:so+80]
            nm = s[:16].split(b'\x00')[0].decode('latin1')
            sects[nm] = (struct.unpack('<Q', s[32:40])[0], struct.unpack('<Q', s[40:48])[0],
                         struct.unpack('<I', s[48:52])[0])
            so += 80
    off += cmdsize

def va2off(va):
    for vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + vmsize and (va - vmaddr) < filesize:
            return fileoff + (va - vmaddr)
    return None

def cstr(va):
    o = va2off(va)
    if o is None:
        return None
    e = data.find(b'\x00', o, o + 512)
    if e <= o:
        return None
    return data[o:e].decode('utf-8', 'replace')

def u64(va):
    o = va2off(va)
    if o is None or o + 8 > len(data):
        return None
    return struct.unpack('<Q', data[o:o+8])[0]

def u32(va):
    o = va2off(va)
    if o is None:
        return None
    return struct.unpack('<I', data[o:o+4])[0]

def s32raw(o):
    return struct.unpack('<i', data[o:o+4])[0]

selref_lo, selref_hi = sects['__objc_selrefs'][0], sects['__objc_selrefs'][0] + sects['__objc_selrefs'][1]

def resolve_name(va):
    # va may be a selref slot or a direct C string
    if selref_lo <= va < selref_hi:
        p = u64(va)
        if p:
            s = cstr(p)
            if s:
                return s
    return cstr(va)

L = []
def w(s):
    L.append(s)

classes = []
base, size, fo = sects['__objc_classlist']
for i in range(size // 8):
    cls = u64(base + i*8)
    if not cls:
        continue
    ro = u64(cls + 32)
    if not ro:
        continue
    classes.append((cstr(u64(ro + 24)), cstr(u64(ro + 32)), cls, ro))

want = set(sys.argv[1:])
for nm, sup, cls, ro in classes:
    if want and nm not in want:
        continue
    w('==== %s : %s  cls=0x%x ro=0x%x' % (nm, sup, cls, ro))
    mb = u64(ro + 32)
    if mb:
        o = va2off(mb)
        if o is not None:
            cnt = struct.unpack('<I', data[o+4:o+8])[0]
            for j in range(cnt):
                f = o + 8 + j * 12
                noff = s32raw(f)
                toff = s32raw(f + 4)
                ioff = s32raw(f + 8)
                name = resolve_name(mb + 8 + j * 12 + noff)
                types = cstr(mb + 8 + j * 12 + 4 + toff)
                imp = mb + 8 + j * 12 + 8 + ioff
                w('  0x%06x  %-45s %s' % (imp, name, types))

w('')
w('--- all class names ---')
w(', '.join(sorted(c[0] for c in classes)))

# selector slots referencing anything with 'xpire' / 'Key' / 'UDID'
w('')
w('--- selrefs interesting ---')
hits = []
for i in range(0, sects['__objc_selrefs'][1], 8):
    va = selref_lo + i
    p = u64(va)
    if not p:
        continue
    s = cstr(p) or ''
    if any(k in s for k in ('xpire', 'Key:', 'Key', 'UDID', 'ountdown', 'tatus')):
        hits.append((hex(va), s))
w('\n'.join('%s %s' % h for h in hits[:200]))

open(OUTP, 'w', encoding='utf-8').write('\n'.join(L))
print('wrote', OUTP)
