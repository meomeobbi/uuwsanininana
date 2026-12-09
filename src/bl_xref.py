import struct, collections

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
            sections[s[:16].split(b'\x00')[0].decode()] = (
                struct.unpack('<Q', s[32:40])[0], struct.unpack('<Q', s[40:48])[0], struct.unpack('<I', s[48:52])[0])
            so += 80
    off += cmdsize

text_addr, text_size, text_off = sections['__text']
targets = {0xc70, 0x6124, 0x6774, 0x6bb0, 0x7124, 0x7920, 0x7c24, 0x8478, 0x8d14, 0x929c, 0x4aa88}
hits = collections.defaultdict(list)
for i in range(0, text_size, 4):
    w = struct.unpack('<I', data[text_off+i:text_off+i+4])[0]
    addr = text_addr + i
    if (w & 0xFC000000) in (0x94000000, 0x14000000):
        imm = w & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        tgt = addr + imm * 4
        if tgt in targets:
            kind = 'BL' if (w & 0xFC000000) == 0x94000000 else 'B'
            hits[tgt].append((kind, addr))

for t in sorted(targets):
    print('target 0x%x' % t)
    for kind, addr in hits.get(t, []):
        print('  %s from 0x%x' % (kind, addr))
