import struct, sys

PATH = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final3\Payload\kgvn.app\Frameworks\AWSCognito.framework\AWSCognito'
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

text_va, text_size, text_fo = sects['__text']
text = data[text_fo:text_fo+text_size]

targets = [int(x, 0) for x in sys.argv[1:]]
calls = {t: [] for t in targets}
for i in range(0, text_size - 4, 4):
    w = struct.unpack('<I', text[i:i+4])[0]
    if (w & 0xFC000000) != 0x94000000:
        continue
    imm = w & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    va = text_va + i
    tgt = va + imm * 4
    if tgt in calls:
        calls[tgt].append(va)

for t in targets:
    print('=== callers of 0x%x: %d' % (t, len(calls[t])))
    for c in calls[t][:40]:
        print('   0x%x' % c)
