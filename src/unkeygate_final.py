import zipfile
import os
import shutil
import struct

src_ipa = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
workdir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final'
out_ipa = r'E:\kgvn_unkeygate_final.ipa'

# Offsets verified against SHA256 b0622d6034ccc9617cf6d9bd90da62c821afea783534a8e762d0c72145975b15
GATE_RESULT_OFF = 0x9EF8C       # original: cset w20, eq   (decoded == 0x8a55ebbc)
GATE_LENGTH_OFF = 0x9EFA8       # original: cset w8, eq    (response length == 0x20)
SETROOT_BL_OFF = 0x86604        # BL _objc_msgSend for [window setRootViewController:vc] in presenter fn 0x842e4
MSGSEND_STUB = 0x10ab50

MOV_W20_1 = (0x52800034).to_bytes(4, 'little')
MOV_W8_1 = (0x52800028).to_bytes(4, 'little')
NOP = (0xD503201F).to_bytes(4, 'little')
ORIG_CSET_W20_EQ = bytes.fromhex('f4179f1a')
ORIG_CSET_W8_EQ = bytes.fromhex('e8179f1a')

if os.path.exists(workdir):
    shutil.rmtree(workdir)
os.makedirs(workdir, exist_ok=True)

with zipfile.ZipFile(src_ipa, 'r') as z:
    z.extractall(workdir)

appdir = os.path.join(workdir, 'Payload', 'kgvn.app')
fwdir = os.path.join(appdir, 'Frameworks', 'Utilityvhuh.framework')
fwbin = os.path.join(fwdir, 'Utilityvhuh')
if not os.path.exists(fwbin):
    raise RuntimeError('Utilityvhuh.framework/Utilityvhuh not found')

with open(fwbin, 'rb') as f:
    buf = bytearray(f.read())

def patch_at(off, old, new, name):
    actual = bytes(buf[off:off + 4])
    if actual != old:
        raise RuntimeError(f'{name}: unexpected bytes at 0x{off:x}: {actual.hex()} expected {old.hex()}')
    buf[off:off + 4] = new
    print(f'[+] {name}: 0x{off:x} {old.hex()} -> {new.hex()}')

patch_at(GATE_RESULT_OFF, ORIG_CSET_W20_EQ, MOV_W20_1, 'key check result')
patch_at(GATE_LENGTH_OFF, ORIG_CSET_W8_EQ, MOV_W8_1, 'response length check')

# Verify setRoot call site: BL (0x94xxxxxx) -> _objc_msgSend stub, then NOP it.
word = struct.unpack('<I', buf[SETROOT_BL_OFF:SETROOT_BL_OFF + 4])[0]
if (word & 0xFC000000) != 0x94000000:
    raise RuntimeError(f'setRoot site 0x{SETROOT_BL_OFF:x} is not BL: {word:08x}')
imm = word & 0x03FFFFFF
if imm & 0x02000000:
    imm -= 0x04000000
target = SETROOT_BL_OFF + imm * 4
if target != MSGSEND_STUB:
    raise RuntimeError(f'setRoot site 0x{SETROOT_BL_OFF:x} targets 0x{target:x}, expected msgSend stub 0x{MSGSEND_STUB:x}')
buf[SETROOT_BL_OFF:SETROOT_BL_OFF + 4] = NOP
print(f'[+] setRootViewController suppressed: 0x{SETROOT_BL_OFF:x} bl 0x{target:x} -> nop')

with open(fwbin, 'wb') as f:
    f.write(buf)

# Verify in-memory patch disassembly.
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for off in (GATE_RESULT_OFF, GATE_LENGTH_OFF, SETROOT_BL_OFF):
    chunk = bytes(buf[off:off + 4])
    insn = list(md.disasm(chunk, off))[0]
    print(f'[verify] 0x{off:x}: {insn.mnemonic} {insn.op_str}')
print('[verify] setRoot context:')
for insn in md.disasm(bytes(buf[0x865e8:0x8660c]), 0x865e8):
    print(f'  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}')

with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
    for root, dirs, files in os.walk(workdir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, workdir).replace('\\', '/')
            zout.write(full, rel)

print('[+] Built:', out_ipa)
