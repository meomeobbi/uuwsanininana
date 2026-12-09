import zipfile
import os
import shutil
import struct

src_ipa = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
workdir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final2'
out_ipa = r'E:\kgvn_unkeygate_final2.ipa'

# Offsets verified against SHA256 b0622d6034ccc9617cf6d9bd90da62c821afea783534a8e762d0c72145975b15
GATE_RESULT_OFF = 0x9EF8C        # cset w20,eq -> mov w20,#1 (handshake decoded check)
GATE_LENGTH_OFF = 0x9EFA8        # cset w8,eq  -> mov w8,#1  (length check, harmless)
SETROOT_BL_OFF = 0x86604         # BL _objc_msgSend [window setRootViewController:vc] (static)
DYNSEL1_BL_OFF = 0x865DC         # BL _objc_msgSend dynamic SEL on window (helper 0x12098)
DYNSEL2_BL_OFF = 0x86734         # BL _objc_msgSend dynamic SEL on alloc'd obj (helper 0x11138)
FLAG1_OFF = 0x87B30              # mov w8,#1 -> mov w8,#0  (__bss 0x134428 presenter flag write #1)
FLAG2_OFF = 0x88794              # mov w8,#1 -> mov w8,#0  (__bss 0x134428 presenter flag write #2)
TIMER_HANDLER_OFF = 0x951B4      # timer handler entry: stp x22,x21,[sp,#-0x30]! -> ret
MSGSEND_STUB = 0x10ab50

MOV_W20_1 = (0x52800034).to_bytes(4, 'little')
MOV_W8_1 = (0x52800028).to_bytes(4, 'little')
MOV_W8_0 = (0x52800008).to_bytes(4, 'little')
NOP = (0xD503201F).to_bytes(4, 'little')
RET = (0xD65F03C0).to_bytes(4, 'little')
ORIG_CSET_W20_EQ = bytes.fromhex('f4179f1a')
ORIG_CSET_W8_EQ = bytes.fromhex('e8179f1a')
ORIG_MOV_W8_1 = bytes.fromhex('28008052')
ORIG_HANDLER_HEAD = bytes.fromhex('f657bda9')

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

def patch_bl_nop(off, name):
    word = struct.unpack('<I', buf[off:off + 4])[0]
    if (word & 0xFC000000) != 0x94000000:
        raise RuntimeError(f'{name}: 0x{off:x} is not BL: {word:08x}')
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    target = off + imm * 4
    if target != MSGSEND_STUB:
        raise RuntimeError(f'{name}: 0x{off:x} targets 0x{target:x}, expected msgSend stub 0x{MSGSEND_STUB:x}')
    buf[off:off + 4] = NOP
    print(f'[+] {name}: 0x{off:x} bl 0x{target:x} -> nop')

patch_at(GATE_RESULT_OFF, ORIG_CSET_W20_EQ, MOV_W20_1, 'handshake decoded check')
patch_at(GATE_LENGTH_OFF, ORIG_CSET_W8_EQ, MOV_W8_1, 'handshake length check')
patch_bl_nop(SETROOT_BL_OFF, 'static setRootViewController')
patch_bl_nop(DYNSEL1_BL_OFF, 'dynamic SEL msgSend #1 (window)')
patch_bl_nop(DYNSEL2_BL_OFF, 'dynamic SEL msgSend #2 (alloc obj)')
patch_at(FLAG1_OFF, ORIG_MOV_W8_1, MOV_W8_0, 'presenter flag write #1')
patch_at(FLAG2_OFF, ORIG_MOV_W8_1, MOV_W8_0, 'presenter flag write #2')
patch_at(TIMER_HANDLER_OFF, ORIG_HANDLER_HEAD, RET, 'timer handler early ret')

with open(fwbin, 'wb') as f:
    f.write(buf)

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for off in (GATE_RESULT_OFF, GATE_LENGTH_OFF, SETROOT_BL_OFF, DYNSEL1_BL_OFF,
            DYNSEL2_BL_OFF, FLAG1_OFF, FLAG2_OFF, TIMER_HANDLER_OFF):
    chunk = bytes(buf[off:off + 4])
    insn = list(md.disasm(chunk, off))[0]
    print(f'[verify] 0x{off:x}: {insn.mnemonic} {insn.op_str}')

with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
    for root, dirs, files in os.walk(workdir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, workdir).replace('\\', '/')
            zout.write(full, rel)

print('[+] Built:', out_ipa)
