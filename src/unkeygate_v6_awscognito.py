import zipfile
import os
import shutil
import struct

src_ipa = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
workdir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final6'
out_ipa = r'E:\kgvn_unkeygate_final6.ipa'

RET = bytes.fromhex('c0035fd6')

# AWSCognito.framework/AWSCognito  (__TEXT vmaddr 0 == fileoff)
# All are void ObjC methods with a stack-frame prologue; entry `ret` is a clean no-op.
SITES = [
    (0x12885E0, '-[ASStatusView setupUI]'),
    (0x135C934, '-[ASStatusView showWithAnimation]'),
    (0x1363C14, '-[ASStatusView updateContentAnimated]'),
    (0x13C3750, '-[ASStatusView showExpiredWithTitle:message:changeKeyTitle:copyUDIDTitle:copyKeyTitle:countdownFrom:]'),
    (0x13A7C34, '-[ASStatusView showLoginFormWithTitle:description:placeholder:submitTitle:contactTitle:countdownFrom:]'),
    (0x13D5D48, '-[ASStatusView showUDIDAlertWithTitle:message:leftTitle:rightTitle:leftAction:rightAction:]'),
    (0x13D8328, '-[ASStatusView startAutoDismissTimer:]'),
    (0x13E1BC4, '-[ASStatusView startCountdownTimer]'),
]

if os.path.exists(workdir):
    shutil.rmtree(workdir)
os.makedirs(workdir, exist_ok=True)
with zipfile.ZipFile(src_ipa, 'r') as z:
    z.extractall(workdir)

appdir = os.path.join(workdir, 'Payload', 'kgvn.app')
binp = os.path.join(appdir, 'Frameworks', 'AWSCognito.framework', 'AWSCognito')
with open(binp, 'rb') as f:
    buf = bytearray(f.read())

for off, name in SITES:
    old = bytes(buf[off:off + 4])
    if old == RET:
        print(f'[=] {name}: already ret')
        continue
    # sanity: must look like a function prologue, never a `ret`/branch target region
    if old[3] == 0xD6:
        raise RuntimeError(f'{name}: 0x{off:x} looks like ret/branch: {old.hex()}')
    buf[off:off + 4] = RET
    print(f'[+] {name}: 0x{off:x} {old.hex()} -> c0035fd6')

with open(binp, 'wb') as f:
    f.write(buf)

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for off, name in SITES:
    insn = list(md.disasm(bytes(buf[off:off + 4]), off))[0]
    print(f'[verify] 0x{off:x}: {insn.mnemonic} {insn.op_str}')

with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
    for root, dirs, files in os.walk(workdir):
        for name in files:
            full = os.path.join(root, name)
            zout.write(full, os.path.relpath(full, workdir).replace('\\', '/'))
print('[+] Built:', out_ipa, os.path.getsize(out_ipa))
