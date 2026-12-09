import zipfile, os, shutil

src_ipa = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
workdir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final9'
out_ipa = r'E:\kgvn_unkeygate_final9.ipa'

RET = bytes.fromhex('c0035fd6')

# v9: the *panel itself* is built by -setupExpiredForm / -setupLoginForm (both call
# addSubview:, buttonWithType:, setCornerRadius:, expiredMessageLabel, changeKeyButton,
# udidCopyButton, keyCopyButton). setupUI stays original: it builds the overlay
# container / blur / window content that the menu bubble attaches to.
SITES = [
    (0x12A167C, '-[ASStatusView setupExpiredForm]'),
    (0x1293C30, '-[ASStatusView setupLoginForm]'),
    (0x1363C14, '-[ASStatusView updateContentAnimated]'),
    (0x13C3750, '-[ASStatusView showExpiredWithTitle:message:changeKeyTitle:copyUDIDTitle:copyKeyTitle:countdownFrom:]'),
    (0x13A7C34, '-[ASStatusView showLoginFormWithTitle:description:placeholder:submitTitle:contactTitle:countdownFrom:]'),
    (0x13D5D48, '-[ASStatusView showUDIDAlertWithTitle:message:leftTitle:rightTitle:leftAction:rightAction:]'),
    (0x13751AC, '-[ASStatusView showExpiredForm]'),
    (0x1372B3C, '-[ASStatusView showLoginForm]'),
]

if os.path.exists(workdir):
    shutil.rmtree(workdir)
os.makedirs(workdir, exist_ok=True)
with zipfile.ZipFile(src_ipa) as z:
    z.extractall(workdir)

binp = os.path.join(workdir, 'Payload', 'kgvn.app', 'Frameworks', 'AWSCognito.framework', 'AWSCognito')
buf = bytearray(open(binp, 'rb').read())

for off, name in SITES:
    old = bytes(buf[off:off+4])
    if old[3] == 0xD6:
        raise RuntimeError(f'{name}: 0x{off:x} already branch/ret {old.hex()}')
    buf[off:off+4] = RET
    print(f'[+] {name}: 0x{off:x} {old.hex()} -> c0035fd6')

open(binp, 'wb').write(buf)

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for off, name in SITES:
    i = list(md.disasm(bytes(buf[off:off+4]), off))[0]
    print(f'[verify] 0x{off:x}: {i.mnemonic} {i.op_str}')

with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
    for root, dirs, files in os.walk(workdir):
        for name in files:
            full = os.path.join(root, name)
            zout.write(full, os.path.relpath(full, workdir).replace('\\', '/'))
print('[+] Built:', out_ipa, os.path.getsize(out_ipa))
