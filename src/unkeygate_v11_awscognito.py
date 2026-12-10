import zipfile, os, shutil

src_ipa = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
workdir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_final11'
out_ipa = r'E:\kgvn_unkeygate_final11.ipa'

RET = bytes.fromhex('c0035fd6')

# v11: v10 proved setupUI is the menu host - ret'ing it removes the cheat bubble.
# Keep setupUI / showWithAnimation / window / TDMenuController install intact.
# Cut only the layout + state of the licence panel: with no layout the form stays
# at a zero frame and never becomes visible, while the container survives.
SITES = [
    (0x124866C, '-[ASStatusView layoutSubviews]'),
    (0x1257578, '-[ASStatusView layoutStatusView:centerX:centerY:isLandscape:]'),
    (0x1274130, '-[ASStatusView layoutLoginForm:centerX:centerY:isLandscape:]'),
    (0x1285CCC, '-[ASStatusView layoutExpiredForm:centerX:centerY:isLandscape:]'),
    (0x1363C14, '-[ASStatusView updateContentAnimated]'),
    (0x13C3750, '-[ASStatusView showExpiredWithTitle:message:changeKeyTitle:copyUDIDTitle:copyKeyTitle:countdownFrom:]'),
    (0x13A7C34, '-[ASStatusView showLoginFormWithTitle:description:placeholder:submitTitle:contactTitle:countdownFrom:]'),
    (0x13D8328, '-[ASStatusView startAutoDismissTimer:]'),
    (0x13E1BC4, '-[ASStatusView startCountdownTimer]'),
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
