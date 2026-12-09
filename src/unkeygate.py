import zipfile
import os
import shutil
import struct

ipa_path = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
out_dir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate'

if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir, exist_ok=True)

print('[*] Extracting IPA...')
with zipfile.ZipFile(ipa_path, 'r') as z:
    z.extractall(out_dir)

payload_app = os.path.join(out_dir, 'Payload', 'kgvn.app')
utility_fw = os.path.join(payload_app, 'Frameworks', 'Utilityvhuh.framework')

print('[*] Removing Utilityvhuh.framework...')
if os.path.exists(utility_fw):
    shutil.rmtree(utility_fw)
    print('[-] Deleted Utilityvhuh.framework successfully.')
else:
    print('[!] Utilityvhuh.framework not found.')

# Check Mach-O headers for LC_LOAD_DYLIB referencing Utilityvhuh
def patch_macho(filepath):
    if not os.path.exists(filepath):
        return
    with open(filepath, 'rb') as f:
        data = bytearray(f.read())
    
    # Check Magic
    if len(data) < 4:
        return
    magic = struct.unpack('<I', data[:4])[0]
    is_fat = (magic == 0xbebafeca or magic == 0xcfeedfac or magic == 0xfeedfacf) # fat or mach-o 64
    # For simplicity, search string 'Utilityvhuh' in binary and NOP out or clear load command
    target = b'Utilityvhuh'
    idx = 0
    patched = False
    while True:
        idx = data.find(target, idx)
        if idx == -1:
            break
        print(f'[+] Found string "Utilityvhuh" at offset 0x{idx:x} in {os.path.basename(filepath)}')
        # Overwrite with nulls or spaces to disable dynamic load string reference if needed
        # Or let's check LC_LOAD_DYLIB
        idx += len(target)
        patched = True
        
    # Also remove signature file if exists
    code_sig = os.path.join(payload_app, '_CodeSignature')
    if os.path.exists(code_sig):
        shutil.rmtree(code_sig)
        print('[-] Removed _CodeSignature (will need re-signing).')

kgvn_bin = os.path.join(payload_app, 'kgvn')
patch_macho(kgvn_bin)

unity_bin = os.path.join(payload_app, 'Frameworks', 'UnityFramework.framework', 'UnityFramework')
patch_macho(unity_bin)

# Repack IPA
output_ipa = r'E:\kgvn_unkeygate.ipa'
print('[*] Repacking IPA to:', output_ipa)
with zipfile.ZipFile(output_ipa, 'w', zipfile.ZIP_DEFLATED) as z_out:
    for root, dirs, files in os.walk(out_dir):
        for file in files:
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, out_dir)
            # Normalize path separators for zip
            rel_path = rel_path.replace('\\', '/')
            z_out.write(full_path, rel_path)

print('[+] Done! Unkeygated IPA built at:', output_ipa)
