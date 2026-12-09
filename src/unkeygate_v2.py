import zipfile
import os
import shutil
import struct

ipa_path = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
out_dir = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_v2'

if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir, exist_ok=True)

print('[*] Extracting IPA...')
with zipfile.ZipFile(ipa_path, 'r') as z:
    z.extractall(out_dir)

payload_app = os.path.join(out_dir, 'Payload', 'kgvn.app')
utility_fw = os.path.join(payload_app, 'Frameworks', 'Utilityvhuh.framework')

# 1. Remove utility framework files
if os.path.exists(utility_fw):
    shutil.rmtree(utility_fw)
    print('[-] Removed Utilityvhuh.framework')

# Remove signature
code_sig = os.path.join(payload_app, '_CodeSignature')
if os.path.exists(code_sig):
    shutil.rmtree(code_sig)

# 2. Patch Mach-O LC_LOAD_DYLIB to LC_NOP or modify path safely
def patch_macho_load_command(filepath, target_str):
    if not os.path.exists(filepath):
        return False
    with open(filepath, 'rb') as f:
        data = bytearray(f.read())
    
    # We want to replace '@executable_path/Frameworks/Utilityvhuh.framework/Utilityvhuh'
    # with something harmless of equal or shorter length, e.g., padding with null bytes
    # or replacing LC_LOAD_DYLIB (0x0c) with LC_NOP (0x00)
    
    encoded_target = target_str.encode('utf-8')
    pos = data.find(encoded_target)
    if pos == -1:
        print(f'[-] Target string not found in {os.path.basename(filepath)}')
        return False
    
    print(f'[+] Found "{target_str}" at offset 0x{pos:x} in {os.path.basename(filepath)}')
    
    # Find the load command containing this string offset
    # In Mach-O, LC_LOAD_DYLIB has format: cmd (4 bytes), cmdsize (4 bytes), name_offset (4 bytes), timestamp, current_version, compat_version, then string.
    # Safe approach: Null out the string entirely so dyld ignores or fails soft, OR replace LC_LOAD_DYLIB command type with 0x0 (LC_REQ_DYLD or NOP equivalent).
    # Let's inspect around pos to find LC_LOAD_DYLIB (0x0000000c)
    
    # Search backwards for 0x0000000c (LC_LOAD_DYLIB) or 0x8000000c (LC_LOAD_WEAK_DYLIB)
    lc_pos = -1
    for i in range(pos - 1, max(0, pos - 100), -1):
        if i + 4 <= len(data):
            val = struct.unpack('<I', data[i:i+4])[0]
            if val in (0x0000000c, 0x8000000c, 0x00000018): # LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB
                lc_pos = i
                print(f'[+] Found Load Command type 0x{val:x} at offset 0x{lc_pos:x}')
                break
                
    if lc_pos != -1:
        # Change LC_LOAD_DYLIB (0xc) to LC_NOP/ignored (0x0, which is LC_REQ_DYLD or invalid/ignored command if size is correct)
        # Actually, standard way in Mach-O patching to disable a dylib load without breaking header offsets is changing cmd to 0x0 (LC_REQ_DYLD base / ignored by older/some dyld) 
        # or replacing the string with a built-in system dylib path like '/usr/lib/libobjc.A.dylib' padded with nulls!
        replacement = b'/usr/lib/libobjc.A.dylib'
        if len(replacement) <= len(encoded_target):
            padded = replacement + b'\x00' * (len(encoded_target) - len(replacement))
            data[pos:pos+len(encoded_target)] = padded
            print(f'[+] Patched dylib path at 0x{pos:x} to system libobjc')
        
    with open(filepath, 'wb') as f:
        f.write(data)
    return True

kgvn_bin = os.path.join(payload_app, 'kgvn')
patch_macho_load_command(kgvn_bin, '@executable_path/Frameworks/Utilityvhuh.framework/Utilityvhuh')

unity_bin = os.path.join(payload_app, 'Frameworks', 'UnityFramework.framework', 'UnityFramework')
patch_macho_load_command(unity_bin, '@executable_path/Frameworks/Utilityvhuh.framework/Utilityvhuh')

output_ipa = r'E:\kgvn_unkeygate_v2.ipa'
print('[*] Repacking IPA to:', output_ipa)
with zipfile.ZipFile(output_ipa, 'w', zipfile.ZIP_DEFLATED) as z_out:
    for root, dirs, files in os.walk(out_dir):
        for file in files:
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, out_dir).replace('\\', '/')
            z_out.write(full_path, rel_path)

print('[+] Done v2! IPA ready at:', output_ipa)
