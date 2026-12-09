import zipfile

z = zipfile.ZipFile(r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa')
info = z.getinfo('Payload/kgvn.app/Frameworks/Utilityvhuh.framework/Utilityvhuh')
print('compress_type', info.compress_type, 'file_size', info.file_size, 'compress_size', info.compress_size)
data = z.read('Payload/kgvn.app/Frameworks/Utilityvhuh.framework/Utilityvhuh')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh', 'wb') as f:
    f.write(data)
print('written', len(data))
info2 = z.getinfo('Payload/kgvn.app/kgvn')
d2 = z.read('Payload/kgvn.app/kgvn')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\kgvn', 'wb') as f:
    f.write(d2)
print('main', len(d2))
info3 = z.getinfo('Payload/kgvn.app/Frameworks/UnityFramework.framework/UnityFramework')
d3 = z.read('Payload/kgvn.app/Frameworks/UnityFramework.framework/UnityFramework')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\UnityFramework', 'wb') as f:
    f.write(d3)
print('unityfw', len(d3))
info4 = z.getinfo('Payload/kgvn.app/Frameworks/aovai.framework/aovai')
d4 = z.read('Payload/kgvn.app/Frameworks/aovai.framework/aovai')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\aovai', 'wb') as f:
    f.write(d4)
print('aovai', len(d4))
info5 = z.getinfo('Payload/kgvn.app/Frameworks/aovnet.framework/aovnet')
d5 = z.read('Payload/kgvn.app/Frameworks/aovnet.framework/aovnet')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\aovnet', 'wb') as f:
    f.write(d5)
print('aovnet', len(d5))
