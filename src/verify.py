import zipfile

z = zipfile.ZipFile(r'E:\kgvn_unkeygate.ipa')
names = z.namelist()
print('Utilityvhuh in ipa:', any('Utilityvhuh' in n for n in names))
print('Total files in unkeygate ipa:', len(names))
for n in names:
    if 'Frameworks' in n and ('kgvn' in n or 'Unity' in n):
        print(n)
