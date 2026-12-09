import zipfile, plistlib, re

z = zipfile.ZipFile(r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa')
names = z.namelist()

def fwname(n):
    # Payload/kgvn.app/Frameworks/Foo.framework/Foo
    m = re.match(r'Payload/kgvn\.app/Frameworks/([^/]+)\.framework/[^/]+$', n)
    if m:
        return m.group(1)
    m2 = re.match(r'Payload/kgvn\.app/Frameworks/([^/]+)\.framework/?$', n)
    if m2:
        return m2.group(1)
    return None

fwdirs = sorted(set(x for x in (fwname(n) for n in names if '/Frameworks/' in n) if x))
out = []
for d in fwdirs:
    files = [n for n in names
             if n.startswith('Payload/kgvn.app/Frameworks/%s.framework/' % d)
             and '_CodeSignature' not in n and n.count('/') == 4]
    tot = 0
    sizes = []
    for f in files:
        tot += z.getinfo(f).file_size
        sizes.append((z.getinfo(f).file_size, f.split('/')[-1]))
    sizes.sort(reverse=True)
    out.append('%s\t%.2f MB\t%s' % (d, tot / 1024 / 1024, [s[1] for s in sizes]))

with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\fw_list.txt', 'w') as f:
    f.write('\n'.join(out))

with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\fw_list.txt') as f:
    print(f.read())

pl = z.read('Payload/kgvn.app/Info.plist')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\info.plist', 'wb') as f:
    f.write(pl)

with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\ent.plist', 'wb') as f:
    f.write(z.read('Payload/kgvn.app/Entitlement.entitlements'))

prov = z.read('Payload/kgvn.app/embedded.mobileprovision')
with open(r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\prov.mobileprovision', 'wb') as f:
    f.write(prov)

print('prov len', len(prov))
print('prov head', prov[:200])
