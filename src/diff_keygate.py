import zipfile
import hashlib

src = r'E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa'
out = r'E:\kgvn_unkeygate_keygate.ipa'

def sha(data):
    return hashlib.sha256(data).hexdigest()

with zipfile.ZipFile(src) as a, zipfile.ZipFile(out) as b:
    a_files = set(n for n in a.namelist() if not n.endswith('/'))
    b_files = set(n for n in b.namelist() if not n.endswith('/'))
    print('added', len(b_files - a_files), sorted(b_files - a_files)[:20])
    print('removed', len(a_files - b_files), sorted(a_files - b_files)[:20])
    print('removed_directory_entries', len(set(a.namelist()) - set(b.namelist())))
    changed = []
    for name in sorted(a_files & b_files):
        if name.endswith('/'):
            continue
        da = a.read(name)
        db = b.read(name)
        if da != db:
            changed.append((name, len(da), len(db), sha(da)[:16], sha(db)[:16]))
    print('changed', len(changed))
    for row in changed[:50]:
        print(row)

# Byte diff inside Utilityvhuh
fw = 'Payload/kgvn.app/Frameworks/Utilityvhuh.framework/Utilityvhuh'
with zipfile.ZipFile(src) as a, zipfile.ZipFile(out) as b:
    da = a.read(fw)
    db = b.read(fw)
    diffs = [(i, da[i], db[i]) for i in range(min(len(da), len(db))) if da[i] != db[i]]
    print('Utilityvhuh diffs', len(diffs), 'same_len', len(da) == len(db))
    for i in diffs[:40]:
        off = i[0]
        print(hex(off), '%02x->%02x' % (i[1], i[2]))
