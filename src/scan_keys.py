import os, re

root = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_unkeygate_keygate\Payload\kgvn.app'
# framework binaries only
patterns = [b'key', b'Key', b'KEY', b'license', b'License', b'LICENSE', b'check', b'Check', b'activate', b'Activate']
interesting = [b'key-check', b'keycheck', b'CheckKey', b'checkKey', b'input key', b'Enter key', b'activation', b'activationCode', b'crack', b'expired', b'unauthorized', b'not authorized'] + [x.encode('utf-8') for x in ['卡密', '激活', '授权', '序列号']]
for dp, dn, fn in os.walk(root):
    if 'Frameworks' not in dp:
        continue
    for n in fn:
        p = os.path.join(dp, n)
        # skip plist/text dirs? read up to 30MB
        try:
            sz = os.path.getsize(p)
            if sz > 40 * 1024 * 1024:
                continue
            d = open(p, 'rb').read()
        except Exception:
            continue
        hits = [pat for pat in interesting if pat in d]
        if hits:
            print(os.path.relpath(p, root), sz, [h.decode('utf-8', 'replace') for h in hits])
