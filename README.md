# uuwsanininana

kgvn 1.64.1 (`com.tumadam.aovx`) — `Utilityvhuh` (arm64, `__TEXT` VA=fileoff, 1,336,176 B, SHA256 `b0622d60…75b15`).

1 ObjC class: `_CAIyUMiJcwTqKjOmkK` @ `0x118F70` — 7 IMPs. Presenter `0x842E4–0x89BEC` (flattened, 1 `LC_FUNCTION_STARTS` entry). classref `0x118F28` ×2 (`0x87B44`, `0x887A8`). selref `setRootViewController:` `0x118E00` ×1.

## Diff vs gốc

415 files, 0 add/del, 1 modified: `Utilityvhuh` only. 12 B, 3 sites:

| VA | orig | patched |
|---|---|---|
| `0x9EF8C` | `cset w20,eq` | `mov w20,#1` |
| `0x9EFA8` | `cset w8,eq` | `mov w8,#1` |
| `0x86604` | `bl #0x10ab50` | `nop` |

Handshake `0x9E1D4–0xA1944`: `decoded==0x8a55ebbc`, `len==0x20` → forced 1. `0x86604`: sole selref load → `setRootViewController:` never dispatched.

CodeResources (app + fw) byte-identical to orig → sig invalid post-patch, re-sign required. Key-check ≠ 1 gate: server `CheckGetLicense`/`m_licenseList` + ACE ctx+`0x130` pass-through untouched.

## Tree

`src/unkeygate_final.py` (3-patch) · `src/unkeygate_keygate.py` (2-patch, = v2) · `src/{analyze,fn_all,block_xref,bl_xref,global_xref,imports,methods,objc_* ,decrypt_emu,scan_keys,diff_keygate}.py` · `analysis/` (resolver emu + 3-track key-check).

IPA ~302 MB → Release asset `TMD.ipa` only, not in tree.
