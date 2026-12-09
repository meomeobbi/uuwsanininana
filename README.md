# uuwsanininana

kgvn 1.64.1 (`com.tumadam.aovx`) — `Utilityvhuh` (arm64, `__TEXT` VA=fileoff, 1,336,176 B, SHA256 `b0622d60…75b15`).

1 ObjC class: `_CAIyUMiJcwTqKjOmkK` @ `0x118F70` — 7 IMPs. Presenter `0x842E4–0x89BEC` (flattened, 1 `LC_FUNCTION_STARTS` entry). classref `0x118F28` ×2 (`0x87B44`, `0x887A8`). selref `setRootViewController:` `0x118E00` ×1.

## Diff vs gốc

415 files, 0 add/del, 1 modified: `Utilityvhuh` only. 26 B, 8 sites (v2 — gồm đủ survivor của v1: dynamic SEL ×2, presenter flag ×2, timer handler):

| VA | orig | patched |
|---|---|---|
| `0x9EF8C` | `cset w20,eq` | `mov w20,#1` |
| `0x9EFA8` | `cset w8,eq` | `mov w8,#1` |
| `0x86604` | `bl #0x10ab50` | `nop` |
| `0x865DC` | `bl #0x10ab50` | `nop` (dynamic SEL trên window, helper `0x12098`) |
| `0x86734` | `bl #0x10ab50` | `nop` (dynamic SEL trên object đã alloc, helper `0x11138`) |
| `0x87B30` | `mov w8,#1` | `mov w8,#0` (presenter flag `__bss 0x134428` write #1) |
| `0x88794` | `mov w8,#1` | `mov w8,#0` (presenter flag write #2) |
| `0x951B4` | `stp x22,x21,[sp,#-0x30]!` | `ret` (timer handler re-entry) |

Handshake `0x9E1D4–0xA1944`: `decoded==0x8a55ebbc`, `len==0x20` → forced 1. `0x86604`: sole static selref load → `setRootViewController:` never dispatched. v1 từng sót ở dynamic path + timer (báo cáo survivors trong `analysis/`) — v2 NOP cả 2 dynamic msgSend, ép flag = 0 tại 2 điểm ghi, và cho timer handler `ret` ngay entry.

CodeResources (app + fw) byte-identical to orig → sig invalid post-patch, re-sign required. Key-check ≠ 1 gate: server `CheckGetLicense`/`m_licenseList` + ACE ctx+`0x130` pass-through untouched.

## Tree

`src/unkeygate_v3.py` (8-patch v2, mới nhất) · `src/unkeygate_final.py` (3-patch v1) · `src/unkeygate_keygate.py` (2-patch) · `src/{analyze,fn_all,block_xref,bl_xref,global_xref,addr_xref,imports,methods,objc_* ,decrypt_emu,scan_keys,diff_keygate}.py` · `analysis/` (resolver emu + 3-track key-check + breakpoints-survivors).

IPA ~302 MB → Release asset only, not in tree. v1: `TMD.ipa` (release v1.0). v2: `kgvn_unkeygate_final2.ipa` (release v2.0).
