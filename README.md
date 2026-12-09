# kgvn-unkeygate

Unkeygate patch cho `Utilityvhuh.framework` (key-check injection) trong IPA Liên Quân Mobile 1.64.1 (`com.tumadam.aovx`, `kgvn.app`).

Mục tiêu: gỡ màn hình key-check, giữ nguyên mọi chức năng khác của framework (WebSocket, Keychain, crypto, analytics, NSURLSession...). Framework vẫn được nạp bình thường — không xoá file, không phá dyld.

## Cơ chế

`Utilityvhuh` (Mach-O arm64, `__TEXT` vmaddr 0x0) chứa đúng 1 class ObjC tự định nghĩa:

- `_CAIyUMiJcwTqKjOmkK` @ `0x118F70` — methods: `viewDidLoad` (`0xC70`), `_x` (`0x6BB0`, nút OK), `bTitle`/`setBTitle:` (`0x7920`/`0x7C24`), `bMsg`/`setBMsg:` (`0x8478`/`0x8D14`), `.cxx_destruct` (`0x929C`)

Luồng hiện màn hình nằm trong hàm presenter `0x842E4`–`0x89BEC` (obfuscate dạng VM dispatcher, ~18 call site):

1. alloc/init `_CAIyUMiJcwTqKjOmkK` qua classref `0x118F28` (2 site: `0x87B44`, `0x887A8`)
2. set title/msg qua `setBTitle:` / `setBMsg:`
3. `[window setRootViewController:vc]` — call site duy nhất nạp selector `setRootViewController:` (selref `0x118E00`), lệnh gọi `bl _objc_msgSend` tại **`0x86604`**

## Patch (3 vị trí, tổng 12 byte trong `Utilityvhuh`)

| Offset | Gốc | Đã vá | Ý nghĩa |
|---|---|---|---|
| `0x9EF8C` | `cset w20, eq` | `mov w20, #1` | Ép kết quả handshake = pass |
| `0x9EFA8` | `cset w8, eq` | `mov w8, #1` | Ép length check = pass (đã decode == 0x20) |
| `0x86604` | `bl _objc_msgSend` (setRootViewController:) | `nop` | VC không bao giờ thành root → màn hình key-check không hiện |

Verify: diff vs IPA gốc đúng 12 byte, chỉ trong `Utilityvhuh`; đủ 415 file; `Utilityvhuh.framework` còn nguyên. Chữ ký gốc mất hiệu lực sau khi vá — **phải ký lại** (ESign/HandyGW InHouse, hạn 2027-01-19) trước khi cài/sideload.

## Build

Yêu cầu: Python 3 + capstone.

```powershell
python3 src\unkeygate_final.py
# → E:\kgvn_unkeygate_final.ipa
```

Script extract IPA gốc (`E:\212d8cc0-4a23-45c2-b928-c09ebd0d04c4.ipa`), assert từng byte gốc trước khi vá, build lại IPA.

## Cấu trúc repo

- `src/unkeygate_final.py` — build script cuối (3 patch)
- `src/unkeygate_keygate.py` — build trước đó (chỉ handshake, chưa gỡ màn hình)
- `src/analyze.py`, `fn_all.py`, `fn.py` — disassembler theo `LC_FUNCTION_STARTS`
- `src/block_xref.py` — xref selref/classref theo VM block (reset reg-state tại branch, tránh dương tính giả)
- `src/bl_xref.py`, `global_xref.py`, `imports.py` — xref BL/global + resolve stub qua indirect symbols
- `src/methods.py`, `objc_classes.py`, `objc_dump.py` — dump ObjC class/method
- `src/decrypt_emu.py` — thử emulate string-decryptor bằng Unicorn (chưa dùng tới)
- `src/scan_keys.py` — quét chuỗi key/license trong frameworks
- `analysis/` — báo cáo phân tích từ expert report (resolver/decryptor + keycheck 3-track)

## IPA đã build

File IPA (~302 MB) vượt giới hạn 100 MB/file của git trên GitHub nên nằm ở **Release asset** (`kgvn_unkeygate_final.ipa`), không nằm trong tree. Ký lại bằng cert của bạn trước khi dùng.
