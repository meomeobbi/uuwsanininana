# BÁO CÁO PHÂN TÍCH CẤP CAO — Emulate resolver Utilityvhuh (Unicorn ARM64)

**Đối tượng:** `Utilityvhuh` trong IPA Liên Quân Mobile 1.64.1 (Unity 2022.3.5f1, IL2CPP, arm64), file `fw/Payload/kgvn.app/Frameworks/Utilityvhuh.framework/Utilityvhuh` (1.336.176 byte, SHA256 `b0622d60…75b15`, UUID `c7ec7054-30d6-3279-9427-1bc948e3bfa8`).
**Ngày phân tích:** 2026-12-08. **Phạm vi:** chỉ đọc tĩnh + emulate (không chạy app thật, không chạy binary gốc), không bypass/patch, không hướng dẫn vô hiệu hóa.
**Công cụ:** Unicorn 2.1.4 (cài mới bằng pip trong phiên này), Capstone 5.0.7, parser Mach-O `ida/macho.py`, disassembly `ida/full.txt` (272.186 dòng). Harness: `ida/emulate_57048.py`.

## 1. Kết luận — tóm tắt cho người quyết định

1. **Đã giải mã được tên hàm Keychain thật.** Utilityvhuh gọi Keychain qua `dlsym` với tên đã giải mã lúc chạy, và 3 tên đó là: **`SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete`**. Đây là bằng chứng trực tiếp đầu tiên, không còn là suy diễn.
2. **Đã đính chính danh tính resolver.** `0x57CB8` **không phải** một hàm — nó chỉ là một block dispatch bên trong hàm khác. Resolver thật là **`sub_599d8`** (dlsym), bộ giải mã chuỗi là **`sub_57048`** (trả `NSString*`), bộ giải mã buffer là **`sub_5a278`** (trả `char*`).
3. **Đã giải mã 44 chuỗi ẩn qua `sub_57048`** (tên class/selector ObjC, key lưu trữ, thông báo lỗi) và **danh sách đường dẫn jailbreak đầy đủ** qua `sub_5a278`.
4. **Host/port WebSocket vẫn chưa lấy được.** Host không đi qua một call site decrypt trực tiếp nào — nó được đưa vào `getaddrinfo` qua context của hàm connect đã flatten. Cần emulate tiếp hàm connect `0xFA9C4` với runtime ObjC đầy đủ.
5. **Không có "cổng nhập key" nào trong 25 framework.** Xem Phụ lục A.

## 2. Đính chính phương pháp — vì sao báo cáo trước gọi sai tên hàm

| Tên cũ (báo cáo trước) | Sự thật sau khi kiểm chứng bằng `LC_FUNCTION_STARTS` | Bằng chứng |
|---|---|---|
| func `0x57CB8` (dlsym resolver) | Không phải hàm. `0x57CB8` là một block `movk` nằm giữa hàm `0x57048` | `LC_FUNCTION_STARTS` (1.188 entry, parse ULEB128) trong vùng `0x56000–0x5c000` chỉ có `0x56f08, 0x57048, 0x599d8, 0x5a278`. Không có entry `0x57cb8` |
| — | Hàm chứa 2 điểm `dlsym` (`0x5a074`, `0x5a210`) là **`sub_599d8`**, bắt đầu `0x599d8`, dài tới `0x5a278` | Prologue `0x599d8: stp x24,x23…; mov x20,x1; mov x21,x0` — nhận `(ptr, len)` như mọi hàm decrypt khác |
| — | `sub_57048` là bộ giải mã chuỗi → `NSString*` | Prologue `0x57048: stp x28,x27…; sub sp,#0x470; mov x20,x1; mov x21,x0`; kết thúc bằng `[NSString stringWithUTF8String:buf]` tại `0x584dc` |

Hệ quả: mọi suy luận trước đây gắn với "func `0x57CB8`" phải đọc lại thành "hàm `0x599d8`, block `0x5a06c–0x5a230`". Nội dung suy luận (dlsym tên runtime, cache vào `[x22,#0x58]`) vẫn đúng, chỉ sai nhãn hàm.

## 3. Kiến trúc resolver — đã xác minh bằng emulate

```text
caller (ptr = chuỗi đã mã hóa trong __TEXT, len)
  └─ sub_57048(ptr, len)            ; decrypt → NSString*, dùng cho tên class/selector/key
  │    └─ sub_5a278(ptr, len)       ; decrypt → char* buffer (malloc)
  │         └─ [NSString stringWithUTF8String:buf]   ; msgSend tại 0x584dc
  └─ sub_599d8(ptr, len)            ; decrypt → dlsym(name) → con trỏ hàm, cache
       ├─ sub_5a278(ptr, len)       ; lấy tên hàm dạng C string
       ├─ dlsym(RTLD_DEFAULT=-2, name) tại 0x5a074 và 0x5a210
       │    x1 = [x22,#0x60] (tên đã giải mã), kết quả cache vào [x22,#0x58]
       └─ trả về con trỏ hàm (trong emulate: fake 0x7100001000)
```

**Harness emulate (`ida/emulate_57048.py`):** map 3 segment Mach-O theo `vmaddr` (`__TEXT` 0x0, `__DATA` 0x118000, `__LINKEDIT` 0x138000), stack tại `0x7000000000`, heap bump tại `0x7100000000`, LR = sentinel `0xFFFF0000`, giới hạn 2.000.000 lệnh. Hook `__stubs`: `dlsym` ghi lại tên + trả fake pointer; `stringWithUTF8String:` ghi lại buffer đã giải mã; `objc_retain / autoreleaseReturnValue / alloc / NSClassFromString` trả fake object; `malloc/free/memcpy/memset/strlen/strcmp` emulate thật; còn lại trả 0. Code nội bộ (kể cả các hàm flatten và thunk) chạy thật trong Unicorn.

**Kiểm chứng harness:** input đầu tiên `sub_57048(0x10afe8, 19)` cho ra đúng `"Service Unavailable"` (19 ký tự) — khớp độ dài và ngữ cảnh call site trong `viewDidLoad`. Harness chỉ được tin sau kiểm chứng này.

## 4. Kết quả 1 — Tên hàm Keychain thật (confirmed, emulate trực tiếp)

Chỉ có **3 call site trực tiếp** tới `sub_599d8` với `(ptr, len)` cụ thể trong toàn bộ binary; cả 3 đều đã emulate thành công, mỗi cái đúng 1 lần gọi `dlsym`:

| Call site | Input `(ptr, len)` | Tên đã giải mã (dlsym `x1`) | Ý nghĩa |
|---|---|---|---|
| `0x27e54` | `0x10b293`, 13 | **`SecItemDelete`** | Xóa item Keychain |
| `0x5d210` | `0x10b027`, 10 | **`SecItemAdd`** | Thêm item Keychain |
| `0x6aa88` | `0x10b18c`, 19 | **`SecItemCopyMatching`** | Đọc item Keychain |

Không tìm thấy `SecItemUpdate` trong các call site trực tiếp. Các call site còn lại của `sub_599d8` là thunk (`0x106e14`, `0x106e34`, `0x1078ec`, `0x1082c0`) — chúng chỉ forward `(x0, x1)` từ caller qua dispatch table, nên input của chúng không truy được tĩnh; `SecItemUpdate` (nếu có) chỉ có thể nằm ở đó. **Service/account/value Keychain vẫn unknown** — tên hàm đã biết, nhưng query dictionary được build ở hàm flatten `0x239c0–0x27b90` vẫn chưa emulate được.

## 5. Kết quả 2 — 44 chuỗi ẩn qua `sub_57048` (confirmed, emulate toàn bộ)

103 call site `BL sub_57048`, gom thành **44 cặp `(ptr, len)` duy nhất**, tất cả đã emulate thành công. Toàn bộ danh sách lưu tại `ida/decrypted_strings_57048.txt`. Nhóm theo vai trò:

**Thông báo / UI:** `"Service Unavailable"` (19), `"Please check your network and try again."` (40).
**Mạng (NSURLSession, trước đây tưởng là socket thô duy nhất):** `NSMutableURLRequest`, `requestWithURL:`, `setHTTPMethod:`, `NSURLSessionConfiguration`, `ephemeralSessionConfiguration`, `NSURLSession`, `sessionWithConfiguration:delegate:delegateQueue:`, `dataTaskWithRequest:completionHandler:`, `URLWithString:`, `setValue:forHTTPHeaderField:`, `application/json`, `Content-Type`, `setHTTPBody:`, `base64EncodedStringWithOptions:`.
**Định danh thiết bị:** `NSUserDefaults`, `standardUserDefaults`, `stringForKey:`, `setObject:forKey:`, `doubleForKey:`, `setDouble:forKey:`, `synchronize`, `currentDevice`, `identifierForVendor`, `UUIDString`, `com.apple.ui.deviceIdentifier`, `com.apple.devicecheck.cache`, `device.analytics.identifier`.
**UI / hệ thống:** `initWithFrame:`, `setWindowLevel:`, `makeKeyAndVisible`, `setHidden:`, `sharedApplication`, `connectedScenes`, `activationState`, `initWithWindowScene:`, `preferredLanguages`, `firstObject`.
**Dữ liệu:** `NSJSONSerialization`, `JSONObjectWithData:options:error:`, `dataWithJSONObject:options:error:`, `dataUsingEncoding:`, `initWithBase64EncodedString:options:`.

Hệ quả: Utilityvhuh không chỉ dùng socket thô cho WebSocket — nó còn dùng `NSURLSession` (ephemeral) cho HTTP, và lưu định danh thiết bị qua `NSUserDefaults` + `identifierForVendor` + DeviceCheck cache. Đây là phát hiện mới so với báo cáo IDA trước (báo cáo trước khẳng định "không có NSURLSession nào trong import" — đúng ở mức import trực tiếp, nhưng sai ở mức runtime: tên class/selector được giải mã rồi gọi qua `NSClassFromString` / `objc_msgSend`, nên không hiện trong symtab).

## 6. Kết quả 3 — Danh sách jailbreak đầy đủ (confirmed, emulate `sub_5a278`)

`sub_5a278(0x10b2e7, 300)` trả về buffer chứa các đường dẫn nối bằng `\0`:

```text
/Applications/Cydia.app
/Applications/Sileo.app
/usr/sbin/sshd
/usr/bin/ssh
/bin/bash
/etc/apt
/private/var/lib/apt/
/Library/MobileSubstrate/MobileSubstrate.dylib
/var/jb/
/var/jb/usr/bin/sh
/.installed_dopamine
/var/Liy/
/usr/lib/TweakInject/
/usr/lib/substrate
/usr/lib/libhooker.dylib
/var/binpac
```

`sub_5a278(0x10b416, 20)` → `"/private/jb_test_xkq"` (file test jailbreak). Đây là danh sách kiểm tra jailbreak bằng `stat`/`fopen`, khớp với import `stat`/`fopen` và chuỗi `/usr/bin/ssh` đã biết.

## 7. Kết quả 4 — Host/port WebSocket: vẫn unknown, và đã biết vì sao

Đã thử truy vết host qua `getaddrinfo` tại `0xfd390` (trong hàm connect `0xFA9C4`): tham số node nằm trong field context `[x23,#0x668]`, không phải một call site decrypt trực tiếp nào, và được điền qua dispatch table của hàm đã flatten. Không có cặp `(ptr, len)` nào trong 103 call site của `sub_57048` giải mã ra hostname/IP — đã kiểm chứng toàn bộ 44 chuỗi, không có chuỗi nào là host. **Kết luận: host chỉ xuất hiện sau khi emulate toàn bộ hàm connect `0xFA9C4` (kèm runtime ObjC đầy đủ), không lấy được bằng emulate từng hàm decrypt riêng lẻ.** Đây là giới hạn đã xác minh, không phải do chưa thử.

## 8. Confirmed / Inferred / Unknown (sau emulate)

**Confirmed:**
- `SecItemAdd` / `SecItemCopyMatching` / `SecItemDelete` là 3 tên hàm Keychain thật, qua `dlsym(RTLD_DEFAULT, name)` tại `0x5a074`/`0x5a210` trong `sub_599d8`.
- `sub_57048` = decrypt → `NSString*`; `sub_599d8` = decrypt → `dlsym`; `sub_5a278` = decrypt → `char*`. `0x57CB8` không phải hàm.
- 44 chuỗi ẩn (mục 5) và danh sách jailbreak (mục 6) — emulate trực tiếp, có log.
- Utilityvhuh dùng cả `NSURLSession` (ephemeral) lẫn socket thô; lưu định danh qua `NSUserDefaults` / `identifierForVendor` / DeviceCheck.

**Inferred:**
- Keychain được dùng để lưu/đọc/xóa một giá trị định danh hoặc token nào đó (3 thao tác Add/CopyMatching/Delete đã đủ bộ CRUD trừ Update) — service/account/value vẫn chưa biết nên chưa khẳng định được đó là gì.
- Host WebSocket được build lúc chạy từ config/mạng, không hardcode dạng decrypt trực tiếp.

**Unknown:**
- Host/port WebSocket, service/account/value Keychain, nội dung dialog `_bTitle`/`_bMsg`, `_x` làm gì sau khi bấm OK, khóa/thuật toán `CCCrypt`/`CCHmac` cụ thể.
- Có hay không `SecItemUpdate` qua các thunk của `sub_599d8`.
- Block nào tiêu thụ kết quả validate handshake `[x19+0x574]` ở `0x9EE44`.

## 9. Bước tiếp theo

1. Emulate hàm connect `0xFA9C4` (hook `getaddrinfo`/`connect` để ghi lại node/service) — bước duy nhất còn lại để lấy host/port.
2. Emulate hàm build query Keychain `0x239c0–0x27b90` để lấy service/account.
3. Decompile Ghidra/IDA thật của `sub_599d8` để đối chiếu 1 hàm với emulate này trước khi tin toàn bộ.

## Phụ lục A — "Cổng nhập key để active" rải trong framework: kết quả kiểm tra

Đã quét toàn bộ 25 framework (`strings -n 6` + metadata `global-metadata.dat`):
- **Trong 25 framework: 0 hit** cho mẫu `enter/input key`, `license key`, `activation code`, `serial key`, `product key`, `redeem code`. Không có ô nhập key nào trong Utilityvhuh — dialog của nó chỉ có title/message + 1 nút `OK`, không có `UITextField` (`grep UITextField/textField/becomeFirstResponder` trong `ida/full.txt` và `ida/objc.txt` = 0).
- **Trong game (metadata, không phải framework): có hệ CDKey riêng** — `Settings_OpenCDKey`, `COM_MAX_CDKEY_STRING_LEN`, `COM_MAX_USE_CDKEY_NUM`, `COM_CDKEY_EXT_INFO_TYPE_*`, `COM_GAME_EVENT_TYPE_CDKEY_GEN/EXCHANGE/GET_INFO/DEL`, `RES_CDKEY_BUSINESS_TYPE_*`, `Migrate_InputCodeBtn`, `Migrate_InputCodeConfirm`, `GetInputCodePage`. Đây là **cổng nhập gift-code / CDKey của game** (đổi code nhận quà), không phải cổng nhập license key để active app, và không nằm trong framework nào.
- **Không có `LicenseKey`, `EnterCode`, `ActiveCode`, `GiftCode`, `ExchangeCode` nào** trong metadata. `ProductKey` chỉ có 2 hit, đều là `GetNameChangeCardShopProductKey` (key của vật phẩm đổi tên trong shop).
- Kết luận: "cổng nhập key để active" như mô tả **không tồn tại dưới dạng đó** trong IPA này. Cái gần nhất là 3 hệ đã phân tích ở báo cáo key-gate: game License (`CLicenseInfo::CheckGetLicense`, server cấp), ACE license (truyền qua wrapper), và CDKey đổi quà của game.

## Phụ lục B — File và lệnh tái hiện

- Báo cáo này: `~/workspace/ipa-analysis/EMULATE-RESOLVER-EXPERT-REPORT.md`
- Harness: `~/workspace/ipa-analysis/ida/emulate_57048.py` (Unicorn 2.1.4)
- Danh sách 44 chuỗi: `~/workspace/ipa-analysis/ida/decrypted_strings_57048.txt`
- Lệnh: `pip3 install unicorn --break-system-packages` ; `python3 ida/emulate_57048.py 0x10b293 13 2000000 0x599d8` → `SecItemDelete` ; `python3 ida/emulate_57048.py 0x10b027 10 2000000 0x599d8` → `SecItemAdd` ; `python3 ida/emulate_57048.py 0x10b18c 19 2000000 0x599d8` → `SecItemCopyMatching` ; `python3 ida/emulate_57048.py 0x10b2e7 300 2000000 0x5a278` → danh sách jailbreak.
- Không chạy binary gốc, không chạy app thật; không bypass/patch.
