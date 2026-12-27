---
title: "Chứng mất trí nhớ của TBB — Writeup"
date: 2026-05-01T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics", "Windows Forensics", "DPAPI"]
description: "Writeup thử thách Windows Forensics Chứng mất trí nhớ của TBB — trích xuất NTLM hash từ SAM/SYSTEM, crack bằng Hashcat và giải mã mật khẩu Chrome offline (DPAPI & App-Bound Encryption) bằng ChromePass."
---

## Đề bài & Khảo sát ảnh đĩa `disk3.ad1`

![Đề bài Chứng mất trí nhớ của TBB](images/001-BkV8T4zCZe.webp)

Link tải file thử thách: [disk3.ad1 (SharePoint)](https://51ypsj-my.sharepoint.com/:u:/g/personal/thong_51ypsj_onmicrosoft_com/IQB_6W9ytDFCQIAWcnpdEwMrAfqiDgGZfEDozvEju6W17o4?e=HTvVu6)

Challenge cung cấp một ảnh đĩa logic định dạng `disk3.ad1`. Mở bằng **FTK Imager**, ta thấy bên trong gồm đúng 3 thư mục gốc rất đặc trưng của Windows Forensics: `ProgramData`, `Users` và `Windows`.

![Cấu trúc thư mục bên trong disk3.ad1 trên FTK Imager](images/002-Bkpz0EzCWg.webp)

---

## Bước 1: Trích xuất & bẻ khóa mật khẩu user `thong` (SAM / SYSTEM)

Đọc mô tả đề bài có nhắc đến mật khẩu tài khoản Windows (4 ký tự), nên hướng đầu tiên là kiểm tra bộ Registry Hive **`SAM`** và **`SYSTEM`** nằm tại `Windows\System32\config` bằng **Registry Explorer**.

![Kiểm tra tài khoản thong trong Registry Explorer](images/003-BkxszrzCbl.webp)

Trong `SAM` thấy có tài khoản người dùng **`thong`**, tuy nhiên Windows không lưu mật khẩu dạng plaintext mà lưu dưới dạng **NTLM hash** được mã hóa bởi BootKey nằm trong hive `SYSTEM`.

Ta trích xuất `SAM` và `SYSTEM` ra ngoài, dùng **`impacket-secretsdump`** để dump NTLM hash của user `thong`:

```bash
impacket-secretsdump -sam SAM -system SYSTEM LOCAL
```

Thu được NTLM hash `71dfb8e57775624c5ba45e69457fc43c`. Vì đề gợi ý mật khẩu chỉ gồm 4 ký tự, ta dùng **Hashcat** chế độ `-m 1000` (NTLM) kết hợp mask attack `-a 3 ?a?a?a?a`:

```text
┌──(katori㉿10)-[/media/sf_kcsc]
└─$ hashcat -m 1000 hash.txt -a 3 ?a?a?a?a
hashcat (v7.1.2) starting
...
71dfb8e57775624c5ba45e69457fc43c:KCSC

Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 1000 (NTLM)
Hash.Target......: 71dfb8e57775624c5ba45e69457fc43c
Guess.Mask.......: ?a?a?a?a [4]
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
```

Mật khẩu đăng nhập Windows của user `thong` chính là **`KCSC`**.

---

## Bước 2: Giải mã mật khẩu trình duyệt Chrome offline bằng ChromePass

Sau khi đã có mật khẩu Windows của user `thong`, bước tiếp theo là khôi phục dữ liệu đăng nhập đã lưu trên trình duyệt Chrome. Mình sử dụng công cụ **[ChromePass (NirSoft)](https://www.nirsoft.net/utils/chromepass.html)** ở chế độ đọc từ ổ đĩa/hồ sơ ngoại tuyến (*Load the passwords from another Windows user or external drive*).

![Trang tải công cụ ChromePass của NirSoft](images/004-SyBfSHMRZg.webp)

![Giao diện ChromePass sau khi tải](images/005-r1EcUHfRbl.webp)

### Ý nghĩa và vị trí từng tệp / thư mục cần trích xuất từ `disk3.ad1`

Vì Chrome hiện đại (từ Chrome 80+ dùng **DPAPI + AES-256-GCM**, và từ Chrome 127+ bổ sung thêm **App-Bound Encryption — ABE**) không còn giải mã được chỉ với mỗi file `Login Data`, nên khi giải mã offline ta phải trích xuất đầy đủ các thành phần mật mã tương ứng từ ảnh đĩa `disk3.ad1` vào máy (trong ảnh dưới mình xuất ra thư mục `A:\kcsc\`).

Chuỗi phụ thuộc giải mã hoạt động theo luồng sau:

```text
SAM + SYSTEM (Windows\System32\config)
   └──► impacket-secretsdump + Hashcat ──► Mật khẩu Windows: "KCSC"
                                               │
   ┌───────────────────────────────────────────┘
   ▼
1. DPAPI User Master Key   (Users\thong\AppData\Roaming\Microsoft\Protect\) ◄── mở bằng mật khẩu "KCSC"
2. DPAPI System Master Key (Windows\System32\Microsoft\Protect\)            ◄── mở bằng LSA Secret (SYSTEM + SECURITY)
3. CNG System Keys         (ProgramData\Microsoft\Crypto\SystemKeys\)       ◄── giải mã lớp App-Bound Encryption v3
   │
   ▼  (Mở khóa AES được bọc trong tệp Local State)
Local State (...\Chrome\User Data\Local State) ──► Khóa AES-256-GCM gốc
   │
   ▼  (Giải mã cột password_value trong SQLite)
Login Data  (...\Chrome\User Data\Default\Login Data) ──► Mật khẩu plaintext đã lưu
```

Chi tiết vai trò từng ô cấu hình điền vào **ChromePass**:

| Trường cấu hình trong ChromePass | Đường dẫn gốc trong `disk3.ad1` | Ý nghĩa & vai trò trong quá trình giải mã |
| :--- | :--- | :--- |
| **Windows User Profile Path** | `Users\thong` | Thư mục hồ sơ của người dùng `thong`, dùng để định vị dữ liệu `AppData` và ánh xạ đúng tài khoản cần giải mã. |
| **Windows Login Password** | *(đã crack: `KCSC`)* | Mật khẩu đăng nhập Windows của user `thong`. Windows dùng mật khẩu này để dẫn xuất khóa mở **DPAPI User Master Key**; thiếu mật khẩu này sẽ không thể giải mã offline. |
| **Windows Protect folder** | `Users\thong\AppData\Roaming\Microsoft\Protect` | Bên trong có thư mục mang tên **SID** của user (`S-1-5-21-...`), chứa các file **DPAPI User Master Key** được bọc bằng mật khẩu người dùng — dùng để giải mã khóa trình duyệt cấp User. |
| **System Protect Folder** | `Windows\System32\Microsoft\Protect` | Chứa các **DPAPI System Master Key** ở quyền `SYSTEM`. Bắt buộc phải có đối với Chrome phiên bản mới dùng **App-Bound Encryption (ABE)** vì khóa mã hóa được bọc thêm lớp bảo vệ bởi dịch vụ hệ thống (`GoogleChromeElevationService`). |
| **Registry Hives Folder (`SYSTEM` & `SECURITY`)** | `Windows\System32\config` | Nơi chứa các Registry Hive cốt lõi: ngoài `SAM` + `SYSTEM` dùng để dump NTLM hash ở Bước 1, cặp `SYSTEM` + `SECURITY` còn lưu **LSA Secret `DPAPI_SYSTEM`** để mở khóa các System Master Key ở mục trên. |
| **CNG System Keys Folder** | `ProgramData\Microsoft\Crypto\SystemKeys` | Chứa khóa hệ thống thuộc **Cryptography API: Next Generation (CNG)**. Cần thiết cho **App-Bound Encryption v3** — đây cũng chính là lý do trong `disk3.ad1` tác giả giữ lại thư mục `ProgramData`. |
| **Chrome User Data (`Default`)** | `Users\thong\AppData\Local\Google\Chrome\User Data\Default` | Chứa cơ sở dữ liệu SQLite **`Login Data`**, nơi lưu bảng `logins` gồm URL trang web, tên đăng nhập (`username_value`) và mật khẩu đã mã hóa AES-256-GCM (`password_value`). |
| **`Local State` File** | `Users\thong\AppData\Local\Google\Chrome\User Data\Local State` | Tệp JSON cấu hình tổng của Chrome, lưu trường `os_crypt.encrypted_key` (DPAPI chuẩn từ Chrome 80+) và `os_crypt.app_bound_encrypted_key` (ABE) — chính là khóa AES sau khi đã được bọc bằng các lớp bảo vệ kể trên. |

Sau khi điền chính xác toàn bộ các đường dẫn đã trích xuất từ `disk3.ad1` vào ChromePass:

![Điền đầy đủ các đường dẫn DPAPI, Registry Hive, CNG và Chrome User Data vào ChromePass](images/006-rkT2IHfCWg.webp)

Nhấn **OK**, ChromePass tự động thực hiện toàn bộ chuỗi giải mã và khôi phục thành công dữ liệu mật khẩu đã lưu trên trình duyệt:

![Kết quả giải mã mật khẩu trình duyệt trên ChromePass](images/007-ryjLvrGC-x.webp)

---

## Bước 3: Kiểm tra kết quả & Flag

Ban đầu mình tưởng đây là tài khoản đăng nhập một trang mạng xã hội nên nhập thử không đúng. Đọc kỹ lại phần gợi ý của đề bài:

![Đối chiếu lại format flag từ gợi ý đề bài](images/008-rkvcvrM0Wg.webp)

Ghép lại theo đúng format `KCSC{DOCLAP_TUDO_HANHPHUC}` và nộp thử:

![Xác nhận đúng Flag](images/009-BkXTvrzRZe.webp)

```text
KCSC{DOCLAP_TUDO_HANHPHUC}
```
