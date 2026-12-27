---
title: "Windows Forensics — NTFS, Registry, Execution, EVTX & Persistence"
date: 2026-02-25T20:00:00+07:00
categories: ["KMA Projects"]
tags: ["Windows Forensics", "Digital Forensics", "Blue Team", "DFIR", "SOC"]
description: "Hệ thống hóa toàn bộ các Artifact trọng yếu trong Windows Forensics: NTFS (MFT, $UsnJrnl, ADS, MACB), Registry Hives, Prefetch/ShimCache/Amcache/SRUM, LNK/JumpLists/Shellbags/UserAssist, Event Logs, Persistence và Browser Forensics."
---

## 1. Hệ thống tệp NTFS (File System)

### 1.1. Kiến trúc NTFS & Master File Table (MFT)
**NTFS (New Technology File System)** là hệ thống tệp mặc định của Windows, nổi bật với hiệu năng cao, phân quyền chi tiết và khả năng tự phục hồi lỗi. Khi một phân vùng được định dạng NTFS, phần đầu tiên là **Partition Boot Sector** (bắt đầu từ sector `0`, dài tối đa 16 sector), theo sau là cấu trúc quản lý trung tâm — **Master File Table (`$MFT`)**.

![Tổng quan kiến trúc hệ thống tệp NTFS](images/01-win.webp)

![Bố cục một phân vùng đĩa NTFS](images/02-win.webp)

Mọi tệp và thư mục trên phân vùng NTFS đều được đại diện bởi ít nhất một bản ghi (record) trong `$MFT`:
- **16 bản ghi đầu tiên (`0 – 15`)** dành riêng cho các tệp siêu dữ liệu hệ thống (bản ghi `0` mô tả chính `$MFT`, bản ghi `1` là `$MFTMirr` dùng sao lưu phần đầu MFT để phục hồi khi sự cố).
- **Từ bản ghi thứ `17` trở đi** lưu thông tin chi tiết của từng tệp và thư mục người dùng (kèm tên tệp, kích thước, mốc thời gian và vị trí cụm dữ liệu — hoặc chứa thẳng nội dung tệp nhỏ gọi là *Resident File*).

### 1.2. NTFS Journaling (`$LogFile` & `$UsnJrnl`)
NTFS tích hợp sẵn hai cơ chế ghi nhật ký giúp điều tra viên "tua ngược thời gian" xem lịch sử tác động lên tệp:

- **`$LogFile` (Lưới an toàn hệ thống)**: Ghi lại mọi thay đổi ở mức thấp (low-level transactions) nhằm khôi phục tính nhất quán của hệ thống tệp nếu máy bị mất điện hoặc crash đột ngột.
- **`$UsnJrnl` (USN Journal — Camera giám sát hoạt động)**: Ghi lại toàn bộ sự kiện ở mức tệp/thư mục như *tạo mới, chỉnh sửa, đổi tên, xóa*. Đặc biệt khi được lưu trong **Volume Shadow Copies (VSS)**, `$UsnJrnl` giúp dựng lại dấu vết hoạt động từ nhiều tuần hoặc nhiều tháng trước.

### 1.3. Alternate Data Streams (ADS)
**ADS** là một tính năng của NTFS cho phép gắn thêm **luồng dữ liệu phụ có tên** vào sau một tệp bình thường (luồng hiển thị mặc định là `$DATA`). Hãy hình dung tệp gốc như một chiếc cặp, còn ADS là những ngăn bí mật bên trong — Windows dùng ADS để gắn metadata (như `Zone.Identifier` đánh dấu file tải từ Internet), nhưng kẻ tấn công thường lạm dụng để giấu payload hoặc script độc hại.

**Ví dụ thực hành tạo, liệt kê và trích xuất ADS trên CMD:**

```cmd
:: 1. Tạo tệp văn bản bình thường
echo Diwali wishes > C:\Lab\Diwali.txt

:: 2. Giấu tệp ảnh vào luồng phụ (ADS) có tên "Diya" gắn sau Diwali.txt
copy /b "C:\Lab\images\diya.jpg" "C:\Lab\Diwali.txt:Diya"

:: 3. Liệt kê toàn bộ các luồng ẩn ADS trong thư mục
dir /R C:\Lab

:: 4. Trích xuất dữ liệu từ ADS ra lại tệp ảnh bình thường
copy /b "C:\Lab\Diwali.txt:Diya" "C:\Temp\Diya_extracted.jpg"
```

![Tạo và kiểm tra Alternate Data Stream bằng dir /R trên CMD](images/03-win.webp)

![Kết quả phát hiện luồng ẩn gắn kèm tệp gốc](images/04-win.webp)

![Trích xuất dữ liệu từ ADS thành công](images/05-win.webp)

**Cách phát hiện nhanh trong điều tra (DFIR / SOC)**:
- Dùng lệnh tích hợp `dir /R` trên CMD hoặc PowerShell:
  ```powershell
  Get-ChildItem C:\Lab -Recurse | Get-Item -Stream * | Where-Object { $_.Stream -ne ':$DATA' }
  ```
- Dùng **Sysinternals `streams.exe`** (`streams -s C:\Lab`) hoặc **AlternateStreamView (NirSoft)** để quét giao diện trực quan.

### 1.4. Timestamps (MACB) & Quy tắc Time Rules
Mỗi tệp trong NTFS lưu bộ 4 mốc thời gian **MACB** ở cả hai thuộc tính `$STANDARD_INFORMATION` (thường hiển thị trong Explorer, dễ bị giả mạo bằng kỹ thuật *Timestomping*) và `$FILE_NAME` (chỉ do nhân Windows cập nhật):

- **Modified (`M`)**: Thời điểm nội dung tệp bị chỉnh sửa lần cuối.
- **Accessed (`A`)**: Thời điểm tệp được mở hoặc đọc lần cuối.
- **Changed (`C`)**: Thời điểm metadata (bản ghi MFT) của tệp thay đổi lần cuối.
- **Birth (`B`)**: Thời điểm tệp được tạo ra trên phân vùng đó.

![Bảng quy tắc thay đổi MACB trong thuộc tính $STANDARD_INFORMATION](images/06-win.webp)

![Bảng quy tắc thay đổi MACB trong thuộc tính $FILE_NAME](images/07-win.webp)

**Nguyên lý cốt lõi dễ nhớ về Copy và Move trên Windows**:
- **Copy**: Luôn tạo ra **một tệp hoàn toàn mới** → mốc `Birth` cập nhật theo thời điểm copy, còn `Modified` giữ nguyên của tệp gốc.
- **Move cùng phân vùng (Same Volume)**: Chỉ thay đổi con trỏ đường dẫn → giữ nguyên `Modified` và `Birth`, cập nhật `Changed`.
- **Move khác phân vùng (Different Volume)**: Về bản chất là **Copy + Delete** → hành xử giống thao tác Copy ở phân vùng đích.

![Minh họa trực quan quy tắc Copy và Move trên NTFS](images/08-win.webp)

**Công cụ thực chiến**: Dùng **`MFTECmd.exe`** (Eric Zimmerman) trích `$MFT` ra CSV, sau đó mở bằng **`Timeline Explorer`** để đối chiếu chênh lệch giữa `$STANDARD_INFORMATION` và `$FILE_NAME` nhằm phát hiện hành vi sửa thời gian (*Timestomping*).

---

## 2. System Hives & Windows Registry

Một **Registry Hive** là nhóm logic gồm các khóa (keys), khóa phụ (subkeys) và giá trị lưu trên đĩa, được nạp vào bộ nhớ khi hệ thống khởi động hoặc khi người dùng đăng nhập.

![Cấu trúc phân nhánh các Registry Hive trên Windows](images/09-win.webp)

| Hive | Vị trí & Tệp lưu trữ | Thông tin điều tra cốt lõi |
| :--- | :--- | :--- |
| **SAM** | `C:\Windows\System32\config\SAM` | Danh sách tài khoản cục bộ, nhóm quyền, NTLM hash (cần kết hợp `SYSTEM` để lấy BootKey). |
| **SYSTEM** | `C:\Windows\System32\config\SYSTEM` | Hostname, múi giờ (Timezone), cấu hình dịch vụ, driver, lịch sử thiết bị USB (`USBSTOR`). |
| **SOFTWARE** | `C:\Windows\System32\config\SOFTWARE` | Phiên bản OS, phần mềm đã cài đặt, danh sách mạng đã kết nối (*NetworkList*), khóa Persistence `Run`. |
| **NTUSER.DAT** | `C:\Users\<Username>\NTUSER.DAT` | Hoạt động riêng từng user: `UserAssist`, `RecentDocs`, `RunMRU`, `TypedPaths`, khóa `Run` cấp user. |
| **USRCLASS.DAT** | `C:\Users\<Username>\AppData\Local\Microsoft\Windows\UsrClass.dat` | Liên kết ứng dụng (File Associations), cấu hình COM và dữ liệu **Shellbags** duyệt thư mục. |

### Thu thập nhanh thông tin hệ thống (`systeminfo`)
Khi xử lý sự cố trực tiếp (Live Response), lệnh `systeminfo` giúp nắm nhanh **Hostname**, **OS Version / Build**, **System Boot Time**, **Timezone**, các bản vá **Hotfix (KB)** và danh sách card mạng:

```cmd
systeminfo
:: Hoặc xuất ra định dạng CSV để lưu bằng chứng
systeminfo /fo CSV > systeminfo.csv
```

![Kết quả thực thi lệnh systeminfo trên Windows](images/10-win.webp)

**Công cụ phân tích Registry offline**: Sử dụng **[Registry Explorer](https://ericzimmerman.github.io/)** của Eric Zimmerman (tự động ghép transaction logs `.LOG1/.LOG2` và có sẵn bộ Bookmark cho các khóa DFIR quan trọng).

---

## 3. Dấu vết thực thi chương trình (Evidence of Execution)

Khi cần trả lời câu hỏi *"Mã độc hoặc công cụ tấn công có thực sự được chạy trên máy nạn nhân hay không, chạy lúc nào và bao nhiêu lần?"*, ta kiểm tra bộ 4 Artifact sau:

### 3.1. Prefetch (`C:\Windows\Prefetch`)
Windows tự động tạo tệp `.pf` mỗi khi một ứng dụng được chạy để tăng tốc lần mở tiếp theo. Tên tệp có dạng `<TÊN_FILE_THỰC_THI>-<MÃ_HASH_ĐƯỜNG_DẪN>.pf`.

![Thư mục C:\Windows\Prefetch chứa các tệp .pf](images/11-win.webp)

![Cấu trúc dữ liệu phân giải từ tệp Prefetch](images/12-win.webp)

- **Thông tin thu được (Windows 10/11)**:
  - Tên tệp thực thi (binary name) và kích thước tệp.
  - **Tổng số lần chạy (Run Count)**.
  - **8 mốc thời gian thực thi gần nhất** (và thời điểm tạo file `.pf` chính là **lần đầu tiên** tệp chạy).
  - Danh sách các DLL / tệp tin mà chương trình đã tải trong 10 giây đầu.
- **Kinh nghiệm săn tìm (Threat Hunting)**: Chú ý các tệp có số lần chạy rất thấp (`1–2` lần), tên ngẫu nhiên, hoặc các công cụ quản trị hay bị lạm dụng như `psexec.exe`, `sc.exe`, `bitsadmin.exe`, `xcopy.exe`, `certutil.exe`.
- **Công cụ phân tích**: `PECmd.exe -d C:\Windows\Prefetch --csv C:\Output` hoặc artifact `Windows.Forensics.Prefetch` / `Windows.Timeline.Prefetch` trên **Velociraptor**.

![Kết quả trích xuất dòng thời gian Prefetch bằng Velociraptor](images/13-win.webp)

### 3.2. Shim Cache (`AppCompatCache`)
- **Vị trí**: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache`
- **Giá trị điều tra**: Lưu tên tệp, đường dẫn đầy đủ, kích thước và **Last Modified Time** (lấy từ `$STANDARD_INFORMATION`). Dù Shim Cache chứng minh tệp *từng tồn tại* trên hệ thống (không phải lúc nào cũng đảm bảo 100% đã chạy), nó vẫn cực kỳ giá trị để truy vết ngay cả khi tệp đã bị xóa.
- **Công cụ**: `AppCompatCacheParser.exe` hoặc `Windows.Registry.AppCompatCache` (Velociraptor).

### 3.3. Amcache (`C:\Windows\AppCompat\Programs\Amcache.hve`)
- **Giá trị điều tra**: Ghi nhận lần đầu chương trình xuất hiện/thực thi (kể cả chạy từ **USB / ổ cứng ngoài**) kèm **SHA-1 hash** của file thực thi — cực kỳ hữu ích để đem tra cứu trực tiếp trên **VirusTotal**.
- **Lưu ý kỹ thuật**: File `Amcache.hve` thường bị hệ thống khóa khi máy đang chạy, do đó các công cụ như Velociraptor (`Windows.System.Amcache`) hoặc `AmcacheParser.exe` cần đọc ở mức raw NTFS.

### 3.4. SRUM — System Resource Usage Monitor (`SRUDB.dat`)
- **Vị trí**: `%windir%\System32\sru\SRUDB.dat` (cơ sở dữ liệu định dạng ESE).
- **Giá trị điều tra**: Lưu thống kê mức tiêu thụ tài nguyên trong 30–60 ngày qua (cung cấp dữ liệu cho tab *App History* của Task Manager), phân loại theo GUID bảng:
  - `{D10CA2FE-...}`: Thống kê CPU và tài nguyên theo từng tiến trình/user.
  - `{DD6636C4-...}`: **Thống kê lưu lượng mạng (Bytes Sent / Received)** theo từng ứng dụng — cực mạnh để phát hiện công cụ nào vừa tuồn lượng lớn dữ liệu ra ngoài (Exfiltration).

![Cấu trúc lưu trữ dữ liệu trong SRUM (SRUDB.dat)](images/14-win.webp)

![Phân tích lưu lượng mạng và tài nguyên ứng dụng từ SRUM](images/15-win.webp)

---

## 4. Dấu vết hoạt động người dùng (User Activity)

### 4.1. LNK Files (Shortcut trong `Recent`)
- **Vị trí**: `C:\Users\%USERNAME%\AppData\Roaming\Microsoft\Windows\Recent`
- Mỗi khi người dùng mở một tệp qua Explorer, Windows tạo tệp `.lnk` tương ứng. Kể cả khi tệp gốc bị xóa (hoặc nằm trên USB đã rút ra), tệp `.lnk` vẫn tồn tại và lưu lại **đường dẫn tuyệt đối gốc**, **Volume Serial Number**, **mốc thời gian MACB của tệp đích** và **địa chỉ MAC máy nguồn**.

![Windows Explorer mặc định ẩn đuôi .lnk trong thư mục Recent](images/16-win.webp)

![Kiểm tra danh sách file .lnk đầy đủ thông qua Command Line](images/17-win.webp)

Sử dụng **`LECmd.exe`** (Eric Zimmerman) để phân giải siêu dữ liệu bên trong file `.lnk`:
```cmd
LECmd.exe -f "C:\Users\Admin\AppData\Roaming\Microsoft\Windows\Recent\users.lnk"
```

![Chạy công cụ LECmd phân giải tệp users.lnk](images/18-win.webp)

![Kết quả LECmd hiển thị rõ đường dẫn gốc C:\temp\users.txt và mốc thời gian](images/19-win.webp)

### 4.2. Jump Lists (`AutomaticDestinations` & `CustomDestinations`)
Jump Lists lưu danh sách tệp tin vừa mở hoặc được ghim (pin) gắn với từng ứng dụng cụ thể (định danh qua mã **AppID**, kết thúc bằng `.automaticDestinations-ms` hoặc `.customDestinations-ms` nằm bên trong thư mục `Recent`).

![Danh sách tệp gần đây (AutomaticDestinations) khi chuột phải ứng dụng](images/20-win.webp)

![Các tệp được người dùng ghim thủ công (CustomDestinations)](images/21-win.webp)

![Danh sách tệp Jump Lists theo mã AppID trên ổ đĩa](images/22-win.webp)

Sử dụng **`JLECmd.exe`** (hoặc `JumpList Explorer` dạng GUI) để giải mã chi tiết AppID, số lần tương tác (*Interaction Count*) và danh sách tệp đích:

```cmd
JLECmd.exe -d "C:\Users\Admin\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv C:\Output
```

![Phân giải Jump Lists bằng JLECmd — thông tin ứng dụng và AppID](images/23-win.webp)

![Phân giải Jump Lists bằng JLECmd — chi tiết đường dẫn và thời gian tương tác](images/24-win.webp)

![Tổng hợp đầu ra phân tích Jump Lists từ JLECmd](images/25-win.webp)

### 4.3. Shellbags
**Shellbags** là tập hợp các khóa Registry lưu tùy chọn hiển thị (kích thước cửa sổ, kiểu sắp xếp) của những thư mục hoặc tệp nén `.zip` mà người dùng từng mở bằng Explorer — **vẫn còn dấu vết kể cả khi thư mục đó đã bị xóa hoặc nằm trên ổ mạng/USB**.
- **Vị trí**: Kết hợp từ `NTUSER.DAT` (`...\Windows\Shell`) và `UsrClass.dat` (`...\Local Settings\Software\Microsoft\Windows\Shell`).
- **Công cụ**: **`ShellBags Explorer`** (Eric Zimmerman) tự động hợp nhất 2 hive và dựng lại cây thư mục kèm thời gian tương tác đầu/cuối.

![Phân tích cây thư mục đã truy cập bằng ShellBags Explorer](images/26-win.webp)

### 4.4. UserAssist
- **Vị trí**: `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`
- Ghi lại các ứng dụng **giao diện đồ họa (GUI)** khởi chạy qua Windows Explorer (tên chương trình được mã hóa nhẹ bằng **ROT13**), kèm **số lần chạy**, **lần chạy gần nhất** và **tổng thời gian cửa sổ mở trên màn hình**.
- **Lưu ý**: UserAssist không ghi lại lệnh chạy thuần CLI (như script chạy từ `cmd.exe`), nên luôn cần đối chiếu chéo với **Prefetch** và **Amcache**.

---

## 5. Nhật ký sự kiện (Windows Event Logs — EVTX) & PowerShell

Các tệp log `.evtx` nằm tại `C:\Windows\System32\winevt\Logs\`. Dưới đây là các **Event ID trọng yếu** mà mọi nhà phân tích SOC / DFIR cần nắm vững:

| Kênh Log (`EVTX`) | Event ID | Ý nghĩa điều tra |
| :--- | :---: | :--- |
| **Security** | **`4624`** | Đăng nhập thành công — chú ý `Logon Type` (`2` Interactive, `3` Network/SMB, `10` RemoteInteractive/RDP). |
| **Security** | **`4625`** | Đăng nhập thất bại — mật độ dày đặc từ 1 IP nguồn là dấu hiệu Brute-force / Password Spraying. |
| **System** | **`7045`** | Một Windows Service mới vừa được cài đặt (rất hay gặp ở PsExec, Cobalt Strike hoặc Persistence). |
| **PowerShell / Operational** | **`4104`** | **Script Block Logging** — ghi lại toàn bộ nội dung mã PowerShell thực thi (kể cả khi đã giải mã obfuscation). |
| **RDP (`TerminalServices-RemoteConnectionManager`)** | **`1149`** | Xác thực RDP thành công kèm IP nguồn kết nối vào máy. |
| **RDP (`TerminalServices-LocalSessionManager`)** | **`21`, `24`, `25`** | Phiên RDP đăng nhập thành công (`21`), ngắt kết nối (`24`), kết nối lại (`25`). |

**Ví dụ lọc nhanh Event Log bằng PowerShell (`Get-WinEvent`)**:

```powershell
# Lọc 20 sự kiện cài đặt Service mới (Event ID 7045) gần nhất
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 20 |
  Format-Table TimeCreated, Message -Wrap

# Đọc trực tiếp file Security.evtx offline để tìm các lần đăng nhập thất bại (4625)
Get-WinEvent -FilterHashtable @{Path='C:\Evidence\Security.evtx'; Id=4625} |
  Select-Object TimeCreated, @{N='Account';E={$_.Properties[5].Value}}, @{N='SourceIP';E={$_.Properties[19].Value}}
```

---

## 6. Cơ chế duy trì quyền truy cập (Persistence)

**Persistence** là nhóm kỹ thuật giúp mã độc hoặc kẻ tấn công tự động chạy lại sau khi máy tính khởi động lại hoặc người dùng đăng xuất.

### 6.1. Registry Run Keys & Startup Folder (`T1547.001`)
Các vị trí tự khởi chạy phổ biến nhất khi Windows boot hoặc User đăng nhập:
- **Registry Run Keys**:
  - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (và `RunOnce`)
  - `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (và `RunOnce`)
- **Startup Folder**:
  - Cấp User: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`
  - Toàn hệ thống: `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`

### 6.2. Scheduled Tasks (`schtasks.exe`)
Tác vụ lập lịch của Windows thường bị lạm dụng để chạy payload định kỳ hoặc mỗi khi đăng nhập với đặc quyền cao nhất (`SYSTEM`). Ví dụ câu lệnh tạo tác vụ độc hại kinh điển:

```cmd
schtasks /create /tn "MaliciousTask" /tr "powershell.exe -ExecutionPolicy Bypass -File C:\path\to\malicious-script.ps1" /sc onlogon /ru SYSTEM
```
- `/tn`: Tên tác vụ (kẻ tấn công hay giả tên giống dịch vụ chuẩn như `WindowsUpdate`, `SvcHostTask`).
- `/tr`: Lệnh thực thi (chú ý cờ `-ExecutionPolicy Bypass` hoặc đường dẫn nằm trong `\Temp`, `\AppData\Local`).
- `/sc onlogon`: Tự chạy mỗi lần có người đăng nhập.
- `/ru SYSTEM`: Chạy dưới đặc quyền cao nhất `SYSTEM`.

**Phát hiện & rà soát**: Kiểm tra thư mục `C:\Windows\System32\Tasks\`, nhật ký `Microsoft-Windows-TaskScheduler/Operational` (Event ID `106`, `200`, `201`) và đối chiếu sự kiện tạo tiến trình trên **Sysmon (Event ID 1)**.

### 6.3. Image File Execution Options (IFEO)
**IFEO** vốn dành cho lập trình viên gắn trình gỡ lỗi (`Debugger`) vào một tệp `.exe`. Kẻ tấn công lợi dụng khóa này để mỗi khi người dùng (hoặc Windows) chạy một chương trình hợp lệ, mã độc được khai báo trong giá trị `Debugger` sẽ chạy thay thế hoặc chạy ngầm song song.

- **Khóa Registry**: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<ten_chuong_trinh.exe>`
- **Kiểm tra nhanh qua dòng lệnh**:
  ```cmd
  reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\iexplore.exe"
  ```

![Vị trí khóa Image File Execution Options trong Registry Editor](images/27-win.webp)

![Truy vấn subkey IFEO và các giá trị liên quan qua dòng lệnh](images/28-win.webp)

---

## 7. Browser Forensics (Phân tích dấu vết trình duyệt)

Trình duyệt web lưu lại gần như toàn bộ hoạt động tải file, truy cập link phishing và phiên đăng nhập của người dùng. Dữ liệu nằm trong thư mục `AppData` của từng tài khoản:

- **Chromium (Chrome, Edge, Brave)**: `C:\Users\<Username>\AppData\Local\Google\Chrome\User Data\Default\`
  - Tệp trọng yếu: `History`, `Cookies`, `Login Data`, `Web Data` (Autofill), `Cache`, cùng tệp khóa `..\Local State`.
- **Mozilla Firefox**: `C:\Users\<Username>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\`
  - Tệp trọng yếu: `places.sqlite` (History & Bookmarks), `cookies.sqlite`, `formhistory.sqlite`, `logins.json` + `key4.db`.

### Các Artifact chính & ví dụ truy vấn SQLite
1. **History & Downloads**: URL đã truy cập, số lần vào (`visit_count`), đường dẫn tải file độc hại và URL nguồn tải.
2. **Cookies & Sessions/Tabs**: Phiên đăng nhập còn hiệu lực và các tab đang mở trước khi sự cố xảy ra.
3. **Cache**: Lưu lại bản sao ảnh, script hoặc nội dung trang web thực tế từng hiển thị trên màn hình.
4. **Login Data**: Tài khoản/mật khẩu đã lưu (mã hóa bằng **DPAPI / App-Bound Encryption** trên Windows).

**Ví dụ truy vấn nhanh tệp `History` của Chrome (tự đổi WebKit Timestamp tính bằng microsecond từ năm 1601 sang giờ đọc được):**

```sql
SELECT
  datetime(last_visit_time / 1000000 - 11644473600, 'unixepoch', 'localtime') AS visit_time,
  visit_count,
  title,
  url
FROM urls
ORDER BY last_visit_time DESC
LIMIT 20;
```

> **Nguyên tắc vàng khi làm Browser Forensics (và DFIR nói chung):** Luôn thao tác trên **bản sao (copy / forensic image)**, tuyệt đối không mở trực tiếp trình duyệt hay chỉnh sửa file gốc trên máy nạn nhân để tránh ghi đè mốc thời gian và làm hỏng tính toàn vẹn bằng chứng. Ngoài bộ **Eric Zimmerman's Tools**, có thể kết hợp **Autopsy**, **FTK Imager** và **DB Browser for SQLite** để dựng timeline hoàn chỉnh.

---

## 8. Thực hành CTF (Windows Forensics)

### 8.1. DFIR (KMA CTF) — Truy vết ComputerName, lịch sử Brave & SAM Logon

**Đề bài & tệp đính kèm**: [Tải file thử thách (Google Drive)](https://drive.google.com/file/d/1v-rz31fsvoq3x_6mOwsQRoAKVm7swZgY/view)

![Mô tả thử thách DFIR — tìm tên máy, thời điểm xem YouTube và lần đăng nhập sai cuối cùng](images/49-dfir-01.webp)

Bài yêu cầu tìm 3 mốc thông tin để ghép thành Flag: **(1) Tên máy tính**, **(2) Thời điểm user Anna xem video về hack trên YouTube**, và **(3) Thời điểm đăng nhập sai mật khẩu gần nhất**.

#### Phần 1: Tìm ComputerName trong Hive `SYSTEM`
Giải nén dữ liệu thu được hai thư mục `AppData` và `config` (chứa các Registry Hive gốc của Windows):

![Cấu trúc thư mục bằng chứng gồm AppData và config](images/50-dfir-02.webp)

![Thư mục config chứa các Registry Hive SYSTEM, SAM và transaction logs](images/51-dfir-03.webp)

Mở tệp `SYSTEM` bằng **Registry Explorer**. Nếu phần mềm báo **`Dirty hive detected!`** (do hệ thống chưa kịp xả hết transaction log `.LOG1`, `.LOG2` vào hive chính), nhấn chọn replay log để nạp bản ghi đầy đủ và mới nhất:

![Cảnh báo Dirty hive detected khi nạp SYSTEM hive](images/52-dfir-04.webp)

![Replay transaction logs (.LOG1/.LOG2) trong Registry Explorer](images/53-dfir-05.webp)

Đi theo nhánh `ROOT → ControlSet001 → Control → ComputerName → ComputerName`, thu được giá trị:
- **`ComputerName`**: `DESKTOP-AL3DV8F`

![Đọc giá trị ComputerName = DESKTOP-AL3DV8F trong SYSTEM hive](images/54-dfir-06.webp)

#### Phần 2: Tìm thời điểm xem YouTube trong Brave Browser (`History`)
Trong `AppData\Local\` xuất hiện trình duyệt nhân Chromium là **Brave** tại đường dẫn `AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\`:

![Vị trí tệp History của trình duyệt Brave](images/55-dfir-07.webp)

Export tệp SQLite `History` ra máy phân tích (đảm bảo không tác động file gốc), mở bảng **`urls`** và lọc từ khóa `youtube`:

![Truy vấn bảng urls trong tệp History tìm thấy video YouTube và last_visit_time](images/56-dfir-08.webp)

Thu được giá trị WebKit Timestamp ở cột `last_visit_time` là `13329133453646292`. Chuyển đổi bằng [EpochConverter (WebKit/Chrome)](https://www.epochconverter.com/webkit) thu được mốc thời gian: **`21/05/2023-09:04:13`**.

![Chuyển đổi WebKit Timestamp sang thời gian thực](images/57-dfir-09.webp)

#### Phần 3: Tìm lần đăng nhập sai gần nhất trong Hive `SAM`
Nạp hive `SAM` vào **Registry Explorer** và kiểm tra bảng tài khoản cục bộ — cột **`Last incorrect password`** ghi nhận mốc **`2023-05-09 08:17:51`**.

![Kiểm tra cột Last incorrect password trong SAM hive](images/58-dfir-10.webp)

Ghép đủ 3 phần lại thu được Flag hoàn chỉnh:

```text
KMACTF{DESKTOP-AL3DV8F_21/05/2023-09:04:13_09/05/2023-08:17:51}
```

---

### 8.2. SIT — Truy vết Ransomware PyInstaller từ Startup LNK & giải mã AES-CBC

**Đề bài**: [Tải file thử thách (Google Drive)](https://drive.google.com/file/d/19iUnsdUgR2FDmTljolglnffwQHOSYxE5/view?usp=drive_link)  
> *"When I have started my computer, my secret document is encrypted. I think I am a victim of a targeted attack."*

#### Bước 1: Kiểm tra các vị trí Persistence khi khởi động
Từ gợi ý *"When I have started my computer"*, ta kiểm tra nhóm **Persistence** trước tiên. Nạp `NTUSER.DAT` vào Registry Explorer kiểm tra hai khóa `Run` và `RunOnce` nhưng không thấy mục bất thường:

![Trích xuất Registry Hives từ ảnh đĩa thử thách SIT](images/29-sit-01.webp)

![Kiểm tra khóa Run / RunOnce trong NTUSER.DAT nhưng không có khóa lạ](images/30-sit-02.webp)

Chuyển sang kiểm tra thư mục **Startup** (`Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`), phát hiện tệp shortcut khả nghi **`UnikeyNT.lnk`**:

![Kiểm tra đường dẫn thư mục Startup của người dùng](images/31-sit-03.webp)

![Phát hiện tệp UnikeyNT.lnk trong thư mục Startup](images/32-sit-04.webp)

#### Bước 2: Phân giải `UnikeyNT.lnk` bằng `LECmd`
Dùng `LECmd.exe` phân tích tệp shortcut để tìm tệp thực thi đích và tham số truyền vào:

```cmd
LECmd.exe -f "UnikeyNT.lnk" --csv "C:\CTF_Analysis" --csvf unikey_analysis.csv
```

![Phân tích đầu ra CSV của LECmd trên Timeline Explorer (1)](images/33-sit-05.webp)

![Phân tích đầu ra CSV của LECmd trên Timeline Explorer (2)](images/34-sit-06.webp)

![Đầu ra trực tiếp của LECmd hiển thị tệp thực thi datahost.exe và đường dẫn mục tiêu](images/35-sit-07.webp)

Shortcut này trỏ tới tệp thực thi **`datahost.exe`** kèm tham số là đường dẫn tài liệu nằm trong `C:\Program Files\Common Files\Microsoft Shared\TextConv\` (nơi hiện chỉ còn tệp đã bị mã hóa mang đuôi **`.huhu`** là `tailieu.huhu`):

![Kiểm tra vị trí tệp datahost.exe và tệp bị mã hóa](images/36-sit-08.webp)

#### Bước 3: Phân tích & dịch ngược `datahost.exe` (PyInstaller)
Kiểm tra `datahost.exe` bằng **VirusTotal** và **Detect It Easy (DIE)** cho thấy đây là tệp **PE64** đóng gói từ **Python** bằng **PyInstaller**:

![Kết quả quét VirusTotal của datahost.exe](images/37-sit-09.webp)

![Detect It Easy xác nhận Packer: PyInstaller](images/38-sit-10.webp)

Bung gói `.exe` bằng **`pyinstxtractor.py`** rồi dịch ngược bytecode `datahost.pyc` bằng **`uncompyle6`**:

```bash
python pyinstxtractor.py datahost.exe
uncompyle6 datahost.exe_extracted/datahost.pyc
```

![Bung tệp thực thi PyInstaller bằng pyinstxtractor.py](images/39-sit-11.webp)

![Dịch ngược bytecode datahost.pyc bằng uncompyle6](images/40-sit-12.webp)

Logic mã hóa bên trong `datahost.pyc` (AES-256-CBC) được tái hiện như sau:
- Lấy mốc thời gian tạo tệp gốc **`sed_ = int(os.path.getctime(filename))`** làm `seed` cho `random.seed(sed_)`.
- Sinh khóa AES: `key = SHA256(str(random.randint(1, 13374953)).encode("utf-8")).digest()`.
- Sinh vector khởi tạo IV: `iv = MD5((platform.node() + "-" + os.path.abspath(filename)).encode("utf-8")).digest()`.
- Mã hóa nội dung bằng **AES-CBC** (PKCS7 padding), ghi ra `<filename>.huhu` rồi xóa tệp gốc.

#### Bước 4: Thu thập đủ 3 artifact để tái tạo Key & IV
Để giải mã `tailieu.huhu`, ta cần truy vết chính xác 3 tham số từ ảnh đĩa nạn nhân:
1. **Hostname (`platform.node()`)**: Mở hive `SYSTEM` bằng Registry Explorer → thu được tên máy **`KTMM`**.

![Tìm tên máy tính KTMM trong Registry SYSTEM hive](images/41-sit-13.webp)

2. **Đường dẫn tuyệt đối**: `C:\Program Files\Common Files\Microsoft Shared\TextConv` (kết hợp tên tệp gốc khi mã hóa).
3. **Timestamp tạo tệp (`ctime`)**: Dùng **`MFTECmd`** phân tích `$MFT` để lấy chính xác thời điểm tạo tệp `tailieu`: **`8/24/2023 5:08:53 PM`** → quy đổi sang Unix Timestamp được seed **`1692896933`**.

![Parse $MFT bằng MFTECmd xác định mốc thời gian tạo tệp](images/42-sit-14.webp)

![Chi tiết timestamp tạo tệp trong bảng MFT](images/43-sit-15.webp)

![Quy đổi mốc thời gian sang Unix Timestamp 1692896933](images/44-sit-16.webp)

#### Bước 5: Chạy script Python giải mã & khôi phục tài liệu PDF
Dựng lại đúng `key` và `iv`, giải mã AES-CBC và tự nhận diện định dạng tệp qua **Magic Bytes**:

```python
import os, random
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from Crypto.Hash import SHA256, MD5

FILE_SIGNATURES = {
    b"%PDF": ".pdf",
    b"\x89PNG\r\n\x1a\n": ".png",
    b"\xff\xd8\xff": ".jpg",
    b"PK\x03\x04": ".docx",
}

def identify_file_type(data: bytes) -> str:
    for sig, ext in FILE_SIGNATURES.items():
        if data.startswith(sig):
            return ext
    return ".bin"

TARGET_FILE = "tailieu.huhu"
VICTIM_HOSTNAME = "KTMM"
VICTIM_BASE_PATH = r"C:\Program Files\Common Files\Microsoft Shared\TextConv"
TIMESTAMP_SEED = 1692896933

random.seed(TIMESTAMP_SEED)
secret_val = random.randint(1, 13374953)
key = SHA256.new(str(secret_val).encode("utf-8")).digest()
iv = MD5.new(f"{VICTIM_HOSTNAME}-{VICTIM_BASE_PATH}".encode("utf-8")).digest()

with open(TARGET_FILE, "rb") as f:
    decrypted = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(f.read()), AES.block_size)

ext = identify_file_type(decrypted)
out_file = f"tailieu_recovered{ext}"
with open(out_file, "wb") as f:
    f.write(decrypted)
print(f"[*] Giải mã hoàn tất -> {out_file}")
```

![Thực thi script giải mã khôi phục tệp định dạng PDF](images/45-sit-17.webp)

![Tệp tailieu_recovered.pdf được khôi phục thành công](images/46-sit-18.webp)

Mở tệp PDF vừa khôi phục xuất hiện một mã **QR Code**:

![Mã QR bên trong tệp PDF vừa giải mã](images/47-sit-19.webp)

Quét mã QR thu được Flag cuối cùng:

![Kết quả quét mã QR chứa Flag](images/48-sit-20.webp)

```text
{Wh3n_Pl4y1n9_CTF,_pl@Y_w1tH_4ll_Ur_h34r7}
```
