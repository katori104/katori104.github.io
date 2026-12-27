---
title: "Memory Forensics — Ghi chú phân tích bộ nhớ"
date: 2026-04-06T20:00:00+07:00
categories: ["KMA Projects"]
tags: ["Memory Forensics", "Digital Forensics", "Blue Team"]
description: "1. Tìm hiểu các công cụ, cách dùng 1.0 Tìm hiểu - PID (Process Identifier) : có thể hiểu nó là một con số duy nhất dùng để định danh mọi tiến trình đang chạy trong kernel...."
---

# 1. Tìm hiểu các công cụ, cách dùng
## 1.0 Tìm hiểu
- `PID (Process Identifier)` : có thể hiểu nó là một con số duy nhất dùng để định danh mọi tiến trình đang chạy trong kernel. Nó bắt đầu từ số 1, con số được gán cho systemd (hoặc init trên các bản phân phối Linux cũ hơn).
Vdu: một Terminal (Shell), bản thân nó là một tiến trình.Có thể xem PID của chính cửa sổ Terminal đó bằng lệnh:``echo $$``

![image](images/001-ryKn3yxobl.webp)

Hoặc để xem PID của các tiến trình đang chạy,dùng:``ps -e``

![image](images/002-By7Wa1li-g.webp)

- Quan trọng không kém ``PID`` là ``Parent Process ID (PPID)``. ``PPID`` đơn giản là ``PID`` của tiến trình đã tạo ra tiến trình hiện tại. Mọi tiến trình (ngoại trừ PID 1) đều có một tiến trình cha.Và cách cơ bản nhất để thấy được "ai là cha của ai" here:  

![image](images/003-SkD-Ayes-x.webp)
Và có thể xem dưới dạng sơ đồ cây nữa

![image](images/004-B1AER1esWe.webp)

- Handle: không chắc là đúng không nhưng nôm na nó là một tham chiếu trừu tượng đến các tài nguyên hệ thống như tệp tin (files), khóa Registry (registry keys), hoặc các tiến trình khác.Trong RAM, các handle này cho thấy tiến trình đang tương tác với những tài nguyên cụ thể nào tại thời điểm máy tính đang hoạt động.
- Windows Standard Processes: Windows dựa vào một nhóm các tiến trình nền tảng để quản lý từ bộ nhớ đến bảo mật

-- ``ntoskrnl.exe``: Đây là tiến trình nhân (kernel), đóng vai trò quản lý bộ nhớ của hệ thống và điều phối việc thực thi các luồng (threads) hệ thống.
-- ``System (PID 4)``: Chịu trách nhiệm tạo ra các phiên làm việc (sessions) mới và quản lý Trình quản lý phiên của Windows (Windows Session Manager).
-- ``smss.exe ``(Session Manager Subsystem): Có nhiệm vụ tạo ra (spawn) và kết thúc các phiên bản con cho mỗi phiên làm việc riêng biệt.
-- ``wininit.exe``: Tiến trình khởi tạo Windows cho "Session 0", thực hiện việc bắt đầu các dịch vụ và những tiến trình thiết yếu khác.
-- ``services.exe ``(Service Control Manager): Trình quản lý điều khiển dịch vụ, chịu trách nhiệm quản lý việc thực thi của các dịch vụ chạy nền.
-- ``lsass.exe`` (Local Security Authority): Quản lý các phiên đăng nhập của người dùng và thực thi các chính sách bảo mật hệ thống.
-- ``lsm.exe`` (Local Session Manager Service): Quản lý trạng thái của các phiên làm việc trên máy chủ terminal (terminal server sessions).
Cơ bản thì mindmap của Windows Process sẽ như thế này

![image](images/005-rkP_hZxjWe.webp)

Chi tiết phần này đọc [ở đây](https://nasbench.medium.com/windows-system-processes-an-overview-for-blue-teams-42fa7a617920)


### Tìm hiểu các cách ``dump RAM``
 Trước hết, ``Memory Dump`` là gì ? Khi một hệ thống hoặc ứng dụng gặp sự cố, nó lưu trữ và hiển thị nội dung trong một file và quá trình này được gọi là memory dump (kết xuất bộ nhớ). Đơn giản khi hệ thống gặp sự cố or màn hình lỗi xanh:( thì win lưu thông tin lquan đến sự cố trên 1 file (kiểu giống file nhật ký) sau đó ng dùng có thể phân tích file dump đó để tìm lý do của lỗi hệ thống.
Nghe thì hơi dài nhưng cơ bản thì ``Memory Dump`` là vậy. Giờ tìm hiểu các tool để Dump thôi.
## 1.1 Dump RAM-Các tool 
#### Windows
Với windows thì có 3 tool khá phổ biến để dump :v 
- DumpIt: tool có thể dễ dùng nhất tải [ở đây](https://go.magnetforensics.com/e/52162/dumpit/llh2cq/1725776025/h/LV3vx5g41cyduH_e_n6IuTeAtt2WjzTyzhQGC2q5BJQ) nhe

![image](images/006-Byzcxt7jZg.webp)
Chạy bằng quyền administrator

![image](images/007-Bk8clFQibe.webp)
![image](images/008-ryN0gKmibe.webp)
Và để phân tích file dump có thể dùng``Windbg``

![image](images/009-r1mgbYXs-l.webp)
![image](images/010-HyQZbtQobg.webp)

- FTK Imager: Ngoài Việc phân tích ``disk image`` như các phần task trước thì FTK Imager cũng có chức năng dump ram nhe.

![image](images/011-SkhOZt7obe.webp)
![image](images/012-rymEGtXiWl.webp)
Done

![image](images/013-rJa1mKXj-l.webp)
![image](images/014-rJGZQFmjWl.webp)

- Autospy: Vì Autopsy không có nút "Dump RAM", ta cần sử dụng một công cụ khác để tạo file như 2 tool trên để có file ``.raw`` or ``.mem``

![image](images/015-rkhjwYmj-e.webp)
Về các chức năng khác của autospy(nma hnhu nó là Autopsy ms đúng -_-) thì read [here](https://cehvietnam.com/2021/05/14/huong-dan-toan-dien-ve-cong-cu-autopsy-windows/comment-page-1/)
#### Linux
Done cho tool của windows giờ thì sang 1 tool cho linux nhe 
So với Windows, việc dump RAM trên Linux phức tạp hơn do có sự khác biệt giữa các phiên bản kernel. 
- [LIME](https://github.com/jtsylve/LiME):LiME hoạt động bằng cách build module ``lime.ko``, sau đó nạp module này vào hệ thống để bắt đầu quá trình dump RAM.
``sudo insmod lime-*.ko path=./mem_dump.bin format=raw``

![image](images/016-rJmOmFHs-g.webp)
``insmod``: Lệnh nạp module vào nhân (Kernel) Linux.
``lime-*.ko``: File module LiME đã biên dịch (đối tượng thực hiện việc dump).
``path=./mem_dump.bin``: Chỉ định nơi lưu và tên file RAM sẽ xuất ra.
``format=raw``: Kiểu trích xuất dữ liệu thô (nối tất cả vùng RAM thành 1 file), dễ phân tích nhất.

## 1.2 Phân tích với MemProcFS
- MemProcFS đơn giản là một phương thức dễ dàng và thuận tiện để xem bộ nhớ vật lý dưới dạng các tệp tin trong một hệ thống tệp ảo. 

Giờ đi thực hành Mount file dump RAM thành một File System ảo thôi:

Sau một hồi xử lý ``MemProcFS`` trên wsl thì cuối cùng cũng thực hành được -_- (để kqua lun ở dưới nhe )
> katori@LAPTOP-ARS5P67D:/mnt/a/MEMORY$ mkdir ~/forensics_mount```
> ```
> 
> > > katori@LAPTOP-ARS5P67D:/mnt/a/MEMORY$ ./memprocfs -device ./memdump.mem -mount ~/forensics_mount -v
> > > DEVICE OPEN: file
> > > DEVICE: Successfully opened file: './memdump.mem' as RAW Memory Dump.
> > > [INFODB]   INIT: SUCCESS: va=0xfffff804dca00000
> > > [SYMBOL]   Initialized symbol subsystem (Rust).
> > > Initialized 64-bit Windows 10.0.26100
> > > [PLUGIN]   LOAD: built-in module: '\'
> > > [PLUGIN]   LOAD: built-in module: '\'
> > > [PLUGIN]   LOAD: built-in module: '\forensic'
> > > [PLUGIN]   LOAD: built-in module: '\console'
> > > [PLUGIN]   LOAD: built-in module: '\files\handles'
> > > [PLUGIN]   LOAD: built-in module: '\files\vads'
> > > [PLUGIN]   LOAD: built-in module: '\files\modules'
> > > [PLUGIN]   LOAD: built-in module: '\phys2virt'
> > > [PLUGIN]   LOAD: built-in module: '\misc\phys2virt'
> > > [PLUGIN]   LOAD: built-in module: '\handles'
> > > [PLUGIN]   LOAD: built-in module: '\heaps'
> > > [PLUGIN]   LOAD: built-in module: '\modules'
> > > [PLUGIN]   LOAD: built-in module: '\memmap'
> > > [PLUGIN]   LOAD: built-in module: '\minidump'
> > > [PLUGIN]   LOAD: built-in module: '\threads'
> > > [PLUGIN]   LOAD: built-in module: '\token'
> > > [PLUGIN]   LOAD: built-in module: '\search\bin'
> > > [PLUGIN]   LOAD: built-in module: '\misc\search\bin'
> > > [PLUGIN]   LOAD: built-in module: '\search\yara'
> > > [PLUGIN]   LOAD: built-in module: '\misc\search\yara'
> > > [PLUGIN]   LOAD: built-in module: '\virt2phys'
> > > [PLUGIN]   LOAD: built-in module: '\misc\bitlocker'
> > > [PLUGIN]   LOAD: built-in module: '\conf'
> > > [PLUGIN]   LOAD: built-in module: '\misc\eventlog'
> > > [PLUGIN]   LOAD: built-in module: '\misc\procinfo'
> > > [PLUGIN]   LOAD: built-in module: '\misc\view'
> > > [PLUGIN]   LOAD: built-in module: '\sys'
> > > [PLUGIN]   LOAD: built-in module: '\sys\drivers'
> > > [PLUGIN]   LOAD: built-in module: '\sys\memory'
> > > [PLUGIN]   LOAD: built-in module: '\sys\net'
> > > [PLUGIN]   LOAD: built-in module: '\sys\net\dns'
> > > [PLUGIN]   LOAD: built-in module: '\sys\objects'
> > > [PLUGIN]   LOAD: built-in module: '\sys\pool'
> > > [PLUGIN]   LOAD: built-in module: '\sys\proc'
> > > [PLUGIN]   LOAD: built-in module: '\sys\services'
> > > [PLUGIN]   LOAD: built-in module: '\sys\syscall'
> > > [PLUGIN]   LOAD: built-in module: '\sys\sysinfo'
> > > [PLUGIN]   LOAD: built-in module: '\sys\tasks'
> > > [PLUGIN]   LOAD: built-in module: '\sys\users'
> > > [PLUGIN]   LOAD: built-in module: '\registry'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\csv'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\files'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\findevil'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\handles'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\json'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\timeline'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\module'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\ntfs'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\prefetch'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\proc'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\registry'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\sys'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\hidden\thread'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\web'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\yara_builtin'
> > > [PLUGIN]   LOAD: built-in module: '\forensic\entropy'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvKRNL1'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvKERNPROC1'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvPROC1'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvPROC2'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvPROC3'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvTHRD1'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvAV1'
> > > [PLUGIN]   LOAD: built-in module: '\findevil\EvAPC1'
> > > [PLUGIN]   LOAD:  native  module: '\vmemd'
> > > VmmPyPlugin: Loaded 'plugins.pym_procstruct'
> > > VmmPyPlugin: Loaded 'plugins.pym_pluginupdater'
> > > VmmPyPluginLight: Register 'reg/net/bth_devices.txt'
> > > VmmPyPluginLight: Register 'reg/net/tcpip_interfaces.txt'
> > > VmmPyPluginLight: Register 'reg/usb/usb_devices.txt'
> > > VmmPyPluginLight: Register 'reg/usb/usb_storage.txt'
> > > VmmPyPluginLight: Register 'by-user/reg/user/wallpaper.txt'
> > > [PLUGIN]   LOAD:  native  module: 'py'
> > > [PLUGIN]   PluginManager: Python plugin loaded.
> > > 
> > > ==============================  MemProcFS  ==============================
> > >  - Author:           Ulf Frisk - pcileech@frizk.net
> > >  - Info:             https://github.com/ufrisk/MemProcFS
> > >  - Discord:          https://discord.gg/pcileech
> > >  - License:          GNU Affero General Public License v3.0
> > >  - Licensed To:      GNU Affero General Public License v3.0 - OPEN SOURCE USER.
> > >    ---------------------------------------------------------------------
> > >  - Version:          5.17.4 (Linux)
> > >  - Mount Point:      /home/katori/forensics_mount
> > >  - Tag:              26100_7f0f954
> > >  - Operating System: Windows 10.0.26100 (X64)
> > > ==========================================================================
> > > 
> > > [SYMBOL]   Unable to download required debug symbols ntkrnlmp.pdb - manual download possible.
> > > [SYMBOL]   Download from:
> > > [SYMBOL]     https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/24DE61DB3A27C5B383DFF181CB51F7E11/ntkrnlmp.pdb
> > > [SYMBOL]   Download to:
> > > [SYMBOL]     /mnt/a/MEMORY/Symbols\ntkrnlmp.pdb\24DE61DB3A27C5B383DFF181CB51F7E11\ntkrnlmp.pdb
> > > [SYMBOL]   Functionality may be limited. Extended debug information disabled.
> > > [SYMBOL]   Partial offline fallback symbols in use.
> > > [SYMBOL]   For additional information use startup option: -loglevel symbol:4
> > > [SYMBOL]   Reason: Unable to download kernel symbols to cache from Symbol Server.
> > > 
> > ```
> ```

Check: ``Mount Point: /home/katori/forensics_mount``
Và thông tin hệ điều hành:``Operating System: Windows 10.0.26100 (X64)``
Điều này xác nhận MemProcFS đã đọc được file dump và đang mô phỏng nó thành một thư mục trong WSL.

Done phần mount , giờ thử Trích xuất File thực thi (EXE/DLL) qua thư mục ``/name/`` hoặc ``/pid/`` trước , Liệt kê để xem tiến trình trước đã

![image](images/017-Byx0bCIsZe.webp)
Hmm trích thử file ``zalo.exe`` xem 
>  Trích xuất Zalo (PID 11452)
> sudo cp ~/forensics_mount/name/Zalo.exe-11452/executable.exe /mnt/c/Users/Public/Zalo_dump.exe
> 
>

![image](images/018-S1FLEC8sbg.webp)
đoạn này hnhu bị lỗi do do thiếu Symbols (.pdb) thì phải(tra AI thì bảo v )

Tiếp thử Trích xuất Registry qua thư mục ``/sys/`` và ``/registry/`` 


## 1.3 Volatility 2 & 3

- Đầu tiên, Volatility là gì? ``Volatility`` là một công cụ mã nguồn mở được thiết kế để phân tích bộ nhớ của các hệ thống máy tính và nó cho phép người dùng trích xuất và phân tích các thông tin từ hình ảnh bộ nhớ (memory dump) cả hệ thống như các tiến trình đang chạy, kết nối mạng, các module hệ thống và các dữ liệu khác cí thể giúp phát hiện các hành vi đáng ngờ hoặc cuộc tấn công mạng
- Anyway sự thay đổi từ ``Profile`` sang ``Symbol Table`` chắc được coi là lớn nhất của Volatility, giúp giải quyết vấn đề phụ thuộc quá nhiều vào kernel cụ thể của hệ điều hành mục tiêu. Và giờ thử so sánh kiến trúc: Profile (Vol2) vs Symbol Table (Vol3)
-- Với ``Vol 2 (Profile)``: có thể thấy nó sử dụng tệp tin tĩnh (Profile) được đóng gói sẵn cho từng kernel cụ thể.Nhưng có hạn chế là cứng nhắc, tốn thời gian tạo Profile thủ công khi gặp bản build lạ; Python 2 lỗi thời(và hnhu đã dead từ 2020) 
-- Với`` Vol 3 (Symbol Table/ISF)``: được phát triển để giải quyết các vấn đề do dùng định dạng ISF (JSON) để ánh xạ cấu trúc bộ nhớ dựa trên các bảng ký hiệu (Symbol Tables).Và nó cũng có ưu điểm hơn so với vol 2 như tự động tải Symbols từ internet; linh hoạt, tốc độ phân tích nhanh hơn; chạy trên Python 3 .
Note: ta vẫn có thể cài song song Vol2 vì thư viện Plugin của nó vẫn có sự ổn định cho các hệ thống cũ

- tiếp theo là tìm hiểu công dụng chức năng các plugin mặc định(e kbt là plugin của vol 2 với vol 3 có khác nhau nhiều không vì ko tìm được blog nào của vol 2 nên dùng tạm ảnh này của vol 3 ạ)

![image](images/019-ryqOdRLjZg.webp)
Cụ thể các [plugin](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.html) của vol 3

- Sau khi check từ web trên thì plugin mặc định đã có rất nhiều chức năng cơ bản như ``pslist, netscan, malfind, handles, cmdline, vadinfo, pstree,…`` . Và ở task trước e đọc qua có phần ``pstree`` chỉ hiển thị cây process như này vậy 

![image](images/020-B1w4MuDjbx.webp)
Nhưng nó không có phân tích parent-child anomaly ->tạo 1 plugin phát hiện process có parent bất thường . Và dựa vào Volatility có plugin:
``windows.pslist``
``windows.pstree``
-> idea sẽ là Plugin sẽ:lấy process từ pslist->map PID → process->so sánh parent với danh sách hợp lệ->nếu sai → đánh dấu suspicious

Tham khảo cách code từ [đây](https://volatility3.readthedocs.io/en/stable/simple-plugin.html) và cả AI :v: 
```
 volatility3/plugins/windows/suspicious_parent.py
from typing import Dict

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import pslist


class SuspiciousParent(interfaces.plugins.PluginInterface):

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    suspicious_rules = {
        "powershell.exe": ["explorer.exe"],
        "cmd.exe": ["explorer.exe"],
        "rundll32.exe": ["explorer.exe", "svchost.exe"],
        "wscript.exe": ["explorer.exe"],
        "cscript.exe": ["explorer.exe"]
    }

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            )
        ]

    def _generator(self):

        processes = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )

        pid_map: Dict[int, str] = {}

        # Build PID -> process name map
        for proc in processes:
            try:
                pid_map[proc.UniqueProcessId] = proc.ImageFileName.cast("string")
            except Exception:
                continue

        # Check suspicious parent-child relationships
        for proc in processes:
            try:
                name = proc.ImageFileName.cast("string")
                pid = proc.UniqueProcessId
                ppid = proc.InheritedFromUniqueProcessId

                parent_name = pid_map.get(ppid, "Unknown")

                if name.lower() in self.suspicious_rules:

                    allowed_parents = self.suspicious_rules[name.lower()]

                    if parent_name.lower() not in allowed_parents:

                        yield (
                            0,
                            (
                                pid,
                                name,
                                ppid,
                                parent_name,
                                ",".join(allowed_parents),
                            ),
                        )

            except Exception:
                continue

    def run(self):

        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("PPID", int),
                ("Parent", str),
                ("Expected Parent", str),
            ],
            self._generator(),
        )
```
Note:Plugin này được xây dựng từ việc sử dụng dữ liệu từ ``pslist`` để lấy danh sách các process trong memory dump. Plugin sẽ so sánh ``parent process (PPID)`` của một số process như ``powershell.exe``, ``cmd.exe``,... với danh sách parent hợp lệ đã định nghĩa trước. Nếu process được sinh ra từ parent bất thường (ví dụ powershell.exe được tạo bởi winword.exe thay vì explorer.exe) thì plugin sẽ đánh dấu là suspicious, giúp hỗ trợ phát hiện các dấu hiệu tấn công như  malware hoặc script-based attacks(kiểu vậy).
Giờ thực hành thử xem hoạt động được không, trước đó cài Volatility đã 

![image](images/021-B1w78dvi-e.webp)

test

![image](images/022-rkdmu_woWe.webp)
Đã thấy danh sách plugin của Volatility
Tạo plugin mới 

![image](images/023-rkgMKdPsWx.webp)
![image](images/024-ryudFOPibe.webp)
đã được Volatility nhận thành công
Test thử với file dump: ``python vol.py -f /mnt/a/MEMORY/dumpdump/memdump.mem windows.suspicious_parent``

![image](images/025-HJ6b2_DiZx.webp)
Không có gì bất thường , còn ví dụ nếu có phát hiện thì kết quả sẽ như thế này 

![image](images/026-HJaVnOPsZl.webp)
Done tạm là như vậy
# 2. Build Linux Memory Profile
tóm gọn qua Profile, Symbols linux trong mem:
- có vai trò  để giải mã dữ liệu nhị phân thô trong RAM.
- Giải mã dữ liệu: Ánh xạ các dãy số Hex thành tên hàm và biến Kernel.
- Định vị cấu trúc: Xác định vị trí/kích thước các thành phần hệ thống (như task_struct để tìm tiến trình).
- Phân biệt phiên bản Volatility: 
-- Volatility 2: Dùng Profile (tệp nén .zip).
-- Volatility 3: Dùng Symbol Tables (tệp .json).

Và lí do vì sao phải xác định đúng và build đúng thì chắc chắn nếu có sai lệch Profile/Symbols sẽ làm quá trình thất bại hoàn toàn. Cũng do đặc thù Linux có hàng nghìn bản phân phối (Distros) với Kernel tùy chỉnh khác nhau, không đồng nhất như Windows và phải khớp chính xác 3 yếu tố: ``Distro``, ``Phiên bản Kernel`` và ``Kiến trúc CPU`` nên chỉ cần lệch một bản patch nhỏ, địa chỉ bộ nhớ sẽ bị sai lệch.
Tham khảo thêm ở đây về [linux-memory-analysis](https://deepwiki.com/volatilityfoundation/volatility/3.2-linux-memory-analysis)

Giờ đến phần dựng file [dump](https://drive.google.com/file/d/12NIvgRhga4XtFMfFwHa4LrT_wa-XFGIs/view?usp=sharing) này 
Đọc thêm cách tải vol trên [linux](https://seanthegeek.net/1172/how-to-install-volatility-2-and-volatility-3-on-debian-ubuntu-or-kali-linux/) here nhe

Cách cách build Profile (Vol2) trước đi:
- đầu tiên cài đặt công cụ build 
```
sudo apt update
sudo apt install -y dwarfdump build-essential linux-headers-$(uname -r)
```

![image](images/027-S1x_Uokuj-x.webp)
Do Kernel của file dump (5.4.0-150) khác với máy của e nên cần tạo một máy ảo (VM) Ubuntu 18.04 hoặc cài đúng bản Kernel này trên một máy ảo Ubuntu 

và sau khi nhờ bạn D giúp thì cũng đã tạo xong 

![image](images/028-BJG6hsqoWg.webp)
cần linux headers đúng version nữa : ``sudo apt install linux-headers-5.4.0-150-generic``

![image](images/029-H1kT_25iWx.webp)

tiếp theo di chuyển đến thư mục linux :
```
cd volatility/tools/linux
 make
```

![image](images/030-H1DWK2csbe.webp)
Giờ cần Lấy System.map đúng kernel:``cp /boot/System.map-5.4.0-150-generic .``

Tạo Volatility Profile : ``sudo zip Ubuntu_5.4.0-150-generic_profile.zip module.dwarf System.map-5.4.0-150-generic``

![image](images/031-SkIs525oZx.webp)
Copy profile vào Volatility:mv ``Ubuntu_5.4.0-150-generic_profile.zip~/volatility/volatility/plugins/overlays/linux/``

Đến đây là có vẻ build thành công rồi

![image](images/032-Syt9p35jZl.webp)
Nguồn tham khảo cách [build](https://encient.github.io/blog/2023/12/30/build-a-linux-profile-for-volatility-2/#move-profile-to-own-machine) :V

Test vớilinux_pslist: ``python2 ~/volatility/vol.py \
-f ~/dump.dmp \
--profile=LinuxLinuxUbuntu_5_4_0-150-generic_profilex64 \
linux_pslist``

![image](images/033-BJgqqpqjWg.webp)


- Giờ đi dựng Symbol (Vol3) cho file dump thoai:
theo như tìm hiểu thì Vol3 không dùng profile ``.zip``, mà dùng symbol table ``.json.xz.``

![image](images/034-HJi9SlnsWl.webp)

Đầu tiên thì vẫn cứ là cài các tool trước 
Sau đó, cài Volatility3 qua các lệnh:
``python3.8 -m pip install pefile capstone yara-python jsonschema``(python3.8 -m pip install pefile capstone yara-python jsonschema)
``cd ~
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3``(Clone Vol3)
ở phần build profile đã biết ``Linux version 5.4.0-150-generic`` 👉 Kernel cần dựng symbol:``5.4.0-150-generic``

Với link bạn D chỉ thì cũng tải xong

![image](images/035-HkUXYMToZe.webp)
tiếp là Cài tool tạo symbol: ``cd ~
git clone https://github.com/volatilityfoundation/dwarf2json
cd dwarf2json``

Chạy tool dwarf2json để thực hiện việc chuyển đổi 
``sudo sh -c './dwarf2json linux \
> --system-map /boot/System.map-5.4.0-150-generic \
> --elf /usr/lib/debug/boot/vmlinux-5.4.0-150-generic \
> > linux-5.4.0-150.json'
`` 

![image](images/036-S19q1Vpj-e.webp)
 như này chắc là ok r(chạy đến 4 lần mới được chắc do thiếu ram nên bị killed)
 
 giờ test với file dump ta chạy ``python3.8 ~/volatility3/vol.py -f ~/dump.mem linux.pslist``
 

![image](images/037-r1fF2V6i-g.webp)
Ngon luon
Test thêm ps.bash xem hoạt động ổn không:  ``python3.8 ~/volatility3/vol.py -f ~/dump.mem linux.bash``

![image](images/038-ry2cp4pobx.webp)
Okey vậy là đã done phần build profile và dựng symbol

# 3.CTF 

## 6 bài [lab](https://github.com/stuxnet999/MemLabs) trước
### MemLabs Lab 1 - Beginner's Luck
Challenge description
My sister's computer crashed. We were very fortunate to recover this memory dump. Your job is get all her important files from the system. From what we remember, we suddenly saw a black window pop up with some thing being executed. When the crash happened, she was trying to draw something. Thats all we remember from the time of crash.

Note: This challenge is composed of 3 flags.
Thấy chall này có vẻ giống chall của task trước là tìm nhiều hơn 1 falg và chall này ta cần 3 flag

Challenge file: [MemLabs_Lab1](https://mega.nz/file/6l4BhKIb#l8ATZoliB_ULlvlkESwkPiXAETJEF7p91Gf9CWuQI70)
Đầu tiên check thử profile và hệ điều hành bằng vol 2 đi

![image](images/039-rkED3IRobl.webp)

Đã biết profile là ``Win7SP1x64``
Giờ check thử process xem : ``vol2 -f ~/Downloads/MemLabs-Lab1.raw --profile=Win7SP1x64 pslist``

Nhờ AI thì mình biết nên kiểm tra 2 tiến trình là ``cmd.exe``và ``mspaint.exe``

![image](images/040-S1CqT8CsZl.webp)

![image](images/041-rkFykvRi-g.webp)
Giờ mổ xẻ 2 tiến trình thoi
Đối với ``Cmd.exe``, để thấy toàn bộ nội dung hiển thị trên màn hình CMD lúc đó ta sử dụng plugin ``consoles``

![image](images/042-rJu4xDCsWx.webp)
thấy có 1 đoạn b64 là ``ZmxhZ3t0aDFzXzFzX3RoM18xc3Rfc3Q0ZzMhIX0``
Được flag đầu tiên 

![image](images/043-S14_gw0iZe.webp)
``flag{th1s_1s_th3_1st_st4g3!!}``
Sang thử với ``mspaint.exe`` đi thì e dùng pslist để kiếm số PID của mspaint này để dump ra 
``0xfffffa80022bab30 mspaint.exe            2424    604      6      128      1      0 2019-12-11 14:35:14 UTC+0000``

Sử dụng ``vol2 -f ~/Downloads/MemoryDump_Lab1.raw --profile=Win7SP1x64 memdump -p 2424 -D ./`` 
Xong dữ liệu trong file .dmp là dữ liệu thô (raw). Để các phần mềm chỉnh sửa ảnh hiểu được, e đổi nó sang đuôi .data: ``mv 2424.dmp 2424.data`` Tiếp là dùng GIMP(tool nào đó gemini gợi ý sử dụng )

![image](images/044-SJ2jIqRi-g.webp)
Đoạn này thì không bt chỉnh thế nào nhưng khả năng đoạn trắng đó có 1 flag
Bỏ qua thì quay về phần Cmd.exe ngoài phần ``consoles`` thì có thêm plugin ``cmdline`` nữa

```
Volatility Foundation Volatility Framework 2.6
************************************************************************
System pid:      4
************************************************************************
smss.exe pid:    248
Command line : \SystemRoot\System32\smss.exe
************************************************************************
csrss.exe pid:    320
Command line : %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16
************************************************************************
csrss.exe pid:    368
Command line : %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16
************************************************************************
psxss.exe pid:    376
Command line : %SystemRoot%\system32\psxss.exe
************************************************************************
winlogon.exe pid:    416
Command line : winlogon.exe
************************************************************************
wininit.exe pid:    424
Command line : wininit.exe
************************************************************************
services.exe pid:    484
Command line : C:\Windows\system32\services.exe
************************************************************************
lsass.exe pid:    492
Command line : C:\Windows\system32\lsass.exe
************************************************************************
lsm.exe pid:    500
Command line : C:\Windows\system32\lsm.exe
************************************************************************
svchost.exe pid:    588
Command line : C:\Windows\system32\svchost.exe -k DcomLaunch
************************************************************************
VBoxService.ex pid:    652
Command line : C:\Windows\System32\VBoxService.exe
************************************************************************
svchost.exe pid:    720
Command line : C:\Windows\system32\svchost.exe -k RPCSS
************************************************************************
svchost.exe pid:    816
Command line : C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted
************************************************************************
svchost.exe pid:    852
Command line : C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted
************************************************************************
svchost.exe pid:    876
Command line : C:\Windows\system32\svchost.exe -k netsvcs
************************************************************************
svchost.exe pid:    472
Command line : C:\Windows\system32\svchost.exe -k LocalService
************************************************************************
svchost.exe pid:   1044
Command line : C:\Windows\system32\svchost.exe -k NetworkService
************************************************************************
spoolsv.exe pid:   1208
Command line : C:\Windows\System32\spoolsv.exe
************************************************************************
svchost.exe pid:   1248
Command line : C:\Windows\system32\svchost.exe -k LocalServiceNoNetwork
************************************************************************
svchost.exe pid:   1372
Command line : C:\Windows\system32\svchost.exe -k LocalServiceAndNoImpersonation
************************************************************************
TCPSVCS.EXE pid:   1416
Command line : C:\Windows\System32\tcpsvcs.exe
************************************************************************
sppsvc.exe pid:   1508
Command line : C:\Windows\system32\sppsvc.exe
************************************************************************
svchost.exe pid:    948
Command line : C:\Windows\System32\svchost.exe -k secsvcs
************************************************************************
wmpnetwk.exe pid:   1856
Command line : "C:\Program Files\Windows Media Player\wmpnetwk.exe"
************************************************************************
SearchIndexer. pid:    480
Command line : C:\Windows\system32\SearchIndexer.exe /Embedding
************************************************************************
taskhost.exe pid:    296
Command line : "taskhost.exe"
************************************************************************
dwm.exe pid:   1988
Command line : "C:\Windows\system32\Dwm.exe"
************************************************************************
explorer.exe pid:    604
Command line : C:\Windows\Explorer.EXE
************************************************************************
VBoxTray.exe pid:   1844
Command line : "C:\Windows\System32\VBoxTray.exe" 
************************************************************************
audiodg.exe pid:   2064
Command line : C:\Windows\system32\AUDIODG.EXE 0x20c
************************************************************************
svchost.exe pid:   2368
Command line : C:\Windows\System32\svchost.exe -k LocalServicePeerNet
************************************************************************
cmd.exe pid:   1984
Command line : "C:\Windows\system32\cmd.exe" 
************************************************************************
conhost.exe pid:   2692
Command line : \??\C:\Windows\system32\conhost.exe
************************************************************************
mspaint.exe pid:   2424
Command line : "C:\Windows\system32\mspaint.exe" 
************************************************************************
svchost.exe pid:   2660
Command line : C:\Windows\system32\svchost.exe -k imgsvc
************************************************************************
csrss.exe pid:   2760
Command line : %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16
************************************************************************
winlogon.exe pid:   2808
Command line : winlogon.exe
************************************************************************
taskhost.exe pid:   2908
Command line : "taskhost.exe"
************************************************************************
dwm.exe pid:   3004
Command line : "C:\Windows\system32\Dwm.exe"
************************************************************************
explorer.exe pid:   2504
Command line : C:\Windows\Explorer.EXE
************************************************************************
VBoxTray.exe pid:   2304
Command line : "C:\Windows\System32\VBoxTray.exe" 
************************************************************************
SearchProtocol pid:   2524
Command line : "C:\Windows\system32\SearchProtocolHost.exe" Global\UsGthrFltPipeMssGthrPipe_S-1-5-21-3073570648-3149397540-2269648332-10032_ Global\UsGthrCtrlFltPipeMssGthrPipe_S-1-5-21-3073570648-3149397540-2269648332-10032 1 -2147483646 "Software\Microsoft\Windows Search" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT; MS Search 4.0 Robot)" "C:\ProgramData\Microsoft\Search\Data\Temp\usgthrsvc" "DownLevelDaemon"  "1"
************************************************************************
SearchFilterHo pid:   1720
Command line : "C:\Windows\system32\SearchFilterHost.exe" 0 508 512 520 65536 516 
************************************************************************
WinRAR.exe pid:   1512
Command line : "C:\Program Files\WinRAR\WinRAR.exe" "C:\Users\Alissa Simpson\Documents\Important.rar"
************************************************************************
SearchProtocol pid:   2868
Command line : "C:\Windows\system32\SearchProtocolHost.exe" Global\UsGthrFltPipeMssGthrPipe3_ Global\UsGthrCtrlFltPipeMssGthrPipe3 1 -2147483646 "Software\Microsoft\Windows Search" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT; MS Search 4.0 Robot)" "C:\ProgramData\Microsoft\Search\Data\Temp\usgthrsvc" "DownLevelDaemon" 
************************************************************************
DumpIt.exe pid:    796
Command line : "C:\Users\SmartNet\Downloads\DumpIt\DumpIt.exe" 
************************************************************************
conhost.exe pid:   2260
Command line : \??\C:\Windows\system32\conhost.exe
```
dò 1 chút thì thấy có 1 sự khác biệt là có phần winRAR.exe khá lạ

![image](images/045-ByLRv90jWx.webp)
Dùng filescan và grep thử xem

![image](images/046-r1HT_cAj-g.webp)
Để không bỏ sót thì nên dump cho cả 3 Offset 

![image](images/047-BkcN5cAibl.webp)
Sau khi đổi tên và giải nén thì file yêu cầu mk 

![image](images/048-rJ_d99Rs-l.webp)
yêu cầu pass là NTLM hash của Alissa nên e sẽ thử dump phần hash xem 

![image](images/049-Hk_Yo50sWl.webp)
Bingo NT-Hash (NTLM): ``f4ff64c8baac57d22f22edc681055ba6``
Và yêu cầu nhập ở định dạng in hoa và mở được file flag3.png

![image](images/050-rk0Zn9RoZg.webp)
``flag{w3ll_3rd_stage_was_easy}``

### MemLabs Lab 2 - A New World
Challenge description
One of the clients of our company, lost the access to his system due to an unknown error. He is supposedly a very popular "environmental" activist. As a part of the investigation, he told us that his go to applications are browsers, his password managers etc. We hope that you can dig into this memory dump and find his important stuff and give it back to us.

Note: This challenge is composed of 3 flags.

Challenge file: [MemLabs_Lab2](https://mega.nz/file/ChoDHaja#1XvuQd49c7-7kgJvPXIEAst-NXi8L3ggwienE1uoZTk)

Tiếp tục là xét profile đầu tiên 

![image](images/051-BkATa90iZl.webp)
Và định hướng cũng giống với bài trên là e kbt nên làm gì tiếp nên summon Gemini pro :v 
Đọc des thì sẽ có 3 từ khóa để đi tìm flag: ``"Environmental activist"`` (Nhà hoạt động môi trường), ``"Browsers" ``(Trình duyệt) và ``"Password managers"`` (Trình quản lý mật khẩu).

Vậy nên thử check Environment Variables trước bnawgf lệnh : ``vol2 -f ~/Downloads/MemoryDump_Lab2.raw --profile=Win7SP1x64 envars ``

thấy ngay ở đầu có 1 đoạn mã b64 (bị lặp khá nhiều ở dưới nên không cần check toàn bộ)

![image](images/052-BJlj1i0sWe.webp)
Húp được flag đầu tiên : 

![image](images/053-rkI1eoAs-e.webp)
``flag{w3lc0m3_T0_$T4g3_!_Of_L4B_2}``

Tiếp là Password managers đi, e nghĩ cần đi tìm file ``.kdbx`` (KeePass Database) : ``vol2 -f ~/Downloads/MemoryDump_Lab2.raw --profile=Win7SP1x64 filescan | grep -i ".kdbx"``

![image](images/054-HkyLxiAsWx.webp)
Đến Đây làm giống lab 1 và để giải mã thì cần ``KeePassXC`` và lại hành trình đi tìm mk tiếp

![image](images/055-B11LZsRjbe.webp)
Sau 1 hồi đấm nhau với gemini thì kết quả được như này :+1: 

![image](images/056-ry2YNiAoZg.webp)

![image](images/057-HJBcViAo-x.webp)

![image](images/058-B11yrj0oWl.webp)
![image](images/059-H1mUroCoWx.webp)
À kéo thêm xuống dưới nhe

![image](images/060-Sk5DSs0j-g.webp)
Có pass là ``P4SSw0rd_123`` quay lại file hidden để mở mà bú được flag

![image](images/061-B1Y1LsRiZe.webp)
``flag{w0w_th1s_1s_Th3_SeC0nD_ST4g3_!!}``

Còn 1 flag cuối cùng liên quan đến Browsers và khi check tiến trình e thấy có chrome.exe và gợi ý từ gemini 

![image](images/062-rk06IsAo-g.webp)
![image](images/063-rJtkvj0oWx.webp)
Sau khi strings chrome_history.db ra 1 loạt thì nổi bật nhất chắc là cái này rồi 

![image](images/064-SJSDtiRo-l.webp)
CHuẩn luôn mega 

![image](images/065-BkN5FsAiWe.webp)
![image](images/066-Bk6g9sCobe.webp)
Password là mã SHA1 (viết thường) của Flag Stage 3 ở Lab 1

![image](images/067-r1W0ojAo-l.webp)
Giản nén file thôi

![image](images/068-rJvZnjRobx.webp)
Done lab 2

### MemLabs Lab 3 - The Evil's Den
Challenge Description
A malicious script encrypted a very secret piece of information I had on my system. Can you recover the information for me please?

Note-1: This challenge is composed of only 1 flag. The flag split into 2 parts.

Note-2: You'll need the first half of the flag to get the second.

You will need this additional tool to solve the challenge,

``$ sudo apt install steghide``
The flag format for this lab is: inctf{s0me_l33t_Str1ng}

Challenge file: [MemLabs_Lab3](https://mega.nz/file/2ohlTAzL#1T5iGzhUWdn88zS1yrDJA06yUouZxC-VstzXFSRuzVg) 

Thủ tục vẫn là check profile đâu tiên 

![image](images/069-SJS-3n0o-e.webp)
![image](images/070-ryEM63AoWe.webp)
Thấy có 2 cái notepad.exe nên check thêm cmdline sao

![image](images/071-Hypsp2AiWg.webp)
![image](images/072-SJDMCnRoZe.webp)
đã có offset giờ dump thử

![image](images/073-rkWEkTCiWg.webp)
Có vẻ như đoạn mã kia được mã hõa bằng XOR từng ký tự với số 3 sau đó encode b64 kết quả đó

![image](images/074-r1Ubxp0o-x.webp)
done được mảnh flag đầu tiên:``inctf{0n3_h4lf``
Với gợi ý là dùng steghide nên e nghĩ cần tìm 1 file ảnh nào đó trên desktop : `` vol2 -f ~/Downloads/MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 filescan | grep -i "Desktop" | grep -iE "\.jpg|\.jpeg|\.png"``
Chuẩn luôn 

![image](images/075-HJg9gpRo-e.webp)
Dump tiếp file đó ra thoai 

![image](images/076-ryP8W6RjWe.webp)
có yêu cầu passpharase thì e nghĩ pass chính là nửa flag đầu đã tìm được 

![image](images/077-BkLsZ6Aibe.webp)
DOne full flag là :``inctf{0n3_h4lf_1s_n0t_3n0ugh}``

### MemLabs Lab 4 - Obsession
Challenge Description
My system was recently compromised. The Hacker stole a lot of information but he also deleted a very important file of mine. I have no idea on how to recover it. The only evidence we have, at this point of time is this memory dump. Please help me.

Note: This challenge is composed of only 1 flag.

The flag format for this lab is: inctf{s0me_l33t_Str1ng}

Challenge file: [MemLabs_Lab4](https://mega.nz/file/Tx41jC5K#ifdu9DUair0sHncj5QWImJovfxixcAY-gt72mCXmYrE)

lại đi xác định profile và process thoai 

![image](images/078-rkcDQaAsWx.webp)
![image](images/079-Hkn_XaAoWg.webp)

![image](images/080-By5wE60obg.webp)
hơi mỏi mắt nên ném lên AI đọc hộ và

![image](images/081-BkCi460sWx.webp)
Vì file này đã bị xóa, e sẽ dùng plugin ``mftparser`` để trích xuất nội dung của nó ra một file text 

![image](images/082-Syzqwa0iZl.webp)
Flag : ``inctf{1_is_n0t_EQU4l_7o_2_BUt_th1s_d0s3nt_m4ke_s3ns3}``

### MemLabs Lab 5 - Black Tuesday
Challenge Description
We received this memory dump from our client recently. Someone accessed his system when he was not there and he found some rather strange files being accessed. Find those files and they might be useful. I quote his exact statement,

The names were not readable. They were composed of alphabets and numbers but I wasn't able to make out what exactly it was.

Also, he noticed his most loved application that he always used crashed every time he ran it. Was it a virus?

Note-1: This challenge is composed of 3 flags. If you think 2nd flag is the end, it isn't!! :P

Note-2: There was a small mistake when making this challenge. If you find any string which has the string "L4B_3_D0n3!!" in it, please change it to "L4B_5_D0n3!!" and then proceed.

Note-3: You'll get the stage 2 flag only when you have the stage 1 flag.

Challenge file: [MemLabs_Lab5](https://mega.nz/#!Ps5ViIqZ!UQtKmUuKUcqqtt6elP_9OJtnAbpwwMD7lVKN1iWGoec)

Tiếp tục là check profile và tiến trình 

![image](images/083-H10-cLk3-g.webp)
![image](images/084-ryRzc813Wl.webp)
Thấy có 3 cái notepad.exe và 1 cái winrar thử sử dụng cmdline giống mấy bài trên xem 

![image](images/085-rkJ-T812Wx.webp)
Giờ dump ra để lấy thông tin thoai

![image](images/086-r1p1HqyhZe.webp)
yêu cầu mật khẩu thì e thấy các lab trước hay để pass trong 1 file .png

![image](images/087-Sk6fwq12Wl.webp)

![image](images/088-ByL7DqJhbx.webp)
Sau khi thử các plugin trên thì có ``Screenshot`` cho ra 1 loạt ảnh

![image](images/089-ByopP5ynbe.webp)
Chủ yếu toàn ảnh trắng nhưng có 1 ảnh như này

![image](images/090-SyuNdq12bx.webp)
Có 1 chuỗi b64 ``ZmxhZ3shIV93M0xMX2QwbjNfU3Q0ZzMtMV8wZl9MNEJ fNV9EMG4zXyEhfQ==`` và decode thử 

![image](images/091-BJOlF9yhZx.webp)
flag: ``flag{!!_w3LL_d0n3_St4g3-1_0f_L4B_5_D0n3_!!}``

Và theo gợi ý flag trên cũng là pass để mở file .rar kia 

![image](images/092-ByuEKcy3bx.webp)
![image](images/093-SytUtcJnZg.webp)
``flag{W1th_th1s_$taGe_2_1s_c0mPL3T3_!!}``

### MemLabs Lab 6 - The Reckoning
Challenge Description
We received this memory dump from the Intelligence Bureau Department. They say this evidence might hold some secrets of the underworld gangster David Benjamin. This memory dump was taken from one of his workers whom the FBI busted earlier this week. Your job is to go through the memory dump and see if you can figure something out. FBI also says that David communicated with his workers via the internet so that might be a good place to start.

Note: This challenge is composed of 1 flag split into 2 parts.

The flag format for this lab is: inctf{s0me_l33t_Str1ng}

Challenge file: [MemLabs_Lab6](https://mega.nz/file/C0pjUKxI#LnedePAfsJvFgD-Uaa4-f1Tu0kl5bFDzW6Mn2Ng6pnM)

Check profile với tiến trình tiếp:

![image](images/094-SyWCSMxh-e.webp)
![image](images/095-B1UyIGe2-e.webp)
Dựa vào des thì David thường để lại dấu vết trên web. Chúng ta cần tìm file lịch sử của Chrome.

![image](images/096-SyNNUGl3-e.webp)

![image](images/097-SJY0UMg3bg.webp)
dùng sqlite3 để "móc" các URL ra.Vì David thường dùng Pastebin hoặc Mega để trao đổi, chúng ta sẽ lọc các từ khóa đó luôn cho nhanh:

![image](images/098-rktWPzg2Wg.webp)
ĐƯợc 1 link mở xem

![image](images/099-HyiGvMgnWx.webp)
MỞ ra được 1 file docs và đọc qua thì thấy có 1 link mega

![image](images/100-SyxIDMx3Zx.webp)
![image](images/101-HJ-dPfen-l.webp)
có yêu cầu key , thử grep key trong file xem có không

![image](images/102-S1ZhdGe3We.webp)
(cho thêm is vào nguyên key dò hơi mỏi mắt)
THE KEY IS zyWxCjCYYSEMA-hZe552qWVXiPwa5TecODbjnsscMIU
tải về được 1 file flag png nhưng có vẻ lỗi ở đâu đó

![image](images/103-rkL-KGln-l.webp)
Ném lên hxh thì 

![image](images/104-B1uItfxhWl.webp)
![image](images/105-rJTtFzlnZe.webp)
sau khi sửa xong đã xem được

![image](images/106-SJRqtMlnbl.webp)
còn nửa flag nữa, grep thử qua filsescan thì ra luôn

![image](images/107-r1zz9Mxhbx.webp)
và lại yêu cầu pass tiếp

![image](images/108-rJgDcGx3bx.webp)
Chắc thử grep passwork luôn vậy

![image](images/109-HkooqGl2bl.webp)
=easypeasyvirus và húp nốt nửa flag còn lại 

![image](images/110-SkUR9zx2Zl.webp)
Flag cuối ``inctf{thi5_cH4LL3Ng3_!s_g0nn4_b3_aN_Am4zING_!_i_gU3Ss???}``
## Chall 2 
https://drive.google.com/file/d/1A9QN4qbA53-TRwIdMq5m1-ma9WYXtL3d/view

PASS ZIP MEM: infected
Yêu cầu: Can thiệp vào vol3 để có thể chạy plugin cho file mem bình thường, AI hỗ trợ thoải mái, chạy được và dùng plugin xem danh sách file cũng như dump file trong đó ra được! 

![image](images/111-r1FtaoynZg.webp)
Và theo yêu cầu của mentor 

![image](images/112-r1Nipoy3Zg.webp)
nên bắt đầu làm từ bước check hệ điều hành và version của file memdump.raw trước

![image](images/113-rJBk0j1h-x.webp)
-> Ubuntu Linux (Kernel 6.17.0-14-generic)
